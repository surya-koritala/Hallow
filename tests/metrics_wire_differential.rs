//! Differential property tests verifying `hallow::wire::scan_export_metrics_request`
//! matches official `opentelemetry-proto` (`prost`) across all 5 OTLP Metric types
//! (`Gauge`, `Sum`, `Histogram`, `ExponentialHistogram`, `Summary`) and never panics.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use hallow::wire::scan_export_metrics_request;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, InstrumentationScope, KeyValue, any_value::Value,
};
use opentelemetry_proto::tonic::metrics::v1::{
    ExponentialHistogram, ExponentialHistogramDataPoint, Gauge, Histogram, HistogramDataPoint,
    Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum, Summary, SummaryDataPoint,
    metric::Data, number_data_point::Value as NumVal,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use proptest::prelude::*;
use prost::Message;

fn make_kv(k: &str, v: &str) -> KeyValue {
    KeyValue {
        key: k.to_owned(),
        value: Some(AnyValue {
            value: Some(Value::StringValue(v.to_owned())),
        }),
        ..Default::default()
    }
}

#[test]
fn metrics_scanner_extracts_all_five_otlp_metric_types_accurately() {
    let req = ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(Resource {
                attributes: vec![make_kv("service.name", "payments")],
                ..Default::default()
            }),
            scope_metrics: vec![ScopeMetrics {
                scope: Some(InstrumentationScope {
                    name: "meter".to_owned(),
                    ..Default::default()
                }),
                metrics: vec![
                    Metric {
                        name: "m_gauge".to_owned(),
                        data: Some(Data::Gauge(Gauge {
                            data_points: vec![NumberDataPoint {
                                attributes: vec![make_kv("env", "prod"), make_kv("uid", "u1")],
                                value: Some(NumVal::AsInt(42)),
                                ..Default::default()
                            }],
                        })),
                        ..Default::default()
                    },
                    Metric {
                        name: "m_sum".to_owned(),
                        data: Some(Data::Sum(Sum {
                            data_points: vec![NumberDataPoint {
                                attributes: vec![make_kv("route", "/pay")],
                                value: Some(NumVal::AsInt(10)),
                                ..Default::default()
                            }],
                            aggregation_temporality: 1,
                            is_monotonic: true,
                        })),
                        ..Default::default()
                    },
                    Metric {
                        name: "m_hist".to_owned(),
                        data: Some(Data::Histogram(Histogram {
                            data_points: vec![HistogramDataPoint {
                                attributes: vec![make_kv("status", "200")],
                                count: 1,
                                ..Default::default()
                            }],
                            aggregation_temporality: 1,
                        })),
                        ..Default::default()
                    },
                    Metric {
                        name: "m_exphist".to_owned(),
                        data: Some(Data::ExponentialHistogram(ExponentialHistogram {
                            data_points: vec![ExponentialHistogramDataPoint {
                                attributes: vec![make_kv("region", "us-east-1")],
                                count: 1,
                                ..Default::default()
                            }],
                            aggregation_temporality: 1,
                        })),
                        ..Default::default()
                    },
                    Metric {
                        name: "m_summary".to_owned(),
                        data: Some(Data::Summary(Summary {
                            data_points: vec![SummaryDataPoint {
                                attributes: vec![make_kv("tier", "gold")],
                                count: 1,
                                ..Default::default()
                            }],
                        })),
                        ..Default::default()
                    },
                ],
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    };

    let wire = req.encode_to_vec();
    let mut seen: Vec<(String, String, String)> = Vec::new();
    let stats = scan_export_metrics_request(&wire, |lbl| {
        seen.push((
            String::from_utf8_lossy(lbl.service_name).into_owned(),
            String::from_utf8_lossy(lbl.metric_name).into_owned(),
            String::from_utf8_lossy(lbl.label_key).into_owned(),
        ));
    })
    .unwrap();

    assert_eq!(stats.metrics_scanned, 5);
    assert_eq!(stats.datapoints_scanned, 5);
    assert_eq!(stats.attributes_scanned, 6);
    assert_eq!(
        seen,
        vec![
            ("payments".into(), "m_gauge".into(), "env".into()),
            ("payments".into(), "m_gauge".into(), "uid".into()),
            ("payments".into(), "m_sum".into(), "route".into()),
            ("payments".into(), "m_hist".into(), "status".into()),
            ("payments".into(), "m_exphist".into(), "region".into()),
            ("payments".into(), "m_summary".into(), "tier".into()),
        ]
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn metrics_scanner_matches_prost_across_random_batches(
        svc in "[a-z0-9_-]{1,12}",
        items in prop::collection::vec(
            (0u8..5u8, "[a-z_]{1,12}", prop::collection::vec(("[a-z_]{1,8}", "[a-z0-9]{1,12}"), 0..4)),
            1..12
        ),
    ) {
        let mut metrics = Vec::new();
        let mut expected_keys = Vec::new();
        for (kind, name, kvs) in &items {
            let attrs: Vec<KeyValue> = kvs.iter().map(|(k, v)| make_kv(k, v)).collect();
            for (k, _) in kvs {
                expected_keys.push((svc.clone(), name.clone(), k.clone()));
            }
            let data = match kind {
                0 => Data::Gauge(Gauge {
                    data_points: vec![NumberDataPoint { attributes: attrs, ..Default::default() }],
                }),
                1 => Data::Sum(Sum {
                    data_points: vec![NumberDataPoint { attributes: attrs, ..Default::default() }],
                    ..Default::default()
                }),
                2 => Data::Histogram(Histogram {
                    data_points: vec![HistogramDataPoint { attributes: attrs, ..Default::default() }],
                    ..Default::default()
                }),
                3 => Data::ExponentialHistogram(ExponentialHistogram {
                    data_points: vec![ExponentialHistogramDataPoint { attributes: attrs, ..Default::default() }],
                    ..Default::default()
                }),
                _ => Data::Summary(Summary {
                    data_points: vec![SummaryDataPoint { attributes: attrs, ..Default::default() }],
                }),
            };
            metrics.push(Metric { name: name.clone(), data: Some(data), ..Default::default() });
        }
        let req = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(Resource {
                    attributes: vec![make_kv("service.name", &svc)],
                    ..Default::default()
                }),
                scope_metrics: vec![ScopeMetrics { metrics, ..Default::default() }],
                schema_url: String::new(),
            }],
        };
        let wire = req.encode_to_vec();
        let mut actual = Vec::new();
        let stats = scan_export_metrics_request(&wire, |lbl| {
            actual.push((
                String::from_utf8_lossy(lbl.service_name).into_owned(),
                String::from_utf8_lossy(lbl.metric_name).into_owned(),
                String::from_utf8_lossy(lbl.label_key).into_owned(),
            ));
        }).unwrap();
        prop_assert_eq!(stats.metrics_scanned, items.len() as u64);
        prop_assert_eq!(actual, expected_keys);
    }

    #[test]
    fn metrics_scanner_never_panics_on_arbitrary_bytes(raw in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = scan_export_metrics_request(&raw, |_| {});
    }
}

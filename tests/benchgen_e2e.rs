//! End-to-end verification of `hallow-benchgen` + `GroundTruthSink` driving a live `hallow`
//! server over both OTLP HTTP and OTLP gRPC, verifying 100.0% error & slow-tail recall,
//! heavy hot volume reduction, and RED metric delivery.

#![allow(clippy::unwrap_used)]

use hallow::bench::{BenchParams, GroundTruthSink, build_report, run_load};
use hallow::config::{
    ArenaConfig, ByteSize, ExportProtocol, HallowConfig, HotExportConfig, HumanDuration,
    IngressConfig, RedMetricsConfig, SamplingConfig,
};
use hallow::server;
use std::net::SocketAddr;
use std::process::Command;
use std::time::Duration;

fn bench_hallow_config(sink_addr: SocketAddr, protocol: ExportProtocol) -> HallowConfig {
    HallowConfig {
        ingress: IngressConfig {
            grpc_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            admin_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_request_bytes: ByteSize::bytes(16 * 1024 * 1024),
            max_decompressed_bytes: ByteSize::bytes(32 * 1024 * 1024),
            ingest_queue_capacity: 2048,
            ..Default::default()
        },
        arena: ArenaConfig {
            max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
            decision_wait: HumanDuration::from_duration(Duration::from_millis(120)),
            late_span_window: HumanDuration::from_duration(Duration::from_secs(2)),
            ..Default::default()
        },
        sampling: SamplingConfig {
            keep_errors: true,
            keep_http_5xx: true,
            latency_threshold: HumanDuration::from_duration(Duration::from_secs(2)),
            probabilistic_rate: 0.05,
            ..Default::default()
        },
        red_metrics: RedMetricsConfig {
            enabled: true,
            flush_interval: HumanDuration::from_duration(Duration::from_secs(1)),
            max_series: 1024,
        },
        hot_export: HotExportConfig {
            endpoint: format!("http://{sink_addr}"),
            protocol,
            batch_max_spans: 256,
            flush_interval: HumanDuration::from_duration(Duration::from_millis(50)),
            timeout: HumanDuration::from_duration(Duration::from_secs(2)),
            queue_capacity: 512,
            max_retries: 2,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn benchgen_verifies_100_percent_error_and_slow_recall_over_http_and_grpc() {
    for protocol in [ExportProtocol::Http, ExportProtocol::Grpc] {
        let sink = GroundTruthSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let hallow = server::start(bench_hallow_config(sink.addr, protocol))
            .await
            .unwrap();

        let target_addr = match protocol {
            ExportProtocol::Http => hallow.http_addr,
            ExportProtocol::Grpc => hallow.grpc_addr,
        };
        let params = BenchParams {
            target_url: format!("http://{target_addr}"),
            protocol,
            total_traces: 1_000,
            spans_per_trace: 4,
            spans_per_batch: 128,
            concurrency: 4,
            error_rate: 0.03,
            slow_rate: 0.02,
            seed: 42,
            span_padding_bytes: 64,
        };

        let generated = run_load(&params).await;
        assert_eq!(generated.failed_requests, 0);
        assert_eq!(generated.total_spans_sent, 4_000);

        tokio::time::sleep(Duration::from_millis(300)).await;
        hallow.shutdown().await;
        let snap = sink.snapshot();
        sink.shutdown().await;

        let report = build_report(&params, generated, &snap);
        assert!(report.expected_error_traces >= 15);
        assert!(report.expected_slow_traces >= 10);
        assert!(
            (report.error_recall_pct - 100.0).abs() < f64::EPSILON,
            "protocol={protocol:?} dropped error traces: {}",
            report.to_json()
        );
        assert!(
            (report.slow_recall_pct - 100.0).abs() < f64::EPSILON,
            "protocol={protocol:?} dropped slow traces: {}",
            report.to_json()
        );
        assert!(
            report.hot_span_reduction_pct >= 80.0,
            "expected >=80% reduction, got {:.2}%",
            report.hot_span_reduction_pct
        );
        assert!(report.sink_received_metric_batches >= 1);
    }
}

#[test]
fn benchgen_binary_cli_runs_against_live_hallow_end_to_end() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    // Bind GroundTruthSink directly on ephemeral port 0 and keep it open (zero bind-drop-rebind race).
    let sink = rt
        .block_on(GroundTruthSink::start(SocketAddr::from((
            [127, 0, 0, 1],
            0,
        ))))
        .unwrap();
    let sink_url = format!("http://{}", sink.addr);

    let hallow = rt
        .block_on(server::start(bench_hallow_config(
            sink.addr,
            ExportProtocol::Http,
        )))
        .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_hallow-benchgen"))
        .args([
            "--target",
            &format!("http://{}", hallow.http_addr),
            "--protocol",
            "http",
            "--sink-url",
            &sink_url,
            "--traces",
            "200",
            "--spans-per-trace",
            "3",
            "--spans-per-batch",
            "50",
            "--concurrency",
            "2",
            "--drain-wait-ms",
            "350",
        ])
        .output()
        .expect("run hallow-benchgen binary");

    rt.block_on(hallow.shutdown());
    rt.block_on(sink.shutdown());

    assert!(
        output.status.success(),
        "benchgen stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("\"error_recall_pct\": 100.00"), "{stdout}");
    assert!(stdout.contains("\"slow_recall_pct\": 100.00"), "{stdout}");
}

#[test]
fn benchgen_metrics_bomb_cli_proves_cardinality_quarantine_end_to_end() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    for (proto_str, protocol) in [
        ("http", ExportProtocol::Http),
        ("grpc", ExportProtocol::Grpc),
    ] {
        let sink = rt
            .block_on(GroundTruthSink::start(SocketAddr::from((
                [127, 0, 0, 1],
                0,
            ))))
            .unwrap();
        let sink_url = format!("http://{}", sink.addr);

        let mut cfg = bench_hallow_config(sink.addr, protocol);
        cfg.cardinality.default_max_label_cardinality = 50;
        cfg.cardinality.allowlist_keys =
            vec!["env".to_owned(), "route".to_owned(), "status".to_owned()];

        let hallow = rt.block_on(server::start(cfg)).unwrap();
        let target_addr = match protocol {
            ExportProtocol::Http => hallow.http_addr,
            ExportProtocol::Grpc => hallow.grpc_addr,
        };

        let output = Command::new(env!("CARGO_BIN_EXE_hallow-benchgen"))
            .args([
                "--mode",
                "metrics-bomb",
                "--target",
                &format!("http://{target_addr}"),
                "--protocol",
                proto_str,
                "--sink-url",
                &sink_url,
                "--unique-tags",
                "4000",
                "--bomb-metrics",
                "2",
                "--healthy-datapoints",
                "400",
                "--datapoints-per-batch",
                "100",
                "--concurrency",
                "2",
                "--drain-wait-ms",
                "350",
            ])
            .output()
            .unwrap();

        rt.block_on(hallow.shutdown());
        rt.block_on(sink.shutdown());
        assert!(
            output.status.success(),
            "proto={proto_str} stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json = String::from_utf8(output.stdout).unwrap();
        assert!(json.contains("\"mode\": \"metrics-bomb\""), "{json}");
        assert!(json.contains("\"failed_requests\": 0"), "{json}");
        assert!(json.contains("\"healthy_recall_pct\": 100.00"), "{json}");
        assert!(json.contains("\"sink_healthy_datapoints\": 400"), "{json}");
        assert!(
            !json.contains("\"sink_overflow_attributes\": 0,"),
            "proto={proto_str} expected quarantined overflow attributes: {json}"
        );
    }
}

#[test]
fn benchgen_tri_signal_cli_drives_traces_metrics_and_logs_simultaneously() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let sink = rt
        .block_on(GroundTruthSink::start(SocketAddr::from((
            [127, 0, 0, 1],
            0,
        ))))
        .unwrap();
    let sink_url = format!("http://{}", sink.addr);

    let mut cfg = bench_hallow_config(sink.addr, ExportProtocol::Http);
    cfg.cardinality.default_max_label_cardinality = 50;
    cfg.cardinality.allowlist_keys =
        vec!["env".to_owned(), "route".to_owned(), "status".to_owned()];

    let hallow = rt.block_on(server::start(cfg)).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_hallow-benchgen"))
        .args([
            "--mode",
            "tri-signal",
            "--targets",
            &format!("http://{}", hallow.http_addr),
            "--protocol",
            "http",
            "--sink-url",
            &sink_url,
            "--traces",
            "300",
            "--spans-per-trace",
            "4",
            "--spans-per-batch",
            "60",
            "--unique-tags",
            "2000",
            "--bomb-metrics",
            "2",
            "--healthy-datapoints",
            "200",
            "--datapoints-per-batch",
            "100",
            "--log-records",
            "2000",
            "--log-templates",
            "3",
            "--logs-per-batch",
            "100",
            "--concurrency",
            "2",
            "--drain-wait-ms",
            "400",
        ])
        .output()
        .unwrap();

    rt.block_on(hallow.shutdown());
    rt.block_on(sink.shutdown());
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(json.contains("\"mode\": \"tri-signal\""), "{json}");
    assert!(json.contains("\"total_failed_requests\": 0"), "{json}");
    assert!(
        json.contains("\"trace_error_recall_pct\": 100.00"),
        "{json}"
    );
    assert!(json.contains("\"trace_slow_recall_pct\": 100.00"), "{json}");
    assert!(
        json.contains("\"metric_healthy_recall_pct\": 100.00"),
        "{json}"
    );
}

//! Who may use the admin port of a machine.

#![allow(clippy::unwrap_used)]

use bytes::Bytes;
use hallow::config::{ClientTlsConfig, HallowConfig};
use hallow::server;
use hallow::tls::build_http_client;
use http::{Method, Request};
use http_body_util::Full;
use std::net::{IpAddr, SocketAddr, UdpSocket};

/// An address of this computer that is not the loopback one.
fn outside_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

async fn status(addr: SocketAddr, method: Method, path: &str) -> u16 {
    let http = build_http_client(&ClientTlsConfig::default(), false).unwrap();
    let req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .body(Full::new(Bytes::new()));
    let resp = http.request(req.unwrap()).await.unwrap();
    resp.status().as_u16()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_machine_with_a_leader_only_answers_programs_on_the_same_computer() {
    let Some(outside) = outside_address() else {
        eprintln!("this computer has no other address");
        return;
    };
    let leader = r#"control_plane = { enabled = true, leader_url = "http://127.0.0.1:9", auth_token = "key" }"#;
    let missing = r#"ingress.admin_auth_token_env = "HALLOW_TEST_NO_SUCH_VARIABLE""#;
    for (more, from_outside, warnings) in [("", 200, 1), (leader, 403, 0), (missing, 403, 0)] {
        let settings = format!(
            r#"
hot_export.enabled = false
ingress.grpc_addr = "127.0.0.1:0"
ingress.http_addr = "127.0.0.1:0"
ingress.admin_addr = "0.0.0.0:0"
ingress.engine_shards = 1
{more}
"#
        );
        let cfg = HallowConfig::from_toml_str(&settings).unwrap();
        assert_eq!(cfg.warnings().len(), warnings, "{more}");
        let machine = server::start(cfg).await.unwrap();
        let port = machine.admin_addr.port();
        for (ip, expected) in [(IpAddr::from([127, 0, 0, 1]), 200), (outside, from_outside)] {
            let addr = SocketAddr::new(ip, port);
            let asked = status(addr, Method::GET, "/api/v1/overview").await;
            assert_eq!(asked, expected, "{more} from {ip}");
            if expected == 403 {
                for path in ["/-/reload", "/api/v1/stored/send", "/api/v1/search"] {
                    assert_eq!(status(addr, Method::POST, path).await, 403, "{path}");
                }
            }
            // Monitoring needs no token.
            for path in ["/healthz", "/metrics"] {
                assert_eq!(status(addr, Method::GET, path).await, 200, "{path}");
            }
        }
        machine.shutdown().await;
    }
}

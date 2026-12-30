//! What the archive took is not lost when the process is killed.

#![allow(clippy::unwrap_used)]

use arrow_array::cast::AsArray;
use bytes::Bytes;
use hallow::logs::encode_synthetic_logs_batch;
use http::{Request, StatusCode};
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};

const PER_REQUEST: usize = 50;
const REQUESTS: usize = 200;

fn start(config: &Path) -> (Child, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_hallow"))
        .args(["run", "-c", config.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut banner = String::new();
    let mut lines = BufReader::new(child.stdout.take().unwrap());
    lines.read_line(&mut banner).unwrap();
    let (_, http) = banner.split_once("http=").unwrap();
    let url = format!("http://{}/v1/logs", http.split_once(',').unwrap().0);
    (child, url)
}

/// The numbers of the logs that are stored.
fn stored(dir: &Path, out: &mut Vec<usize>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            stored(&path, out);
            continue;
        }
        if path.extension().is_none_or(|end| end != "parquet") {
            continue;
        }
        let file = std::fs::File::open(path).unwrap();
        let reader = ParquetRecordBatchReaderBuilder::try_new(file).unwrap();
        for batch in reader.build().unwrap() {
            let batch = batch.unwrap();
            let texts = batch.column_by_name("body").unwrap().as_string::<i32>();
            let number = |text: Option<&str>| {
                let (_, number) = text.unwrap().rsplit_once(' ').unwrap();
                number.parse::<usize>().unwrap()
            };
            out.extend(texts.iter().map(number));
        }
    }
}

#[tokio::test]
async fn a_killed_process_loses_nothing_that_the_archive_took() {
    let root = std::env::temp_dir().join(format!("hallow-killed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let archive = root.join("archive");
    let config = root.join("hallow.toml");
    // Files are only written when it stops, so that all logs wait when it is killed.
    let text = format!(
        r#"
ingress = {{ grpc_addr = "127.0.0.1:0", http_addr = "127.0.0.1:0", admin_addr = "127.0.0.1:0" }}
hot_export.enabled = false
cold_tap = {{ enabled = true, destination = 'file://{}', spool_dir = '{}', flush_interval = "10m" }}
"#,
        archive.display(),
        root.join("spool").display()
    );
    std::fs::write(&config, text).unwrap();
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();

    // It is killed twice while logs come in, the second time also with those of the first.
    let mut taken = Vec::new();
    let mut next = 0;
    for _ in 0..2 {
        let (mut child, url) = start(&config);
        for request in 0..=REQUESTS {
            let numbers = next..next + PER_REQUEST;
            next += PER_REQUEST;
            let texts: Vec<String> = numbers.clone().map(|n| format!("order {n}")).collect();
            let texts: Vec<&[u8]> = texts.iter().map(String::as_bytes).collect();
            let logs = encode_synthetic_logs_batch(b"shop", 9, b"INFO", &texts);
            let sent = client.request(
                Request::post(&url)
                    .header("content-type", "application/x-protobuf")
                    .body(Full::new(Bytes::from(logs)))
                    .unwrap(),
            );
            let sent = tokio::spawn(sent);
            if request == REQUESTS {
                child.kill().unwrap();
            }
            let answer = sent.await.unwrap();
            if answer.is_ok_and(|answer| answer.status() == StatusCode::OK) {
                taken.extend(numbers);
            }
        }
        child.wait().unwrap();
        let mut found = Vec::new();
        stored(&archive, &mut found);
        assert!(found.is_empty());
    }
    assert!(taken.len() >= 2 * REQUESTS * PER_REQUEST);

    // The next one stores what was left behind.
    let (mut child, _) = start(&config);
    let mut found = Vec::new();
    let stop = Command::new("kill").arg(child.id().to_string()).status();
    assert!(stop.unwrap().success());
    assert!(child.wait().unwrap().success());
    stored(&archive, &mut found);
    found.sort_unstable();
    let all = found.len();
    found.dedup();
    assert_eq!(found.len(), all, "some are there twice");
    let is_lost = |number: &&usize| found.binary_search(number).is_err();
    let lost: Vec<&usize> = taken.iter().filter(is_lost).collect();
    assert!(lost.is_empty(), "{} of {} lost", lost.len(), taken.len());
    let _ = std::fs::remove_dir_all(&root);
}

use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

#[test]
fn binary_version_subcommand_succeeds() {
    let output = Command::new(env!("CARGO_BIN_EXE_hallow"))
        .arg("version")
        .output()
        .expect("failed to execute hallow binary");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout utf8");
    assert_eq!(stdout.trim(), hallow::version_banner());
}

#[test]
fn binary_unknown_arg_exits_with_code_2() {
    let output = Command::new(env!("CARGO_BIN_EXE_hallow"))
        .arg("not-a-command")
        .output()
        .expect("failed to execute hallow binary");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr utf8");
    assert!(stderr.contains("not-a-command"));
}

#[cfg(unix)]
#[test]
fn binary_run_starts_and_exits_cleanly_on_sigterm() {
    let cfg_path = std::env::temp_dir().join(format!("hallow-sigterm-{}.toml", std::process::id()));
    fs::write(
        &cfg_path,
        r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"

[arena]
max_trace_mem = "16MiB"
"#,
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_hallow"))
        .args(["run", "-c", cfg_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to spawn hallow run");

    let mut reader = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).expect("read ready line");
    assert!(
        ready_line.contains("listening"),
        "unexpected startup banner: {ready_line}"
    );

    // Send graceful SIGTERM via standard `kill` CLI (zero unsafe libc calls).
    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("kill command");
    assert!(kill_status.success());

    let status = child.wait().expect("wait for hallow exit");
    let _ = fs::remove_file(&cfg_path);
    assert!(
        status.success(),
        "expected exit 0 on graceful SIGTERM, got {status:?}"
    );
}

#[test]
fn binary_run_fails_cleanly_on_port_already_in_use() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied = listener.local_addr().unwrap();

    let cfg_path =
        std::env::temp_dir().join(format!("hallow-port-conflict-{}.toml", std::process::id()));
    fs::write(
        &cfg_path,
        format!(
            "[ingress]\ngrpc_addr = \"{occupied}\"\nhttp_addr = \"127.0.0.1:0\"\nadmin_addr = \"127.0.0.1:0\"\n\n[arena]\nmax_trace_mem = \"16MiB\"\n"
        ),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_hallow"))
        .args(["run", "-c", cfg_path.to_str().unwrap()])
        .output()
        .expect("run hallow with port conflict");
    let _ = fs::remove_file(&cfg_path);
    drop(listener);

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("stderr utf8");
    assert!(stderr.contains("server error"));
}

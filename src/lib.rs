//! Hallow: ultra-fast Rust telemetry router that cuts Datadog, Splunk, and `OTel` bills up to 95%.

#![forbid(unsafe_code)]

pub mod arena;
pub mod bench;
pub mod cardinality;
pub mod cluster;
pub mod cold;
pub mod config;
pub mod destinations;
pub mod exporter;
pub mod framer;
pub mod logs;
pub mod lookup;
pub mod obslog;
pub mod pii;
pub mod pipeline;
pub mod red;
pub mod server;
pub mod sources;
pub mod tape;
pub mod tls;
pub mod wal;
pub mod wire;

use clap::{Parser, Subcommand};
use config::HallowConfig;
use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

/// Crate semantic version from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns the formatted single-line version banner.
pub fn version_banner() -> String {
    format!("hallow {VERSION}")
}

#[derive(Debug, Parser)]
#[command(
    name = "hallow",
    version = VERSION,
    about = "Ultra-fast Rust telemetry router that cuts Datadog, Splunk, and OTel bills up to 95%."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the Hallow OTLP firewall server.
    Run {
        /// Path to TOML configuration file (uses safe defaults if omitted).
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Parse and strictly validate a TOML configuration file, then exit.
    Validate {
        /// Path to TOML configuration file to validate.
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Print Hallow version information.
    Version,
}

/// Minimal CLI entrypoint invoked by `main` and testable end-to-end.
pub fn run<I, W, E>(args: I, stdout: &mut W, stderr: &mut E) -> ExitCode
where
    I: IntoIterator<Item = OsString>,
    W: Write,
    E: Write,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => {
            if err.use_stderr() {
                let _ = write!(stderr, "{err}");
                return ExitCode::from(2);
            }
            if write!(stdout, "{err}").is_err() {
                return ExitCode::FAILURE;
            }
            return ExitCode::SUCCESS;
        }
    };

    match cli.command {
        Command::Version => {
            if writeln!(stdout, "{}", version_banner()).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Command::Validate { config } => match HallowConfig::from_file(&config) {
            Ok(cfg) => {
                if writeln!(
                    stdout,
                    "config OK (grpc={}, http={}, max_trace_mem={}B)",
                    cfg.ingress.grpc_addr,
                    cfg.ingress.http_addr,
                    cfg.arena.max_trace_mem.as_u64()
                )
                .is_err()
                {
                    return ExitCode::FAILURE;
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                let _ = writeln!(stderr, "{err}");
                ExitCode::from(2)
            }
        },
        Command::Run { config } => {
            let loaded = if let Some(ref path) = config {
                HallowConfig::from_file(path)
            } else {
                let cfg = HallowConfig::default();
                cfg.validate().map(|()| cfg)
            };
            let cfg = match loaded {
                Ok(cfg) => cfg,
                Err(err) => {
                    let _ = writeln!(stderr, "{err}");
                    return ExitCode::from(2);
                }
            };
            let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            else {
                let _ = writeln!(stderr, "failed to initialize async runtime");
                return ExitCode::FAILURE;
            };
            match rt.block_on(server::run_until_signal_with_path(cfg, config, stdout)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    let _ = writeln!(stderr, "server error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io;

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn version_subcommand_and_flag_succeed() {
        for args in [&["hallow", "version"][..], &["hallow", "--version"]] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(run(os_args(args), &mut out, &mut err), ExitCode::SUCCESS);
            assert!(String::from_utf8(out).unwrap().contains(VERSION));
            assert!(err.is_empty());
        }
    }

    #[test]
    fn help_succeeds_and_unknown_command_exits_2() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(os_args(&["hallow", "--help"]), &mut out, &mut err),
            ExitCode::SUCCESS
        );
        assert!(String::from_utf8(out).unwrap().contains("validate"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(os_args(&["hallow", "bogus"]), &mut out, &mut err),
            ExitCode::from(2)
        );
        assert!(out.is_empty());
        assert!(!err.is_empty());
    }

    #[test]
    fn validate_and_run_reject_invalid_configs() {
        let dir = std::env::temp_dir();
        let valid_path = dir.join(format!("hallow-valid-{}.toml", std::process::id()));
        let bad_path = dir.join(format!("hallow-bad-{}.toml", std::process::id()));
        fs::write(&valid_path, "[arena]\nmax_trace_mem = \"64MiB\"\n").unwrap();
        fs::write(&bad_path, "[arena]\nmax_trace_mem = \"1MiB\"\n").unwrap();

        let valid_str = valid_path.to_str().unwrap();
        let bad_str = bad_path.to_str().unwrap();

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&["hallow", "validate", "-c", valid_str]),
                &mut out,
                &mut err
            ),
            ExitCode::SUCCESS
        );
        assert!(String::from_utf8(out).unwrap().contains("config OK"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&["hallow", "validate", "-c", bad_str]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(String::from_utf8(err).unwrap().contains("max_trace_mem"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&["hallow", "run", "-c", bad_str]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );

        let _ = fs::remove_file(&valid_path);
        let _ = fs::remove_file(&bad_path);
    }

    #[test]
    fn broken_stdout_returns_failure() {
        let dir = std::env::temp_dir();
        let valid_path = dir.join(format!("hallow-pipe-{}.toml", std::process::id()));
        fs::write(&valid_path, "").unwrap();
        let valid_str = valid_path.to_str().unwrap();

        let mut writer = FailingWriter;
        writer.flush().unwrap();
        let mut err = Vec::new();
        for args in [
            &["hallow", "--help"][..],
            &["hallow", "version"],
            &["hallow", "validate", "-c", valid_str],
        ] {
            assert_eq!(run(os_args(args), &mut writer, &mut err), ExitCode::FAILURE);
        }

        let _ = fs::remove_file(&valid_path);
    }
}

#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    hallow::bench::run_cli(std::env::args_os(), &mut stdout, &mut stderr)
}

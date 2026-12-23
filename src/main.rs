#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    // Do not hold stdio locks for process lifetime: obslog writes stderr from tokio worker threads.
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    hallow::run(std::env::args_os(), &mut stdout, &mut stderr)
}

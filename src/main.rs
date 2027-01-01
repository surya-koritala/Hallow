#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

#[cfg(feature = "hw-accel")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// The allocator keeps freed memory for a second or more, and Linux counts it towards the memory
/// limit. With a small one, start again with an allocator that gives it back soon. It only takes
/// that from the environment, before `main`.
#[cfg(all(feature = "hw-accel", target_os = "linux"))]
fn give_back_freed_memory() {
    use std::os::unix::process::CommandExt as _;
    const SETTING: &str = "MIMALLOC_PURGE_DELAY";
    // At once is safest, but what is used again right away costs more than twice the time then.
    const AT_ONCE_BELOW: u64 = 512 * 1024 * 1024;
    let mut args = std::env::args_os();
    let name = args.next().unwrap_or_default();
    let mut args = args.peekable();
    if args.peek().is_some_and(|command| command == "run")
        && std::env::var_os(SETTING).is_none()
        && let Some(limit) = hallow::doctor::small_memory_limit()
        && let Ok(program) = std::env::current_exe()
    {
        let milliseconds = if limit < AT_ONCE_BELOW { "0" } else { "10" };
        let mut again = std::process::Command::new(program);
        again.arg0(name).args(args).env(SETTING, milliseconds);
        // (this only returns if it fails, and then the memory is all that is lost)
        let _ = again.exec();
    }
}

fn main() -> ExitCode {
    #[cfg(all(feature = "hw-accel", target_os = "linux"))]
    give_back_freed_memory();
    if std::env::args_os()
        .nth(1)
        .is_some_and(|command| command == "run")
    {
        hallow::control::upgrade::start_newest();
    }
    // Do not hold stdio locks for process lifetime: obslog writes stderr from tokio worker threads.
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    hallow::run(std::env::args_os(), &mut stdout, &mut stderr)
}

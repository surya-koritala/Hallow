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

/// A Windows service: its folder is `%ProgramData%\Hallow`, and `logs\hallow.log` in it gets what
/// a console would show.
#[cfg(windows)]
fn run_as_service() -> u32 {
    const MOST_LOG_BYTES: u64 = 16 * 1024 * 1024;
    let folder = hallow::config::program_data();
    let logs = folder.join("logs");
    let log = logs.join("hallow.log");
    let ready = std::fs::create_dir_all(&logs).and_then(|()| {
        if std::fs::metadata(&log).is_ok_and(|log| log.len() > MOST_LOG_BYTES) {
            std::fs::rename(&log, logs.join("hallow.log.1"))?;
        }
        let mut options = std::fs::OpenOptions::new();
        winevents::service::write_to(options.create(true).append(true).open(&log)?)?;
        // (Windows starts services in its own folder)
        std::env::set_current_dir(&folder)
    });
    if ready.is_err() {
        return 1;
    }
    let code = hallow::run(std::env::args_os(), &mut io::stdout(), &mut io::stderr());
    u32::from(code != ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    #[cfg(all(feature = "hw-accel", target_os = "linux"))]
    give_back_freed_memory();
    #[cfg(windows)]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|command| command == "run" || command == "leader")
    {
        match winevents::service::start(run_as_service, hallow::stop::ask_to_stop) {
            Ok(false) => {}
            Ok(true) => return ExitCode::SUCCESS,
            Err(_) => return ExitCode::FAILURE,
        }
    }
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

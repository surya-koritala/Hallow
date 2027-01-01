//! Lets a program run as a Windows service.

use crate::win_error;
use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::IntoRawHandle as _;
use std::ptr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicPtr, Ordering};
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT,
    ERROR_SERVICE_SPECIFIC_ERROR, GetLastError, NO_ERROR,
};
use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};

/// How long Windows waits for the program to stop.
const STOP_WAIT_MS: u32 = 60_000;

struct Program {
    /// Returns 0 if all went well.
    run: fn() -> u32,
    stop: fn(),
}

static PROGRAM: OnceLock<Program> = OnceLock::new();
static STATUS: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

/// If the service manager of Windows started this process, call `run` for it and return `true` when
/// that is over. `stop` has to make `run` return. Otherwise this returns `false` at once.
///
/// # Errors
/// If the service manager does not answer as it should.
pub fn start(run: fn() -> u32, stop: fn()) -> io::Result<bool> {
    if PROGRAM.set(Program { run, stop }).is_err() {
        return Err(io::Error::other("the service runs already"));
    }
    // (a process with one service needs no name for it)
    let mut name = [0u16];
    let services = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: The table ends with an empty entry and lives until the call returns.
    if unsafe { StartServiceCtrlDispatcherW(services.as_ptr()) } != 0 {
        return Ok(true);
    }
    // SAFETY: No other call came in between.
    match unsafe { GetLastError() } {
        ERROR_FAILED_SERVICE_CONTROLLER_CONNECT => Ok(false),
        code => Err(win_error(code)),
    }
}

/// What the program writes to its console goes to this file, because a service has no console.
///
/// # Errors
/// If Windows refuses the handle.
pub fn write_to(file: File) -> io::Result<()> {
    let handle = file.into_raw_handle();
    for console in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: The handle is open, and nobody closes it.
        if unsafe { SetStdHandle(console, handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

unsafe extern "system" fn service_main(_count: u32, _arguments: *mut *mut u16) {
    let Some(program) = PROGRAM.get() else { return };
    let name = [0u16];
    // SAFETY: The name ends with 0, and the handler needs no context.
    let status =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(on_control), ptr::null()) };
    if status.is_null() {
        return;
    }
    STATUS.store(status, Ordering::Release);
    tell(SERVICE_RUNNING, 0);
    let code = (program.run)();
    tell(SERVICE_STOPPED, code);
}

unsafe extern "system" fn on_control(
    control: u32,
    _event: u32,
    _data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            tell(SERVICE_STOP_PENDING, 0);
            if let Some(program) = PROGRAM.get() {
                (program.stop)();
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

/// Tell the service manager how the service is. `code` is not 0 if it failed.
fn tell(state: SERVICE_STATUS_CURRENT_STATE, code: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if code == 0 {
            NO_ERROR
        } else {
            ERROR_SERVICE_SPECIFIC_ERROR
        },
        dwServiceSpecificExitCode: code,
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_STOP_PENDING {
            STOP_WAIT_MS
        } else {
            0
        },
    };
    // SAFETY: The handle is the one of this service, and Windows only reads the status.
    unsafe { SetServiceStatus(STATUS.load(Ordering::Acquire), &raw const status) };
}

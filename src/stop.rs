//! How to stop Hallow on systems without signals. The Windows service uses it.

use tokio::sync::Notify;

static ASKED: Notify = Notify::const_new();

/// Ends the running server, leader or operator, as Ctrl-C does.
pub fn ask_to_stop() {
    ASKED.notify_one();
}

/// Waits for Ctrl-C or [`ask_to_stop`].
pub(crate) async fn told_to_stop() {
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = ASKED.notified() => {}
    }
}

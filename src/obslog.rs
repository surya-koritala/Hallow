//! Zero-dependency structured JSON operational logger (`stderr`) for SRE visibility
//! (`#![forbid(unsafe_code)]`, atomic level filtering, lock-free failure rate-limiting).

use crate::config::LogLevel;
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static ACTIVE_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);
static RATE_LIMIT_MS: AtomicU64 = AtomicU64::new(1_000);

/// Configure the global operational log level atomically (safe for live reload).
pub fn set_level(level: LogLevel) {
    ACTIVE_LEVEL.store(level as u8, Ordering::Relaxed);
}

/// Configure the global minimum interval (ms) for rate-limited hot-path failure alerts.
pub fn set_rate_limit_ms(ms: u64) {
    RATE_LIMIT_MS.store(ms, Ordering::Relaxed);
}

/// Read the active operational log level.
#[inline]
pub fn current_level() -> LogLevel {
    match ACTIVE_LEVEL.load(Ordering::Relaxed) {
        0 => LogLevel::Off,
        1 => LogLevel::Error,
        2 => LogLevel::Warn,
        4 => LogLevel::Debug,
        _ => LogLevel::Info,
    }
}

/// Fast-path atomic level check (~0.5ns when filtered out).
#[inline]
pub fn is_enabled(level: LogLevel) -> bool {
    let lvl = level as u8;
    lvl > 0 && lvl <= ACTIVE_LEVEL.load(Ordering::Relaxed)
}

/// Lock-free per-callsite rate limiter preventing stderr floods during upstream outages or attacks.
#[derive(Debug, Default)]
pub struct RateLimitedLog {
    last_logged_ms: AtomicU64,
}

impl RateLimitedLog {
    /// Construct a fresh rate-limited log gate.
    pub const fn new() -> Self {
        Self {
            last_logged_ms: AtomicU64::new(0),
        }
    }

    /// Returns `true` if enough time (`RATE_LIMIT_MS`) has elapsed since the previous emission.
    #[inline]
    pub fn should_log(&self, now_ms: u64) -> bool {
        let min_gap = RATE_LIMIT_MS.load(Ordering::Relaxed);
        if min_gap == 0 {
            return true;
        }
        let prev = self.last_logged_ms.load(Ordering::Relaxed);
        if prev != 0 && now_ms.saturating_sub(prev) < min_gap {
            return false;
        }
        self.last_logged_ms
            .compare_exchange(prev, now_ms.max(1), Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }

    /// Emit a structured JSON log event if level is enabled and rate limit allows.
    pub fn emit(&self, level: LogLevel, event: &str, fields: &[(&str, &str)]) {
        if !is_enabled(level) {
            return;
        }
        let now_ms = unix_now_ms();
        if self.should_log(now_ms) {
            write_event_line(now_ms, level, event, fields);
        }
    }
}

/// Emit a single-line structured JSON operational log event to `stderr` if `level` is enabled.
pub fn log_event(level: LogLevel, event: &str, fields: &[(&str, &str)]) {
    if !is_enabled(level) {
        return;
    }
    write_event_line(unix_now_ms(), level, event, fields);
}

fn write_event_line(ts_ms: u64, level: LogLevel, event: &str, fields: &[(&str, &str)]) {
    let line = format_json_event(ts_ms, level, event, fields);
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_all(line.as_bytes());
}

/// Format an RFC-8259 compliant single-line JSON log record terminated by `\n`.
pub fn format_json_event(
    ts_ms: u64,
    level: LogLevel,
    event: &str,
    fields: &[(&str, &str)],
) -> String {
    let mut out = String::with_capacity(96 + fields.len() * 32);
    let _ = write!(
        out,
        "{{\"ts_ms\":{ts_ms},\"level\":\"{}\",\"event\":",
        level.as_str()
    );
    push_json_string(&mut out, event);
    for &(k, v) in fields {
        out.push(',');
        push_json_string(&mut out, k);
        out.push(':');
        push_json_string(&mut out, v);
    }
    out.push_str("}\n");
    out
}

fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[inline]
fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_event_escapes_all_control_and_quote_characters_cleanly() {
        let line = format_json_event(
            1_700_000_000_123,
            LogLevel::Warn,
            "hot_export_failed",
            &[
                ("signal", "traces"),
                ("detail", "bad \"quote\" \\ slash\nline2\r\t\x07"),
            ],
        );
        assert!(line.ends_with('\n'));
        assert!(line.starts_with(
            "{\"ts_ms\":1700000000123,\"level\":\"warn\",\"event\":\"hot_export_failed\""
        ));
        assert!(line.contains("\"signal\":\"traces\""));
        assert!(line.contains(r#""detail":"bad \"quote\" \\ slash\nline2\r\t\u0007""#));
    }

    #[test]
    fn level_filtering_and_rate_limiter_behave_accurately() {
        let prev = current_level();
        set_level(LogLevel::Off);
        assert_eq!(current_level(), LogLevel::Off);
        assert!(!is_enabled(LogLevel::Error));
        log_event(LogLevel::Error, "suppressed", &[]);

        set_level(LogLevel::Error);
        assert_eq!(current_level(), LogLevel::Error);
        assert!(is_enabled(LogLevel::Error));
        assert!(!is_enabled(LogLevel::Warn));

        set_level(LogLevel::Warn);
        assert_eq!(current_level(), LogLevel::Warn);
        assert!(is_enabled(LogLevel::Warn));
        assert!(!is_enabled(LogLevel::Info));

        set_level(LogLevel::Debug);
        assert_eq!(current_level(), LogLevel::Debug);
        assert!(is_enabled(LogLevel::Debug));

        let gate = RateLimitedLog::new();
        set_rate_limit_ms(1_000);
        assert!(gate.should_log(10_000));
        assert!(!gate.should_log(10_500));
        assert!(gate.should_log(11_000));

        set_rate_limit_ms(0);
        assert!(gate.should_log(11_001));
        gate.emit(LogLevel::Debug, "unit_test_event", &[("ok", "true")]);
        log_event(LogLevel::Debug, "unit_test_direct", &[("ok", "true")]);

        set_rate_limit_ms(1_000);
        set_level(prev);
    }
}

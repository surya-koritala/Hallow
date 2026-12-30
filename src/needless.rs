//! Logs that people rarely need where they pay for them: `is_health_check`, `is_static_file` and
//! `is_debug` in filters. The console proposes rules with these.

use crate::pipeline::text_regex;
use regex_automata::meta::Regex;
use std::sync::LazyLock;

/// Where the path of a request starts, in the log of a web server or in JSON. These patterns only have
/// ASCII, so they are fast.
const PATH: &str = r#"(?:(?:GET|HEAD) |"(?:path|uri|url|request|request_uri|target|http\.target|http\.path|url\.path)" *: *"(?:GET |HEAD )?)"#;
const HEALTH: &str = r#"[!#->@-~]*/(?:healthz?|health[-_]?checks?|livez|readyz|liveness|readiness|ping|heartbeat)(?:/(?:live|ready|liveness|readiness))?/?[ ?"]|kube-probe/|ELB-HealthChecker/|GoogleHC/"#;
const FILE: &str = r#"[!#->@-~]+\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot)(?:\?[!#-~]*)?[ "]"#;
const REQUEST: &str = r"\b(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) /";
/// A status of 400 or more (443 is a port), or a level that says so.
const WRONG: &str = r#"\b(?:4[0-35-9][0-9]|44[0-24-9]|5[0-9][0-9])\b|"(?:level|lvl|severity|log_?level)" *: *"(?:warn|err|crit|fatal|alert|emerg|panic)"#;
const DEBUG: &str = r#""(?:level|lvl|severity|log_?level)" *: *"(?:debug|trace)""#;

/// (`None` cannot happen, see the test)
type Pattern = LazyLock<Option<Regex>>;

fn read(pattern: &str) -> Option<Regex> {
    text_regex(&format!("(?i){pattern}")).ok()
}

fn fits(pattern: &Pattern, text: &[u8]) -> bool {
    pattern.as_ref().is_some_and(|regex| regex.is_match(text))
}

/// Whether a log has the status or the level of a problem.
pub(crate) fn went_wrong(text: &[u8]) -> bool {
    static IS: Pattern = LazyLock::new(|| read(WRONG));
    fits(&IS, text)
}

/// Whether a log is of a request that asks if a service is up, and that went fine.
pub(crate) fn is_health_check(text: &[u8]) -> bool {
    static IS: Pattern = LazyLock::new(|| read(&format!("{PATH}{HEALTH}")));
    fits(&IS, text) && !went_wrong(text)
}

/// Whether a log is of a request for a picture, a style or a script, and that went fine.
pub(crate) fn is_static_file(text: &[u8]) -> bool {
    static IS: Pattern = LazyLock::new(|| read(&format!("{PATH}{FILE}")));
    fits(&IS, text) && !went_wrong(text)
}

/// Whether a log in JSON has the level debug or trace.
pub(crate) fn is_debug(text: &[u8]) -> bool {
    static IS: Pattern = LazyLock::new(|| read(DEBUG));
    fits(&IS, text)
}

/// Whether a log is of a request to a web server.
pub(crate) fn is_request(text: &[u8]) -> bool {
    static IS: Pattern = LazyLock::new(|| read(REQUEST));
    fits(&IS, text)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_patterns_can_be_read_without_unicode() {
        let ascii = regex_automata::util::syntax::Config::new().unicode(false);
        for pattern in [HEALTH, FILE, REQUEST, WRONG, DEBUG] {
            let pattern = format!("(?i){PATH}{pattern}");
            let regex = Regex::builder().syntax(ascii).build(&pattern);
            assert!(regex.is_ok(), "{pattern}");
        }
    }

    #[test]
    fn only_what_went_fine_is_needless() {
        let web = |path: &str, status: u16| {
            format!(
                r#"10.0.0.7 - - [30/Dec/2026:10:00:01 +0000] "GET {path} HTTP/1.1" {status} 612"#
            )
        };
        for (text, health, file) in [
            (web("/healthz", 200), true, false),
            (web("/api/health?full=1", 204), true, false),
            (web("/health/ready", 200), true, false),
            (web("/x", 200) + " kube-probe/1.31", true, false),
            (
                r#"{"path": "/readyz","status":200}"#.to_owned(),
                true,
                false,
            ),
            (web("/healthz", 503), false, false),
            (web("/healthy-food", 200), false, false),
            (web("/live?channel=4", 200), false, false),
            (
                r#"{"path":"/readyz","level":"error"}"#.to_owned(),
                false,
                false,
            ),
            (web("/main.css", 200), false, true),
            (web("/a/logo.svg?v=3", 304), false, true),
            (r#"{"url":"/a.woff2","status":200}"#.to_owned(), false, true),
            (web("/main.css", 404), false, false),
            (web("/api/orders", 200), false, false),
            ("we saw /healthz".to_owned(), false, false),
        ] {
            let found = (
                is_health_check(text.as_bytes()),
                is_static_file(text.as_bytes()),
            );
            assert_eq!(found, (health, file), "{text}");
        }
        assert!(is_request(web("/api/orders", 200).as_bytes()));
        assert!(!is_request(b"GET ready"));
        assert!(is_debug(br#"{"level": "DEBUG","msg":"x"}"#));
        assert!(!is_debug(br#"{"level":"info","msg":"a debug level"}"#));
    }
}

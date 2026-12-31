//! Log types that the user makes, each with one line that says how its logs are written.

use super::{Confirmed, LogTypeDef, ProcessorDef};
use serde::Deserialize;
use std::fmt::Write as _;

/// A type of the user, for logs of one service that are written alike.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OwnType {
    /// Its name, which its logs get as `hallow.log_type`.
    pub name: String,
    /// The service of its logs. Empty means all.
    pub service: String,
    /// How they are written, such as `charge of <user.email> took <duration_ms:number> ms`.
    /// `<name>` is one word, `<name:number>` a number, and `<name:text>` may have spaces. A part
    /// with the name `_` is not kept. `<<` stands for `<` itself.
    pub pattern: String,
}

/// How many letters a pattern needs that are the same in all logs.
const LEAST_LETTERS: usize = 4;

impl OwnType {
    /// The steps that read a log of this type.
    ///
    /// # Errors
    /// When the name or the pattern cannot be used.
    pub(super) fn definition(&self) -> Result<LogTypeDef, String> {
        let name = self.name.trim();
        let is_usable =
            |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.');
        if !(1..=64).contains(&name.len())
            || !name.bytes().all(is_usable)
            || name == Confirmed::NONE
        {
            return Err(format!(
                "'{name}' cannot be the name of a log type. Use small letters, digits, - _ and ."
            ));
        }
        let (rule, fields) = self
            .rule()
            .map_err(|e| format!("the pattern of log type '{name}' {e}"))?;
        let mut processors = vec![ProcessorDef::GrokParser {
            name: String::new(),
            enabled: true,
            source: "message".to_owned(),
            support_rules: String::new(),
            match_rules: rule,
        }];
        let sources = |names: [&str; 2]| {
            let of = fields.iter().filter(|field| names.contains(field));
            of.map(|field| (*field).to_owned()).collect::<Vec<_>>()
        };
        let (level, trace_id) = (sources(["level", "severity"]), sources(["trace_id", ""]));
        if !level.is_empty() {
            processors.push(ProcessorDef::StatusRemapper {
                name: String::new(),
                enabled: true,
                sources: level,
            });
        }
        if !trace_id.is_empty() {
            processors.push(ProcessorDef::TraceIdRemapper {
                name: String::new(),
                enabled: true,
                sources: trace_id,
            });
        }
        Ok(LogTypeDef {
            id: name.to_owned(),
            name: name.to_owned(),
            upstream_repo: String::new(),
            upstream_commit: String::new(),
            upstream_path: String::new(),
            license: String::new(),
            sources: Vec::new(),
            detect_literals: Vec::new(),
            detect_least: 0,
            json_hint: false,
            processors,
            unsupported_processors: Vec::new(),
        })
    }

    /// The pattern as a grok rule, and the names of its fields.
    fn rule(&self) -> Result<(String, Vec<&str>), &'static str> {
        let mut rule = "own ".to_owned();
        let (mut fields, mut letters, mut after_part) = (Vec::new(), 0, false);
        let mut rest = self.pattern.trim();
        while let Some(next) = rest.chars().next() {
            if next == '<' && !rest.starts_with("<<") {
                let (part, after) = rest[1..].split_once('>').ok_or("has < without >")?;
                let (name, kind) = part.split_once(':').unwrap_or((part, "word"));
                let matcher = match kind {
                    "word" => "notSpace",
                    "number" => "number",
                    "text" => "data",
                    _ => return Err("has a part that is no word, number or text"),
                };
                if after_part {
                    return Err("needs some text between two parts");
                }
                if name == "_" {
                    let _ = write!(rule, "%{{{matcher}}}");
                } else if !is_field_name(name) {
                    return Err("has a field without a usable name");
                } else if fields.contains(&name) {
                    return Err("has two fields of the same name");
                } else {
                    let _ = write!(rule, "%{{{matcher}:{name}}}");
                    fields.push(name);
                }
                (rest, after_part) = (after, true);
                continue;
            }
            if next.is_control() {
                return Err("has to be one line");
            }
            if "\\.+*?()[]{}^$|".contains(next) {
                rule.push('\\');
            }
            rule.push(next);
            letters += usize::from(next.is_alphabetic());
            after_part = false;
            rest = &rest[if next == '<' { 2 } else { next.len_utf8() }..];
        }
        if letters < LEAST_LETTERS {
            return Err("needs words that are the same in all of its logs");
        }
        Ok((rule, fields))
    }
}

fn is_field_name(name: &str) -> bool {
    let in_name = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'@');
    let mut parts = name.split('.');
    name.len() <= 100 && parts.all(|part| !part.is_empty() && part.bytes().all(in_name))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn own(name: &str, pattern: &str) -> OwnType {
        OwnType {
            name: name.to_owned(),
            pattern: pattern.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn a_pattern_becomes_a_rule() {
        let of = |pattern: &str| own("a", pattern).rule().map(|(rule, _)| rule);
        assert_eq!(
            of("<_> paid (<user.email>) in <ms:number> ms: <why:text>").unwrap(),
            r"own %{notSpace} paid \(%{notSpace:user.email}\) in %{number:ms} ms: %{data:why}"
        );
        assert_eq!(of("a << b, 100% done").unwrap(), "own a < b, 100% done");
        for (pattern, why) in [
            ("paid by <user", "without >"),
            ("paid by <user:email>", "no word"),
            ("paid by <>", "usable name"),
            ("paid by <a..b>", "usable name"),
            ("paid by <a} b>", "usable name"),
            ("paid by <a><b>", "between"),
            ("paid by <a> or <a>", "same name"),
            ("<a> <b>: <c>", "the same in all"),
            ("paid\nby <a>", "one line"),
            ("", "the same in all"),
        ] {
            assert!(of(pattern).unwrap_err().contains(why), "{pattern}");
        }
    }

    #[test]
    fn a_name_is_easy_to_type() {
        for name in [
            "",
            "none",
            "Billing",
            "a b",
            "\u{e9}t\u{e9}",
            &"a".repeat(65),
        ] {
            assert!(own(name, "paid by <a>").definition().is_err(), "{name}");
        }
        assert!(own("billing-paid.v2", "paid by <a>").definition().is_ok());
    }
}

//! What logs look like where they arrive: the names of their fields, and the dates and fields in the
//! names of indexes, topics and folders. They stay as the other tool made them, so that searches and
//! dashboards go on.

use super::vrl::Names;
use super::{MigratedDest, toml_quote};

/// The names in Hallow of what logs of a source of Vector have, and the names there.
pub(super) fn of_vector(kind: &str) -> Names {
    let mut names = Names::new(match kind {
        "file" => &[("log.file.path", "file"), ("host.name", "host")],
        "kubernetes_logs" => &[
            ("log.file.path", "file"),
            ("log.iostream", "stream"),
            ("k8s.namespace.name", "kubernetes.pod_namespace"),
            ("k8s.pod.name", "kubernetes.pod_name"),
            ("k8s.pod.uid", "kubernetes.pod_uid"),
            ("k8s.container.name", "kubernetes.container_name"),
            ("k8s.node.name", "kubernetes.pod_node_name"),
            ("host.name", ""),
        ],
        "docker_logs" => &[
            ("log.iostream", "stream"),
            ("host.name", "host"),
            ("log.file.path", ""),
        ],
        "syslog" | "socket" => &[
            ("app_name", "appname"),
            ("proc_id", "procid"),
            ("msg_id", "msgid"),
            ("syslog.facility", "facility"),
            ("syslog.severity", ""),
            ("severity", "severity"),
            ("syslog.version", "version"),
            ("syslog.priority", ""),
        ],
        "journald" => &[
            ("journald.unit", "_SYSTEMD_UNIT"),
            ("journald.priority", "PRIORITY"),
            ("syslog.identifier", "SYSLOG_IDENTIFIER"),
            ("process.pid", "_PID"),
            ("host.name", "host"),
            ("journald.cursor", "__CURSOR"),
        ],
        "kafka" => &[
            ("kafka.topic", "topic"),
            ("kafka.partition", "partition"),
            ("kafka.offset", "offset"),
            ("kafka.key", "message_key"),
        ],
        "splunk_hec" => &[
            ("splunk.source", "splunk_source"),
            ("splunk.sourcetype", "splunk_sourcetype"),
            ("splunk.index", "splunk_index"),
        ],
        "datadog_agent" | "datadog_logs" => &[
            ("host", "hostname"),
            ("service", "service"),
            ("severity", "status"),
            ("dd.source", "ddsource"),
            ("dd.tags", "ddtags"),
        ],
        "opentelemetry" => &[("severity", "severity_text")],
        "nats" => &[("nats.subject", "subject"), ("nats.reply", "")],
        "fluent" => &[("fluent.tag", "tag")],
        _ => &[],
    });
    names.set("body", "message");
    names.is_nested = kind == "opentelemetry";
    names
}

impl MigratedDest {
    /// Each log is a JSON object with the names that it had there. `time` is what its time is
    /// called.
    pub(super) fn keep_names(&mut self, names: &Names, time: &str) {
        let part = |name: &str| {
            let found = names.fields.iter().find(|(ours, _)| ours == name);
            found.map_or("", |(_, theirs)| theirs)
        };
        let mut all = vec![
            ("time", time),
            ("text", part("body")),
            ("service", part("service")),
            ("severity", part("severity")),
        ];
        all.extend(other_names(names));
        self.set_names(&all);
    }

    /// Other names for fields, but not for the text and what else each log has.
    pub(super) fn keep_names_of_fields(&mut self, names: &Names) {
        let all: Vec<(&str, &str)> = other_names(names).collect();
        self.set_names(&all);
    }

    pub(super) fn set_names(&mut self, all: &[(&str, &str)]) {
        let mut names: Vec<(&str, &str)> = Vec::new();
        for (ours, theirs) in all {
            // (two cannot have the same name)
            let is_taken = names.iter().any(|(_, known)| known == theirs);
            if theirs.is_empty() || !is_taken {
                names.push((ours, theirs));
            }
        }
        let key = |name: &str| {
            let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
            if name.chars().all(is_word) {
                name.to_owned()
            } else {
                toml_quote(name)
            }
        };
        let pairs = names
            .iter()
            .map(|(ours, theirs)| format!("{} = {}", key(ours), toml_quote(theirs)));
        let pairs: Vec<String> = pairs.collect();
        if !pairs.is_empty() {
            let table = format!("{{ {} }}", pairs.join(", "));
            self.more.push(("names", table));
        }
    }

    /// The labels of its streams in Loki.
    pub(super) fn set_labels(&mut self, labels: &[(String, String)]) {
        let pairs = labels
            .iter()
            .map(|(name, value)| format!("{name} = {}", toml_quote(value)));
        let pairs: Vec<String> = pairs.collect();
        if !pairs.is_empty() {
            self.more
                .push(("labels", format!("{{ {} }}", pairs.join(", "))));
        }
    }

    pub(super) fn fields_at(&mut self, place: &str) {
        self.more.push(("attributes_field", toml_quote(place)));
    }

    /// Put the fields that say where a log is from into an object of their own.
    pub(super) fn resource_at(&mut self, place: &str) {
        self.more.push(("resource_field", toml_quote(place)));
    }
}

/// The fields that have another name there.
fn other_names(names: &Names) -> impl Iterator<Item = (&str, &str)> {
    let fields = names.fields.iter();
    let fields = fields.map(|(ours, theirs)| (ours.as_str(), theirs.as_str()));
    let is_part = |name: &str| matches!(name, "body" | "service" | "severity");
    fields.filter(move |(ours, theirs)| !is_part(ours) && ours != theirs)
}

/// The start of a place that Hallow fills in for each log, until the variables of the machine, which
/// look the same, are done.
pub(super) const PLACE: &str = "\u{e000}{";

pub(super) fn place(name: &str) -> String {
    format!("{PLACE}{name}}}")
}

/// `app-%Y.%m.%d` and `{{ service }}` in the words of Hallow. `None` if a part has no match there.
pub(super) fn template(text: &str, field_of: impl Fn(&str) -> String) -> Option<String> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("{{") {
        out.push_str(&with_times(&rest[..at]));
        let end = at + rest[at..].find("}}")?;
        let field = rest[at + 2..end].trim();
        let field = field.trim_start_matches('.').replace('"', "");
        if field.is_empty() || field.contains([' ', '(', '|', '{', '}']) {
            return None;
        }
        out.push_str(&place(&field_of(&field)));
        rest = &rest[end + 2..];
    }
    out.push_str(&with_times(rest));
    Some(out)
}

/// Each folder gets one place for a time, from its first `%` to its last.
pub(super) fn with_times(text: &str) -> String {
    let each = text.split('/').map(|folder| {
        let Some(start) = folder.find('%') else {
            return folder.to_owned();
        };
        let last = folder.rfind('%').unwrap_or(start);
        // (`%-d` is a day without a zero)
        let form = folder[last + 1..].trim_start_matches(['-', '_', '0']);
        let letter = form.chars().next().map_or(0, char::len_utf8);
        let end = folder.len() - form.len() + letter;
        let (before, time, after) = (&folder[..start], &folder[start..end], &folder[end..]);
        format!("{before}{}{after}", place(&format!("time:{time}")))
    });
    each.collect::<Vec<_>>().join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_fields_in_names_stay() {
        let names = of_vector("kubernetes_logs");
        let of = |text: &str| Some(template(text, |field| names.of(field))?.replace(PLACE, "${"));
        for (theirs, ours) in [
            ("logs", "logs"),
            ("app-%Y.%m.%d", "app-${time:%Y.%m.%d}"),
            ("%F", "${time:%F}"),
            ("day-%-d-x", "day-${time:%-d}-x"),
            (
                "raw/date=%F/{{ kubernetes.pod_namespace }}/%H",
                "raw/date=${time:%F}/${k8s.namespace.name}/${time:%H}",
            ),
            (
                "{{service}}-{{ .team }}-%Y",
                "${service}-${team}-${time:%Y}",
            ),
            ("a-${ENV}", "a-${ENV}"),
        ] {
            assert_eq!(of(theirs).as_deref(), Some(ours), "{theirs}");
        }
        for theirs in ["{{ a", "{{ now() }}", "{{ }}"] {
            assert_eq!(of(theirs), None, "{theirs}");
        }
    }
}

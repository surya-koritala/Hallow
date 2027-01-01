//! The settings of another tool, whether they were YAML, JSON or TOML.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::Path;
use yaml_rust2::{Yaml, YamlLoader};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Val {
    Map(Vec<(String, Self)>),
    Seq(Vec<Self>),
    Scalar(String),
}

impl Val {
    /// The end of the name says what it is. Without one it is what can be read.
    pub(super) fn of_file(path: &Path, text: &str) -> Result<Self, String> {
        match path.extension().and_then(|kind| kind.to_str()) {
            Some("toml") => Self::from_toml(text),
            Some("yaml" | "yml" | "json") => Self::from_yaml(text),
            _ => Self::from_toml(text).or_else(|not_toml| {
                let val = Self::from_yaml(text);
                // (nearly every text is YAML)
                match val {
                    Ok(val) if val.as_scalar().is_none() => Ok(val),
                    Err(not_yaml) if !text.contains(" = ") => Err(not_yaml),
                    _ => Err(not_toml),
                }
            }),
        }
    }

    fn from_yaml(text: &str) -> Result<Self, String> {
        let mut docs = YamlLoader::load_from_str(text)
            .map_err(|err| format!("failed to parse YAML: {err}"))?;
        if docs.is_empty() {
            return Err("the YAML document is empty".to_owned());
        }
        Ok(docs.swap_remove(0).into())
    }

    fn from_toml(text: &str) -> Result<Self, String> {
        let root: toml::Table =
            toml::from_str(text).map_err(|err| format!("failed to parse TOML: {err}"))?;
        Ok(toml::Value::Table(root).into())
    }

    pub(super) fn as_map(&self) -> Option<&[(String, Self)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    pub(super) fn as_seq(&self) -> Option<&[Self]> {
        match self {
            Self::Seq(items) => Some(items),
            _ => None,
        }
    }

    pub(super) fn as_scalar(&self) -> Option<&str> {
        match self {
            Self::Scalar(text) => Some(text),
            _ => None,
        }
    }

    pub(super) fn get(&self, key: &str) -> Option<&Self> {
        let mut entries = self.as_map()?.iter();
        let found = entries.find(|(name, _)| name.eq_ignore_ascii_case(key));
        found.map(|(_, val)| val)
    }

    pub(super) fn get_str(&self, key: &str) -> Option<String> {
        self.get(key)?.text()
    }

    pub(super) fn get_str_list(&self, key: &str) -> Vec<String> {
        self.get(key).map(Self::texts).unwrap_or_default()
    }

    /// A text or number that is not empty.
    pub(super) fn text(&self) -> Option<String> {
        let text = self.as_scalar()?.trim();
        (!text.is_empty()).then(|| text.to_owned())
    }

    /// A list, or one text with commas.
    pub(super) fn texts(&self) -> Vec<String> {
        match self {
            Self::Seq(items) => items.iter().filter_map(Self::text).collect(),
            Self::Scalar(text) => super::split_csv_values(text),
            Self::Map(_) => Vec::new(),
        }
    }

    /// This with what `more` has. Where both have a map, the result has the entries of both.
    pub(super) fn merged(self, more: Self) -> Self {
        self.with(more, false)
    }

    /// The same, but a list of `more` stands in the place of the one that was there.
    pub(super) fn changed_by(self, more: Self) -> Self {
        self.with(more, true)
    }

    fn with(self, more: Self, is_change: bool) -> Self {
        match (self, more) {
            (Self::Map(mut entries), Self::Map(more)) => {
                for (name, val) in more {
                    match entries.iter_mut().find(|(known, _)| *known == name) {
                        Some((_, known)) => {
                            let old = std::mem::replace(known, Self::Seq(Vec::new()));
                            *known = old.with(val, is_change);
                        }
                        None => entries.push((name, val)),
                    }
                }
                Self::Map(entries)
            }
            (Self::Seq(mut items), Self::Seq(more)) if !is_change => {
                items.extend(more);
                Self::Seq(items)
            }
            (_, new) => new,
        }
    }
}

impl From<Yaml> for Val {
    fn from(yaml: Yaml) -> Self {
        match yaml {
            Yaml::Real(text) | Yaml::String(text) => Self::Scalar(text),
            Yaml::Integer(number) => Self::Scalar(number.to_string()),
            Yaml::Boolean(value) => Self::Scalar(value.to_string()),
            Yaml::Array(items) => Self::Seq(items.into_iter().map(Self::from).collect()),
            Yaml::Hash(entries) => {
                let mut map = Vec::with_capacity(entries.len());
                let mut merged = Vec::new();
                for (key, val) in entries {
                    let (key, val) = (Self::from(key), Self::from(val));
                    let Self::Scalar(key) = key else { continue };
                    match val {
                        // `<<: *base`
                        Self::Map(base) if key == "<<" => merged.extend(base),
                        Self::Seq(bases) if key == "<<" => {
                            let maps = bases.into_iter().filter_map(|base| match base {
                                Self::Map(base) => Some(base),
                                _ => None,
                            });
                            merged.extend(maps.flatten());
                        }
                        val => map.push((key, val)),
                    }
                }
                for (key, val) in merged {
                    if !map.iter().any(|(known, _)| *known == key) {
                        map.push((key, val));
                    }
                }
                Self::Map(map)
            }
            // (`otlp:` with nothing after it is a receiver with no settings)
            Yaml::Null | Yaml::Alias(_) | Yaml::BadValue => Self::Map(Vec::new()),
        }
    }
}

impl From<toml::Value> for Val {
    fn from(value: toml::Value) -> Self {
        match value {
            toml::Value::String(text) => Self::Scalar(text),
            toml::Value::Integer(number) => Self::Scalar(number.to_string()),
            toml::Value::Float(number) => Self::Scalar(number.to_string()),
            toml::Value::Boolean(value) => Self::Scalar(value.to_string()),
            toml::Value::Datetime(time) => Self::Scalar(time.to_string()),
            toml::Value::Array(items) => Self::Seq(items.into_iter().map(Self::from).collect()),
            toml::Value::Table(table) => {
                let entries = table.into_iter();
                Self::Map(entries.map(|(key, val)| (key, Self::from(val))).collect())
            }
        }
    }
}

/// The settings of one source, step or destination. It remembers which of them were read, so that
/// the person can be told about the rest.
#[derive(Debug)]
pub(super) struct Opts<'a> {
    val: &'a Val,
    read: RefCell<BTreeSet<String>>,
}

impl<'a> Opts<'a> {
    pub(super) const fn new(val: &'a Val) -> Self {
        Self {
            val,
            read: RefCell::new(BTreeSet::new()),
        }
    }

    pub(super) const fn val(&self) -> &'a Val {
        self.val
    }

    /// What is at `path`, such as `auth.user`.
    pub(super) fn get(&self, path: &str) -> Option<&'a Val> {
        self.read.borrow_mut().insert(path.to_ascii_lowercase());
        // (Fluent Bit has names with dots)
        self.val.get(path).or_else(|| {
            let mut names = path.split('.');
            names.try_fold(self.val, |at, name| at.get(name))
        })
    }

    pub(super) fn text(&self, path: &str) -> Option<String> {
        self.get(path)?.text()
    }

    /// The first of these that is there.
    pub(super) fn text_of(&self, paths: &[&str]) -> Option<String> {
        // (all of them count as read)
        let mut found = paths.iter().map(|path| self.text(path)).collect::<Vec<_>>();
        found.iter_mut().find_map(Option::take)
    }

    pub(super) fn list(&self, path: &str) -> Vec<String> {
        self.get(path).map(Val::texts).unwrap_or_default()
    }

    /// All values with this name, which can stand there many times or have a list.
    pub(super) fn all(&self, name: &str) -> Vec<String> {
        self.read.borrow_mut().insert(name.to_ascii_lowercase());
        let entries = self.val.as_map().unwrap_or_default().iter();
        let entries = entries.filter(|(known, _)| known.eq_ignore_ascii_case(name));
        let each = entries.flat_map(|(_, val)| match val {
            Val::Scalar(_) => vec![val.text()],
            Val::Seq(items) => items.iter().map(Val::text).collect(),
            Val::Map(pairs) => {
                let pairs = pairs.iter();
                pairs
                    .map(|(key, val)| Some(format!("{key} {}", val.text()?)))
                    .collect()
            }
        });
        each.flatten().collect()
    }

    pub(super) fn map(&self, path: &str) -> &'a [(String, Val)] {
        self.get(path).and_then(Val::as_map).unwrap_or_default()
    }

    pub(super) fn seq(&self, path: &str) -> &'a [Val] {
        self.get(path).and_then(Val::as_seq).unwrap_or_default()
    }

    pub(super) fn is_on(&self, path: &str) -> bool {
        let text = self.text(path).unwrap_or_default();
        matches!(
            text.to_ascii_lowercase().as_str(),
            "true" | "on" | "yes" | "1"
        )
    }

    /// Whether what is at `path` is not there, empty or switched off.
    pub(super) fn is_off(&self, path: &str) -> bool {
        let found = self.val.get(path).or_else(|| {
            let mut names = path.split('.');
            names.try_fold(self.val, |at, name| at.get(name))
        });
        found.is_none_or(|val| match val {
            Val::Scalar(text) => {
                let text = text.trim().to_ascii_lowercase();
                matches!(text.as_str(), "" | "0" | "false" | "off" | "no" | "none")
            }
            Val::Seq(all) => all.is_empty(),
            Val::Map(all) => {
                let is_on = |name: &str| val.get_str(name).as_deref() == Some("true");
                let has_switch = val.get("enabled").is_some();
                all.is_empty() || is_on("disabled") || (has_switch && !is_on("enabled"))
            }
        })
    }

    /// The names of the settings that nobody read, without `known`, which need no words.
    pub(super) fn unread(&self, known: &[&str]) -> Vec<String> {
        let read = self.read.borrow();
        let is_known = |path: &str| known.iter().any(|name| name.eq_ignore_ascii_case(path));
        let mut unread = Vec::new();
        for (name, val) in self.val.as_map().unwrap_or_default() {
            let lower = name.to_ascii_lowercase();
            if read.contains(&lower) || is_known(name) {
                continue;
            }
            let start = format!("{lower}.");
            if !read.iter().any(|path| path.starts_with(&start)) {
                unread.push(name.clone());
                continue;
            }
            for (inner, _) in val.as_map().unwrap_or_default() {
                let path = format!("{name}.{inner}");
                let inner_start = format!("{}.", path.to_ascii_lowercase());
                let is_read = read.iter().any(|read| {
                    *read == path.to_ascii_lowercase() || read.starts_with(&inner_start)
                });
                if !is_read && !is_known(&path) {
                    unread.push(path);
                }
            }
        }
        unread
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn yaml_toml_and_json_are_the_same_tree() {
        let toml = "[sinks.a]\ntype = \"loki\"\nport = 3100\non = true\nlist = [\"x\", \"y\"]\n";
        let yaml = "base: &base\n  type: loki\n  on: true\nsinks:\n  a:\n    <<: *base\n    port: 3100\n    list: [x, 'y']\n";
        let json =
            r#"{"sinks": {"a": {"type": "loki", "port": 3100, "on": true, "list": ["x", "y"]}}}"#;
        for text in [toml, yaml, json] {
            let val = Val::of_file(Path::new(""), text).unwrap();
            let sink = Opts::new(val.get("sinks").unwrap().get("a").unwrap());
            assert_eq!(sink.text("TYPE").as_deref(), Some("loki"));
            assert_eq!(sink.text("port").as_deref(), Some("3100"));
            assert!(sink.is_on("on"));
            assert_eq!(sink.unread(&[]), ["list"]);
            assert_eq!(sink.list("list"), ["x", "y"]);
            assert!(sink.unread(&[]).is_empty());
        }
        let not_toml = Val::of_file(Path::new(""), "[a]\nb = = 1\n").unwrap_err();
        assert!(not_toml.contains("TOML"), "{not_toml}");
        assert!(Val::of_file(Path::new("x.yaml"), "a: [1").is_err());
    }

    #[test]
    fn files_are_put_together() {
        let read = |text| Val::from_yaml(text).unwrap();
        let all = read("a: {x: 1, l: [1]}\nb: 2").merged(read("a: {y: 2, l: [3]}\nb: 3"));
        let a = all.get("a").unwrap();
        assert_eq!(a.get_str("x").as_deref(), Some("1"));
        assert_eq!(a.get_str("y").as_deref(), Some("2"));
        assert_eq!(a.get_str_list("l"), ["1", "3"]);
        assert_eq!(all.get_str("b").as_deref(), Some("3"));
    }

    #[test]
    fn what_nobody_read_has_its_whole_path() {
        let val = Val::from_yaml("tls: {ca: a, verify: false}\nsize: 1\nname: x").unwrap();
        let opts = Opts::new(&val);
        assert_eq!(opts.text("tls.ca").as_deref(), Some("a"));
        assert_eq!(opts.unread(&["name"]), ["tls.verify", "size"]);
    }
}

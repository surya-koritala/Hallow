//! Fluent Bit: inputs, filters and outputs in the classic format or in YAML.
//!
//! An input gives its logs a tag, and filters and outputs say which tags they take. The filters run
//! in the order of the file.

use super::flows::{Flows, Graph, LogOrigin, Only, Origin, Way};
use super::looks::{place, template};
use super::tree::{Opts, Val};
use super::vrl::{Names, parts_in};
use super::{
    MigratedConfig, MigratedDest, MigratedFluent, MigratedHttp, MigratedPromScrape, MigratedStatsd,
    MigratedStep, MigratedSyslog, bytes_in, escape_regex_literal, files_rule, is_condition,
    normalize_compression, parse_named_groups, split_two_tokens, toml_quote, toml_str_array,
};
use crate::sources::tail::glob_matches;
use crate::tape::parse_timestamp_ns;
use chrono::DateTime;
use chrono::format::{Item, StrftimeItems};
use regex_automata::meta::Regex;
use std::path::{Path, PathBuf};

/// Settings that Hallow does by itself or that do not change what arrives.
const NO_WORDS: [&str; 31] = [
    "name",
    "match",
    "alias",
    "tag",
    "workers",
    "log_level",
    "net.keepalive",
    "net.connect_timeout",
    "net.keepalive_idle_timeout",
    "mem_buf_limit",
    "buffer_size",
    "buffer_chunk_size",
    "buffer_max_size",
    "refresh_interval",
    "rotate_wait",
    "skip_long_lines",
    "skip_empty_lines",
    "threaded",
    "storage.pause_on_chunks_overlimit",
    "db.sync",
    "db.locking",
    "db.journal_mode",
    "inotify_watcher",
    "docker_mode",
    "path_key",
    "suppress_type_name",
    "trace_error",
    "total_file_size",
    "upload_timeout",
    "use_put_object",
    "store_dir",
];

/// Filters that go around in a circle with new tags are cut here.
const MAX_TAGS: usize = 5;

#[derive(Debug, Default)]
struct Settings {
    inputs: Vec<Val>,
    filters: Vec<Val>,
    outputs: Vec<Val>,
    parsers: Vec<Val>,
    /// The other sections with their names.
    others: Vec<(String, Val)>,
}

/// Settings of `[SERVICE]` that Hallow does by itself or that do not change what arrives.
const NO_WORDS_OF_SERVICE: [&str; 27] = [
    "flush",
    "grace",
    "daemon",
    "log_level",
    "log_file",
    "dns.mode",
    "dns.resolver",
    "dns.prefer_ipv4",
    "parsers_file",
    "parsers_files",
    "plugins_file",
    "http_server",
    "http_listen",
    "http_port",
    "health_check",
    "hc_errors_count",
    "hc_retry_failure_count",
    "hc_period",
    "hot_reload",
    "coro_stack_size",
    "scheduler.cap",
    "scheduler.base",
    "storage.path",
    "storage.sync",
    "storage.checksum",
    "storage.metrics",
    "storage.max_chunks_up",
];

/// Say what is not taken over of sections that are about all logs.
fn tell_others(others: &[(String, Val)], ir: &mut MigratedConfig) {
    for (name, val) in others {
        let opts = Opts::new(val);
        match name.as_str() {
            "SERVICE" => {
                let mut unread = opts.unread(&NO_WORDS_OF_SERVICE);
                unread.retain(|path| !opts.is_off(path));
                if !unread.is_empty() {
                    ir.warnings.push(format!(
                        "Fluent Bit [SERVICE]: not taken over: {}",
                        unread.join(", ")
                    ));
                }
            }
            "MULTILINE_PARSER" => ir.warnings.push(format!(
                "Fluent Bit [MULTILINE_PARSER] '{}': Hallow finds by itself which lines belong together, such as a stack trace; its rules are not taken over",
                opts.text("name").unwrap_or_default()
            )),
            name => ir
                .warnings
                .push(format!("Fluent Bit [{name}] is not taken over")),
        }
    }
}

/// Put the variables that the settings have themselves in their places.
fn put_in(val: &mut Val, variables: &[(String, String)]) {
    match val {
        Val::Map(all) => all.iter_mut().for_each(|(_, val)| put_in(val, variables)),
        Val::Seq(all) => all.iter_mut().for_each(|val| put_in(val, variables)),
        Val::Scalar(text) => {
            for (name, set) in variables {
                if text.strip_prefix("env://") == Some(name) {
                    text.clone_from(set);
                }
                *text = text.replace(&format!("${{{name}}}"), set);
            }
        }
    }
}

/// The format with `[INPUT]`, and not YAML.
fn is_classic(text: &str) -> bool {
    let mut lines = text.lines().map(str::trim);
    let first = lines.find(|line| !line.is_empty() && !line.starts_with('#'));
    first.is_some_and(|line| line.starts_with(['[', '@']))
}

type Files = Vec<(PathBuf, String)>;

/// Some of the files can be in one format and some in the other, such as those with parsers.
pub(super) fn migrate(files: &[(PathBuf, String)], ir: &mut MigratedConfig) -> Result<(), String> {
    let files = files.iter().filter(|(_, text)| !text.trim().is_empty());
    let (old, new): (Files, Files) = files.cloned().partition(|(_, text)| is_classic(text));
    let mut all = Settings::default();
    if !old.is_empty() {
        let texts: Vec<&str> = old.iter().map(|(_, text)| text.as_str()).collect();
        all = classic(&texts.join("\n"), ir)?;
    }
    if !new.is_empty() {
        let mut root = ir.read(&new)?;
        let variables = root.get("env").and_then(Val::as_map).unwrap_or_default();
        let variables = variables
            .iter()
            .map(|(name, val)| (name.clone(), val.text()));
        let variables: Vec<(String, String)> = variables
            .map(|(name, text)| (name, text.unwrap_or_default()))
            .collect();
        put_in(&mut root, &variables);
        if old.is_empty() || root.get("pipeline").is_some() {
            let own = from_yaml(&root, ir)?;
            all.inputs.extend(own.inputs);
            all.filters.extend(own.filters);
            all.outputs.extend(own.outputs);
        }
        all.parsers.extend(list_of(root.get("parsers")));
        let service = root.get("service").cloned();
        all.others
            .extend(service.map(|val| ("SERVICE".to_owned(), val)));
        for val in list_of(root.get("multiline_parsers")) {
            all.others.push(("MULTILINE_PARSER".to_owned(), val));
        }
        if root.get("upstream_servers").is_some() {
            let nothing = Val::Map(Vec::new());
            all.others.push(("UPSTREAM".to_owned(), nothing));
        }
    }
    tell_others(&all.others, ir);
    write(&all, ir);
    Ok(())
}

/// These files with what they name: `@INCLUDE`, `includes` and `Parsers_File`. A name stays where
/// there is no such file.
pub(super) fn with_named_files(files: Files) -> Files {
    let place_of = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_owned());
    let (mut all, mut inside) = (Files::new(), Vec::new());
    for (path, text) in files {
        let mut others = Files::new();
        // (one that names itself does not go around in a circle)
        let mut known = vec![place_of(&path)];
        let text = with_named(&path, &text, &mut known, &mut others);
        inside.extend(known.drain(1..));
        all.push((path, text));
        all.append(&mut others);
    }
    // What is in its place in another file is not there twice.
    let mut read: Vec<PathBuf> = Vec::new();
    all.retain(|(path, _)| {
        let path = place_of(path);
        let is_new = !inside.contains(&path) && !read.contains(&path);
        read.push(path);
        is_new
    });
    all
}

/// The text of one file, with those that belong in the middle of it. The rest go to `others`.
fn with_named(path: &Path, text: &str, known: &mut Vec<PathBuf>, others: &mut Files) -> String {
    let folder = path.parent().unwrap_or(path);
    let files_at = |name: &str| -> Files {
        let pattern = folder.join(name.trim().trim_matches('"'));
        let found = glob::glob(&pattern.to_string_lossy()).ok();
        let found = found.into_iter().flatten().flatten();
        found
            .filter_map(|path| Some((path.clone(), std::fs::read_to_string(path).ok()?)))
            .collect()
    };
    if !is_classic(text) {
        let Ok(root) = Val::of_file(path, text) else {
            return text.to_owned();
        };
        let service = root.get("service");
        let mut names = root.get_str_list("includes");
        for key in ["parsers_file", "parsers_files"] {
            names.extend(service.into_iter().flat_map(|val| val.get_str_list(key)));
        }
        others.extend(names.iter().flat_map(|name| files_at(name)));
        return text.to_owned();
    }
    let mut all = String::with_capacity(text.len());
    for line in text.lines() {
        let (key, name) = split_two_tokens(line.trim()).unwrap_or_default();
        if key.eq_ignore_ascii_case("parsers_file") {
            others.extend(files_at(name));
        }
        let mut found = Vec::new();
        if key.eq_ignore_ascii_case("@include") {
            found = files_at(name);
        }
        if found.is_empty() {
            all.push_str(line);
            all.push('\n');
        }
        for (path, text) in found {
            let real = path.canonicalize().unwrap_or_else(|_| path.clone());
            if !known.contains(&real) {
                known.push(real);
                all.push_str(&with_named(&path, &text, known, others));
            }
        }
    }
    all
}

fn list_of(val: Option<&Val>) -> Vec<Val> {
    val.and_then(Val::as_seq).unwrap_or_default().to_vec()
}

fn classic(input: &str, ir: &mut MigratedConfig) -> Result<Settings, String> {
    let mut settings = Settings::default();
    let mut section: Option<(String, Vec<(String, Val)>)> = None;
    let mut variables: Vec<(String, String)> = Vec::new();
    let mut finish = |section: Option<(String, Vec<(String, Val)>)>| {
        let Some((name, entries)) = section else {
            return;
        };
        let list = match name.as_str() {
            "INPUT" => &mut settings.inputs,
            "FILTER" => &mut settings.filters,
            "OUTPUT" => &mut settings.outputs,
            "PARSER" => &mut settings.parsers,
            _ => {
                settings.others.push((name, Val::Map(entries)));
                return;
            }
        };
        list.push(Val::Map(entries));
    };
    let mut has_section = false;
    for (idx, raw) in input.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('@') {
            match split_two_tokens(rest) {
                Some((word, setting)) if word.eq_ignore_ascii_case("set") => {
                    if let Some((name, value)) = setting.split_once('=') {
                        variables.push((format!("${{{}}}", name.trim()), value.trim().to_owned()));
                    }
                }
                _ => ir.check_named_file(line.rsplit(char::is_whitespace).next().unwrap_or(line)),
            }
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            let name = name.trim().to_ascii_uppercase();
            if name.is_empty() {
                return Err(format!("empty INI section header on line {}", idx + 1));
            }
            finish(section.replace((name, Vec::new())));
            has_section = true;
            continue;
        }
        let Some((_, entries)) = section.as_mut() else {
            return Err(format!(
                "Fluent Bit key-value line {} appeared before any [SECTION] header",
                idx + 1
            ));
        };
        let (key, value) = line
            .split_once(|c: char| c.is_ascii_whitespace())
            .ok_or_else(|| format!("malformed Fluent Bit INI directive on line {}", idx + 1))?;
        let mut value = value.trim().to_owned();
        for (name, set) in &variables {
            value = value.replace(name, set);
        }
        entries.push((key.to_owned(), Val::Scalar(value)));
    }
    finish(section);
    if !has_section {
        return Err("no Fluent Bit [INPUT], [FILTER], or [OUTPUT] sections found".to_owned());
    }
    Ok(settings)
}

fn from_yaml(root: &Val, ir: &mut MigratedConfig) -> Result<Settings, String> {
    let Some(pipeline) = root.get("pipeline") else {
        return Err("no Fluent Bit [INPUT], [FILTER], or [OUTPUT] sections found, and no 'pipeline' as in its YAML".to_owned());
    };
    for path in root.get_str_list("includes") {
        ir.check_named_file(&path);
    }
    Ok(Settings {
        inputs: list_of(pipeline.get("inputs")),
        filters: list_of(pipeline.get("filters")),
        outputs: list_of(pipeline.get("outputs")),
        ..Settings::default()
    })
}

/// Which tags a filter or an output takes.
#[derive(Debug, Clone)]
struct Takes {
    /// Patterns with `*`, one after the other with commas.
    tags: Vec<String>,
    regex: Option<(String, Regex)>,
    /// What it takes of files when its regex cannot be compared with their paths.
    unknown_too: bool,
}

/// How many of the logs with one tag are taken.
#[derive(Debug, PartialEq, Eq)]
enum Taken {
    No,
    All,
    /// Those for which this condition is true.
    Some(String),
}

impl Takes {
    fn of(opts: &Opts<'_>, unknown_too: bool) -> Self {
        let regex = opts.text("match_regex").and_then(|text| {
            let regex = Regex::new(&text).ok()?;
            Some((text, regex))
        });
        let tags = opts.text("match").unwrap_or_default();
        let tags = tags
            .split([',', ' '])
            .map(str::trim)
            .filter(|tag| !tag.is_empty());
        Self {
            tags: tags.map(str::to_owned).collect(),
            regex,
            unknown_too,
        }
    }

    /// The condition that says the same as the regex about the paths of files with this tag. In the
    /// tag, the path has dots for its slashes.
    fn regex_of_path(&self, tag: &str) -> Option<String> {
        let (text, _) = self.regex.as_ref()?;
        let (start, _) = tag.split_once('*')?;
        let of_tag = text.strip_prefix('^')?;
        let dots = escape_regex_literal(start);
        let of_path = of_tag
            .strip_prefix(&dots)
            .or_else(|| of_tag.strip_prefix(start))?;
        // (a list of characters can have a dot too)
        if of_path.contains("[^") || of_path.contains(['(', '/']) {
            return None;
        }
        let pattern = format!("^/?{}", of_path.replace("\\.", "[/.]"));
        let rule = format!("log.file.path ~= {}", toml_quote(&pattern));
        is_condition(&rule).then_some(rule)
    }

    /// Whether the regex starts with something else than this tag.
    fn is_about_others(&self, tag: &str) -> bool {
        let text = self
            .regex
            .as_ref()
            .and_then(|(text, _)| text.strip_prefix('^'));
        let Some(text) = text.filter(|text| !text.contains('|')) else {
            return false;
        };
        let mut fixed = String::new();
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next().filter(char::is_ascii_punctuation) {
                    Some(c) => fixed.push(c),
                    None => break,
                },
                '*' | '?' | '{' => {
                    fixed.pop();
                    break;
                }
                '.' | '[' | '(' | '+' | '$' => break,
                _ => fixed.push(c),
            }
        }
        let start = tag.split('*').next().unwrap_or(tag);
        !fixed.starts_with(start) && !start.starts_with(&fixed)
    }

    /// Say so if it is not known which files it takes.
    fn check(&self, what: &str, id: &str, inputs: &[Input], ir: &mut MigratedConfig) {
        let Some((text, _)) = &self.regex else {
            return;
        };
        let is_unknown = |input: &Input| {
            input.tag.contains('*')
                && matches!(input.origin, Origin::Logs(_))
                && !self.is_about_others(&input.tag)
                && self.regex_of_path(&input.tag).is_none()
                && !self.takes_all(&input.tag)
        };
        if inputs.iter().any(is_unknown) {
            let until = if self.unknown_too { "all" } else { "none" };
            ir.warnings.push(format!(
                "Fluent Bit {what} '{id}': the files that Match_Regex '{text}' means need a rule by hand; until then it takes {until} of them"
            ));
        }
    }

    fn takes_all(&self, tag: &str) -> bool {
        let any = tag.replace('*', "\u{1}");
        let regex = self.regex.as_ref();
        regex.is_some_and(|(_, regex)| regex.is_match(any.as_bytes()))
            || self.tags.iter().any(|pattern| glob_matches(pattern, &any))
    }

    /// The `*` in the tag of files stands for their path, with dots for slashes.
    fn logs_of(&self, tag: &str) -> Taken {
        if self.takes_all(tag) {
            return Taken::All;
        }
        let Some((start, _)) = tag.split_once('*') else {
            return Taken::No;
        };
        if self.regex.is_some() && !self.is_about_others(tag) {
            let usual = if self.unknown_too {
                Taken::All
            } else {
                Taken::No
            };
            return self.regex_of_path(tag).map_or(usual, Taken::Some);
        }
        let of_path = self.tags.iter().filter_map(|pattern| {
            let path = match pattern.strip_prefix(start) {
                Some(path) => path,
                None if pattern.starts_with('*') => pattern,
                None => return None,
            };
            let parts = path
                .split('*')
                .map(|part| escape_regex_literal(part).replace("\\.", "[/.]"));
            Some(parts.collect::<Vec<_>>().join(".*"))
        });
        let of_path: Vec<String> = of_path.collect();
        if of_path.is_empty() {
            return Taken::No;
        }
        let pattern = format!("^/?({})$", of_path.join("|"));
        Taken::Some(format!("log.file.path ~= {}", toml_quote(&pattern)))
    }
}

#[derive(Debug, Clone)]
struct Filter {
    id: String,
    takes: Takes,
    /// For `rewrite_tag`: the condition, the new tag, and whether the log with the old tag stays.
    new_tags: Vec<(String, String, bool)>,
    has_steps: bool,
}

#[derive(Debug)]
struct Output {
    name: String,
    takes: Takes,
    chain: Vec<String>,
}

struct Input {
    origin: Origin,
    tag: String,
    chain: Vec<String>,
    names: Names,
}

fn write(settings: &Settings, ir: &mut MigratedConfig) {
    let mut reader = Reader {
        settings,
        names: Names::default(),
        flows: Flows::default(),
    };
    let inputs = reader.inputs(ir);
    let filters = reader.filters(&inputs, ir);
    let outputs = reader.outputs(&inputs, &filters, ir);
    let mut flows = reader.flows;
    for input in &inputs {
        let way = Walk {
            origin: &input.origin,
            filters: &filters,
            outputs: &outputs,
        };
        way.go(&input.tag, input.chain.clone(), 0, 0, &mut flows);
    }
    flows.write(ir);
}

struct Reader<'a> {
    settings: &'a Settings,
    /// What logs have, after the filters that were read.
    names: Names,
    flows: Flows,
}

impl Reader<'_> {
    /// Each input with its tag and the ids of its own steps.
    fn inputs(&mut self, ir: &mut MigratedConfig) -> Vec<Input> {
        let mut inputs = Vec::new();
        for (idx, val) in self.settings.inputs.iter().enumerate() {
            let opts = Opts::new(val);
            let (kind, id) = kind_and_id(&opts, idx);
            let tag = opts.text("tag").unwrap_or_else(|| format!("{kind}.{idx}"));
            let read = |ir: &mut MigratedConfig, _: &mut Graph| input(&id, &kind, &opts, ir);
            let (origin, place) = ir.with_own_place(&id, read, &mut Graph::default());
            let Some(mut origin) = origin else {
                continue;
            };
            if let Origin::Logs(logs) = &mut origin {
                logs.place = place;
            }
            let mut names = names_of_input(&kind, &opts);
            let mut steps = Vec::new();
            if kind == "http" {
                // (it takes only JSON)
                steps.push(MigratedStep::json_log(false));
                names.read_text(false);
            }
            // (Hallow reads syslog when it comes)
            let mut parsers = opts.list("parser");
            parsers.retain(|name| kind != "syslog" || !name.starts_with("syslog"));
            for name in parsers {
                let whole = Whole::default();
                steps.extend(parser(&name, "", &whole, self.settings, &mut names, ir));
            }
            let _ = opts.text("storage.type");
            if let Some(name) = opts.text("path_key") {
                names.set("log.file.path", &name);
            }
            steps.extend(self.processors(&id, &opts, &mut names, ir));
            let mut chain = Vec::new();
            if !steps.is_empty() {
                self.flows.steps.insert(id.clone(), steps);
                chain.push(id.clone());
            }
            ir.mapped_sources += 1;
            tell_unread("[INPUT]", &id, &opts, ir);
            if let Origin::Logs(origin) = &origin {
                self.flows.origins.push(origin.clone());
                self.names.join(&names);
            }
            inputs.push(Input {
                origin,
                tag,
                chain,
                names,
            });
        }
        inputs
    }

    fn filters(&mut self, inputs: &[Input], ir: &mut MigratedConfig) -> Vec<Filter> {
        let mut filters = Vec::new();
        for (idx, val) in self.settings.filters.iter().enumerate() {
            let opts = Opts::new(val);
            let (kind, id) = kind_and_id(&opts, idx);
            let mut steps = Vec::new();
            let mut tags = Vec::new();
            if kind == "rewrite_tag" {
                tags = new_tags(&id, &opts, &self.names, ir);
            } else {
                steps = filter(&id, &kind, &opts, self.settings, &mut self.names, ir);
            }
            let takes = Takes::of(&opts, false);
            takes.check("[FILTER]", &id, inputs, ir);
            filters.push(Filter {
                takes,
                new_tags: tags,
                has_steps: !steps.is_empty(),
                id: id.clone(),
            });
            tell_unread("[FILTER]", &id, &opts, ir);
            self.flows.steps.insert(id, steps);
            ir.mapped_transforms += 1;
        }
        filters
    }

    fn outputs(
        &mut self,
        inputs: &[Input],
        filters: &[Filter],
        ir: &mut MigratedConfig,
    ) -> Vec<Output> {
        let mut outputs = Vec::new();
        let mut kept = self.settings.inputs.iter();
        let is_kept = |val: &Val| val.get_str("storage.type").as_deref() == Some("filesystem");
        let is_on_disk = kept.any(is_kept);
        for (idx, val) in self.settings.outputs.iter().enumerate() {
            let opts = Opts::new(val);
            let (kind, id) = kind_and_id(&opts, idx);
            let takes = Takes::of(&opts, true);
            takes.check("[OUTPUT]", &id, inputs, ir);
            let mut names = self.names_at(&id, &takes, inputs, filters, ir);
            let mut steps = self.processors(&id, &opts, &mut names, ir);
            let known = ir.destinations.len();
            steps.extend(output(&id, &kind, &opts, &names, ir));
            let tries = opts.text("retry_limit").unwrap_or_default();
            let tries = tries.to_ascii_lowercase();
            let size = opts.text("storage.total_limit_size");
            let Some(dest) = ir.destinations.get_mut(known) else {
                continue;
            };
            // (a log that is never given up needs a place to wait)
            if is_on_disk || matches!(tries.as_str(), "no_limits" | "false" | "off") {
                dest.keep_on_disk(size.and_then(|size| bytes_in(&size)));
            }
            let name = dest.name.clone();
            if tries == "no_retries" {
                ir.warnings.push(format!(
                    "Fluent Bit [OUTPUT] '{id}' sends each log once and then gives it up; Hallow tries again"
                ));
            }
            let mut chain = Vec::new();
            if !steps.is_empty() {
                let own = format!("{id} (processors)");
                self.flows.steps.insert(own.clone(), steps);
                chain.push(own);
            }
            tell_unread("[OUTPUT]", &id, &opts, ir);
            outputs.push(Output { name, takes, chain });
        }
        outputs
    }

    /// What the logs have that this output takes: each filter on their way changes it.
    fn names_at(
        &self,
        id: &str,
        takes: &Takes,
        inputs: &[Input],
        filters: &[Filter],
        ir: &mut MigratedConfig,
    ) -> Names {
        let output = [Output {
            name: id.to_owned(),
            takes: takes.clone(),
            chain: Vec::new(),
        }];
        // (one without steps can give a field another name)
        let filters: Vec<Filter> = filters
            .iter()
            .map(|filter| Filter {
                has_steps: filter.new_tags.is_empty(),
                ..filter.clone()
            })
            .collect();
        let mut texts: Vec<String> = Vec::new();
        let mut all: Option<Names> = None;
        for input in inputs {
            if !matches!(input.origin, Origin::Logs(_)) {
                continue;
            }
            let mut flows = Flows::default();
            let way = Walk {
                origin: &input.origin,
                filters: &filters,
                outputs: &output,
            };
            way.go(&input.tag, Vec::new(), 0, 0, &mut flows);
            for way in &flows.ways {
                let mut names = input.names.clone();
                for (step, val) in filters.iter().zip(&self.settings.filters) {
                    if way.chain.contains(&step.id) {
                        let opts = Opts::new(val);
                        // (what there is to say was said when its steps were made)
                        let said = &mut MigratedConfig::new(ir.source);
                        let kind = kind_of(&opts);
                        filter(&step.id, &kind, &opts, self.settings, &mut names, said);
                    }
                }
                let text = names.text().to_owned();
                if !text.is_empty() && !texts.contains(&text) {
                    texts.push(text);
                }
                match &mut all {
                    Some(all) => all.join(&names),
                    None => all = Some(names),
                }
            }
        }
        if let [first, others @ ..] = &texts[..]
            && !others.is_empty()
        {
            ir.warnings.push(format!(
                "Fluent Bit [OUTPUT] '{id}': the text of its logs is called {} there; in Hallow it is always '{first}'",
                texts.join(" or ")
            ));
        }
        all.unwrap_or_else(|| self.names.clone())
    }

    /// The steps that stand in an input or an output.
    fn processors(
        &self,
        id: &str,
        opts: &Opts<'_>,
        names: &mut Names,
        ir: &mut MigratedConfig,
    ) -> Vec<MigratedStep> {
        let mut steps = Vec::new();
        for val in opts.seq("processors.logs") {
            let opts = Opts::new(val);
            let kind = kind_of(&opts);
            steps.extend(filter(id, &kind, &opts, self.settings, names, ir));
        }
        steps
    }
}

struct Walk<'a> {
    origin: &'a Origin,
    filters: &'a [Filter],
    outputs: &'a [Output],
}

impl Walk<'_> {
    /// Follow the logs with `tag` from filter `at` on.
    fn go(&self, tag: &str, mut chain: Vec<String>, at: usize, tags: usize, flows: &mut Flows) {
        if tags > MAX_TAGS || flows.ways.len() > 1000 {
            return;
        }
        for (idx, filter) in self.filters.iter().enumerate().skip(at) {
            let taken = filter.takes.logs_of(tag);
            if taken == Taken::No || (!filter.has_steps && filter.new_tags.is_empty()) {
                continue;
            }
            if let Taken::Some(rule) = taken {
                // The others go on without it.
                let mut others = chain.clone();
                others.push(condition(&format!("!({rule})"), flows));
                chain.push(condition(&rule, flows));
                self.go(tag, others, idx + 1, tags, flows);
            }
            if filter.has_steps {
                chain.push(filter.id.clone());
            }
            for (rule, new_tag, stays) in &filter.new_tags {
                let mut moved = chain.clone();
                moved.push(condition(rule, flows));
                self.go(new_tag, moved, 0, tags + 1, flows);
                if !stays {
                    chain.push(condition(&format!("!({rule})"), flows));
                }
            }
        }
        for output in self.outputs {
            let mut chain = chain.clone();
            match output.takes.logs_of(tag) {
                Taken::No => continue,
                Taken::All => {}
                Taken::Some(rule) => chain.push(condition(&rule, flows)),
            }
            chain.extend(output.chain.iter().cloned());
            let way = Way::new(self.origin.clone(), chain, Some(&output.name));
            flows.ways.push(way);
        }
    }
}

/// The id of a step that keeps the logs for which `rule` is true.
fn condition(rule: &str, flows: &mut Flows) -> String {
    let id = format!("if {rule}");
    let step = MigratedStep::Filter {
        expr: rule.to_owned(),
        drop_on_false: true,
    };
    flows.steps.insert(id.clone(), vec![step]);
    id
}

fn kind_of(opts: &Opts<'_>) -> String {
    opts.text("name").unwrap_or_default().to_ascii_lowercase()
}

/// Its type, and its name or one that is made of the type.
fn kind_and_id(opts: &Opts<'_>, idx: usize) -> (String, String) {
    let kind = kind_of(opts);
    let id = opts.text("alias");
    let id = id.unwrap_or_else(|| format!("{kind}_{idx}"));
    (kind, id)
}

fn tell_unread(what: &str, id: &str, opts: &Opts<'_>, ir: &mut MigratedConfig) {
    let mut unread = opts.unread(&NO_WORDS);
    unread.retain(|path| !opts.is_off(path));
    unread.sort();
    unread.dedup();
    if !unread.is_empty() {
        ir.warnings.push(format!(
            "Fluent Bit {what} '{id}': not taken over: {}",
            unread.join(", ")
        ));
    }
}

/// What the filter `kubernetes` gives a log.
const OF_KUBERNETES: [(&str, &str); 5] = [
    ("k8s.namespace.name", "kubernetes.namespace_name"),
    ("k8s.pod.name", "kubernetes.pod_name"),
    ("k8s.pod.uid", "kubernetes.pod_id"),
    ("k8s.container.name", "kubernetes.container_name"),
    ("k8s.node.name", "kubernetes.host"),
];

/// What the parsers for syslog that come with it call the fields.
const OF_SYSLOG: [(&str, &str); 9] = [
    ("body", "message"),
    ("app_name", "ident"),
    ("proc_id", "pid"),
    ("msg_id", "msgid"),
    ("syslog.priority", "pri"),
    ("syslog.facility", ""),
    ("syslog.severity", ""),
    ("syslog.version", ""),
    ("severity", ""),
];

/// What a log has that comes from this input.
fn names_of_input(kind: &str, opts: &Opts<'_>) -> Names {
    let mut names = Names::default();
    match kind {
        "tail" => {
            names.set("body", opts.text("key").as_deref().unwrap_or("log"));
            // (Hallow has these without a filter)
            for name in ["log.file.path", "log.iostream", "host.name"] {
                names.set(name, "");
            }
            for (name, _) in OF_KUBERNETES {
                names.set(name, "");
            }
            for parser in opts.list("multiline.parser") {
                if matches!(parser.as_str(), "docker" | "cri") {
                    names.set("log.iostream", "stream");
                }
            }
        }
        "systemd" => {
            let is_bare = opts.is_on("strip_underscores");
            let is_lower = opts.is_on("lowercase");
            for (ours, theirs) in [
                ("body", "MESSAGE"),
                ("journald.unit", "_SYSTEMD_UNIT"),
                ("journald.priority", "PRIORITY"),
                ("syslog.identifier", "SYSLOG_IDENTIFIER"),
                ("process.pid", "_PID"),
                ("host.name", "_HOSTNAME"),
                ("journald.cursor", ""),
            ] {
                let theirs = theirs.trim_start_matches(if is_bare { "_" } else { "" });
                if is_lower {
                    names.set(ours, &theirs.to_ascii_lowercase());
                } else {
                    names.set(ours, theirs);
                }
            }
        }
        "syslog" => names.add(&OF_SYSLOG),
        "forward" => names.add(&[("body", "log"), ("fluent.tag", "")]),
        "http" => names.set("body", "message"),
        _ => names.set("body", "log"),
    }
    names
}

/// `$kubernetes['pod_name']` as `kubernetes.pod_name`.
fn plain_name(name: &str) -> String {
    let name = name.trim().trim_start_matches('$');
    name.replace("']['", ".")
        .replace("['", ".")
        .replace("']", "")
}

/// The name in Hallow of a field, such as `log` or `$kubernetes['pod_name']`.
fn field_of(name: &str, names: &Names) -> String {
    let name = plain_name(name);
    let known = names.of(&name);
    let is_text = match name.as_str() {
        // (it is still called so when it could not be read)
        "MESSAGE" | "log" => !names.has(&name),
        "message" => !names.has(&name) && !names.is_read,
        _ => false,
    };
    if known == name && is_text {
        return "body".to_owned();
    }
    known
}

/// How long the name of a field is at the start: `kubernetes['pod_name']`.
fn len_of_name(text: &str) -> usize {
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut len = text.find(|c| !is_name(c)).unwrap_or(text.len());
    while len > 0
        && text[len..].starts_with("['")
        && let Some(end) = text[len..].find("']")
    {
        len += end + 2;
    }
    len
}

/// The value of the field `key`, which options such as `Logstash_Prefix_Key` name with or without `$`.
fn value_in(key: &str) -> String {
    ["{{", &plain_name(key.trim_start_matches('$')), "}}"].concat()
}

/// The name of an index or a folder with its dates and fields, such as
/// `$kubernetes['namespace_name']-%Y.%m.%d`.
fn filled(theirs: &str, names: &Names) -> String {
    let mut text = String::new();
    let mut rest = theirs;
    while let Some(at) = rest.find('$') {
        let name = &rest[at + 1..];
        let (name, after) = name.split_at(len_of_name(name));
        text.push_str(&rest[..at]);
        if name.is_empty() {
            text.push('$');
        } else {
            text.extend(["{{", &plain_name(name), "}}"]);
        }
        rest = after;
    }
    text.push_str(rest);
    template(&text, |field| field_of(field, names)).unwrap_or_else(|| theirs.to_owned())
}

#[allow(clippy::too_many_lines)]
fn input(id: &str, kind: &str, opts: &Opts<'_>, ir: &mut MigratedConfig) -> Option<Origin> {
    let listen = opts.text("listen").unwrap_or_else(|| "0.0.0.0".to_owned());
    let port = |default: &str| opts.text("port").unwrap_or_else(|| default.to_owned());
    let logs = |source: &'static str| Origin::Logs(LogOrigin::new(id, source, Only::Nothing));
    Some(match kind {
        "tail" => {
            let (include, exclude) = (opts.list("path"), opts.list("exclude_path"));
            if include.is_empty() {
                ir.warnings.push(
                    "Fluent Bit [INPUT] tail missing Path; sources.files left disabled".to_owned(),
                );
            }
            let origin = LogOrigin {
                is_part: !exclude.is_empty(),
                ..LogOrigin::new(id, "files", Only::Rule(files_rule(&include, &exclude)))
            };
            ir.add_files(include);
            let database = opts.text("db").unwrap_or_default();
            let is_multiline = opts.is_on("multiline") | opts.text("multiline.parser").is_some();
            let files = ir.files.get_or_insert_default();
            if files.checkpoint_path.is_empty() && !database.is_empty() {
                files.checkpoint_path = format!("{database}.json");
            }
            files.multiline |= is_multiline;
            // (it reads only new lines when nothing is set)
            files.from_end |= !opts.is_on("read_from_head");
            Origin::Logs(origin)
        }
        "systemd" => {
            let units = opts.all("systemd_filter").into_iter();
            let units =
                units.filter_map(|rule| Some(rule.strip_prefix("_SYSTEMD_UNIT=")?.to_owned()));
            let units: Vec<String> = units.collect();
            let mut settings = vec![("enabled", "true".to_owned())];
            if !units.is_empty() {
                settings.push(("units", toml_str_array(&units)));
            }
            if let Some(path) = opts.text("path") {
                settings.push(("directory", toml_quote(&path)));
            }
            ir.section("sources.journald", settings);
            logs("journald")
        }
        "syslog" => {
            let mode = opts.text("mode").unwrap_or_else(|| "udp".to_owned());
            let addr = format!("{listen}:{}", port("5140"));
            let slot = ir.syslog.get_or_insert_with(MigratedSyslog::default);
            if mode.eq_ignore_ascii_case("tcp") {
                slot.tcp_addr = addr;
            } else {
                slot.udp_addr = addr;
            }
            logs("syslog")
        }
        "forward" => {
            let addr = format!("{listen}:{}", port("24224"));
            ir.fluent = Some(MigratedFluent { addr });
            logs("fluent")
        }
        "http" | "splunk" => {
            let slot = ir.http.get_or_insert_with(MigratedHttp::default);
            if slot.addr.is_empty() {
                slot.addr = format!("{listen}:{}", port("8088"));
            }
            if kind == "splunk" {
                logs("splunk_hec")
            } else {
                ir.warnings.push(format!(
                    "Fluent Bit [INPUT] '{id}': senders must use the path /ingest/NAME in Hallow"
                ));
                logs("webhook")
            }
        }
        "opentelemetry" => {
            ir.ingress_notes.push(
                "Migrated from Fluent Bit [INPUT] opentelemetry (native Hallow OTLP HTTP ingress)."
                    .to_owned(),
            );
            ir.set_ingress_http(&format!("{listen}:{}", port("4318")));
            logs("otlp")
        }
        "statsd" => {
            let slot = ir.statsd.get_or_insert_with(MigratedStatsd::default);
            slot.udp_addr = format!("{listen}:{}", port("8125"));
            Origin::Metrics
        }
        "prometheus_scrape" => {
            let host = opts.text("host").unwrap_or_else(|| "127.0.0.1".to_owned());
            let path = opts
                .text("metrics_path")
                .unwrap_or_else(|| "/metrics".to_owned());
            let every = opts.text("scrape_interval").unwrap_or_default();
            let every = every.trim_end_matches('s').parse::<u64>().unwrap_or(10);
            let slot = ir
                .prometheus_scrape
                .get_or_insert_with(MigratedPromScrape::default);
            slot.enabled = true;
            slot.scrape_interval_ms = every * 1000;
            let url = format!("http://{host}:{}{path}", port("80"));
            slot.targets.push((url, id.to_owned()));
            Origin::Metrics
        }
        "cpu" | "mem" | "disk" | "netif" | "node_exporter_metrics" => {
            ir.section("sources.host_metrics", vec![("enabled", "true".to_owned())]);
            Origin::Metrics
        }
        other => {
            ir.warnings.push(format!(
                "Fluent Bit [INPUT] Name='{other}' has no automatic mapping; configure manually"
            ));
            return None;
        }
    })
}

/// What stays of a log when a parser reads one of its fields.
#[derive(Debug, Default)]
struct Whole {
    /// The other fields.
    keeps_others: bool,
    /// The field that is read.
    keeps_source: bool,
}

/// The steps for a parser, which stands in the settings or is one of those that come with it. No
/// `source` is the text of the log.
fn parser(
    name: &str,
    source: &str,
    whole: &Whole,
    settings: &Settings,
    names: &mut Names,
    ir: &mut MigratedConfig,
) -> Vec<MigratedStep> {
    let own = settings.parsers.iter();
    let own = own
        .map(Opts::new)
        .find(|opts| opts.text("name").as_deref() == Some(name));
    let format = own.as_ref().and_then(|opts| opts.text("format"));
    let format = format
        .unwrap_or_else(|| name.to_owned())
        .to_ascii_lowercase();
    let is_text = source.is_empty();
    let is_gone = is_text && !whole.keeps_source;
    let mut steps = Vec::new();
    // What the text of the log is called when it was not kept.
    let mut text = String::new();
    let source = source.to_owned();
    match format.as_str() {
        // (Hallow knows the lines of containers)
        "docker" | "cri" | "cri-o" | "containerd" => {
            names.set("log.iostream", "stream");
            return steps;
        }
        "json" if is_gone => {
            steps.push(MigratedStep::json_log(false));
            "message".clone_into(&mut text);
        }
        "json" => steps.push(MigratedStep::parse_json(source.clone())),
        "logfmt" => steps.push(MigratedStep::ParseKv {
            source: source.clone(),
        }),
        _ if format.starts_with("syslog") => {
            steps.push(MigratedStep::ParseSyslog {
                source: source.clone(),
            });
            "message".clone_into(&mut text);
        }
        _ => {
            let regex = own.as_ref().and_then(|opts| opts.text("regex"));
            let regex = regex.map(|regex| regex.trim_matches('/').to_owned());
            let known = regex.and_then(|regex| parse_named_groups(&regex));
            let Some((pattern, fields)) = known else {
                ir.warnings.push(format!(
                    "Fluent Bit parser '{name}' needs a step by hand; its settings are often in parsers.conf"
                ));
                return steps;
            };
            let texts = ["message", "log"];
            let more = parts_in(&fields, if is_gone { &texts } else { &[] });
            let found = texts
                .iter()
                .find(|text| fields.iter().any(|field| field == *text));
            text = found.map(|text| (*text).to_owned()).unwrap_or_default();
            steps.push(MigratedStep::RegexExtract {
                source: source.clone(),
                pattern,
                fields,
            });
            steps.extend(more);
        }
    }
    names.read_text(!whole.keeps_others);
    if is_gone {
        names.set("body", &text);
    } else {
        if !is_text && !whole.keeps_others {
            names.set("body", "");
        }
        if !names.has("message") {
            // (it is a field now)
            names.set("message", "message");
        }
    }
    if format.starts_with("syslog") {
        names.add(&OF_SYSLOG);
    }
    if let Some(opts) = own {
        steps.extend(time_of_parser(name, &opts, ir));
    }
    if !is_text && !whole.keeps_source {
        steps.push(MigratedStep::DropFields {
            fields: vec![source],
        });
    }
    steps
}

/// The time of a log is in the field `time_key`, which is no field any more then.
fn time_of_parser(name: &str, opts: &Opts<'_>, ir: &mut MigratedConfig) -> Vec<MigratedStep> {
    let Some(field) = opts.text("time_key") else {
        return Vec::new();
    };
    let format = opts.text("time_format").unwrap_or_default();
    if !format.is_empty() && !knows_time(&format) {
        ir.warnings.push(format!(
            "Fluent Bit parser '{name}': Hallow does not read times like '{format}', so a log has the time when it came"
        ));
        return Vec::new();
    }
    let drop = MigratedStep::DropFields {
        fields: vec![field.clone()],
    };
    let mut steps = vec![MigratedStep::AutoTimestamp { field }];
    if !opts.is_on("time_keep") {
        steps.push(drop);
    }
    steps
}

/// Whether Hallow can read a time in this format.
fn knows_time(format: &str) -> bool {
    let format = format.replace(".%L", "%.3f").replace("%L", "%3f");
    let items: Vec<Item<'_>> = StrftimeItems::new(&format).collect();
    // (a day of two digits, and a fraction)
    let time = DateTime::from_timestamp_millis(1_798_531_200_250).unwrap_or_default();
    if items.contains(&Item::Error) {
        return false;
    }
    let text = time.format_with_items(items.iter()).to_string();
    let read = parse_timestamp_ns(text.as_bytes(), 2026);
    read.is_some_and(|ns| ns / 1_000_000_000 == 1_798_531_200)
}

/// The rules of `rewrite_tag`: `$field pattern new.tag keep`.
fn new_tags(
    id: &str,
    opts: &Opts<'_>,
    names: &Names,
    ir: &mut MigratedConfig,
) -> Vec<(String, String, bool)> {
    let mut all = Vec::new();
    for rule in opts.all("rule") {
        let words: Vec<&str> = rule.split_whitespace().collect();
        let [field, pattern, tag, keep] = words[..] else {
            continue;
        };
        let condition = format!("{} ~= {}", field_of(field, names), toml_quote(pattern));
        if tag.contains('$') || !is_condition(&condition) {
            ir.warnings.push(format!(
                "Fluent Bit rewrite_tag '{id}': the rule '{rule}' needs a rule by hand; until then its logs keep their tag"
            ));
            continue;
        }
        let stays = keep.eq_ignore_ascii_case("true");
        all.push((condition, tag.to_owned(), stays));
    }
    all
}

/// One `Condition` of the filter `modify`.
fn modify_condition(text: &str, names: &Names) -> Option<String> {
    let (name, rest) = split_two_tokens(text)?;
    let (key, value) = split_two_tokens(rest).unwrap_or((rest, ""));
    let (field, value) = (field_of(key, names), toml_quote(value));
    let rule = match name.to_ascii_lowercase().as_str() {
        "key_exists" => format!("exists({field})"),
        "key_does_not_exist" => format!("!exists({field})"),
        "key_value_equals" => format!("{field} == {value}"),
        "key_value_does_not_equal" => format!("exists({field}) && {field} != {value}"),
        "key_value_matches" => format!("{field} ~= {value}"),
        "key_value_does_not_match" => format!("exists({field}) && !({field} ~= {value})"),
        _ => return None,
    };
    is_condition(&rule).then_some(rule)
}

fn is_off(opts: &Opts<'_>, name: &str) -> bool {
    let value = opts.text(name).unwrap_or_default().to_ascii_lowercase();
    matches!(value.as_str(), "off" | "false" | "no")
}

/// What `modify` does with one field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Set,
    /// If it is not there.
    Add,
    Rename,
    Copy,
}

impl Change {
    /// `always` is for each log, so that a part of the log can have another name from here on.
    fn step(
        self,
        name: &str,
        value: &str,
        always: bool,
        names: &mut Names,
    ) -> Option<MigratedStep> {
        let field = field_of(name, names);
        let value = value.to_owned();
        match self {
            Self::Rename if always && field != plain_name(name) => {
                names.set(&field, &value);
                None
            }
            // (the text of a log stays where it is)
            Self::Rename if field != "body" => {
                names.was_set(&value);
                Some(MigratedStep::Rename {
                    from: field,
                    to: value,
                })
            }
            Self::Rename | Self::Copy => {
                names.was_set(&value);
                Some(MigratedStep::CopyField {
                    from: field,
                    to: value,
                })
            }
            Self::Add => {
                names.was_set(&field);
                Some(MigratedStep::When {
                    expr: format!("!exists({field})"),
                    steps: vec![MigratedStep::Set { field, value }],
                    otherwise: Vec::new(),
                })
            }
            Self::Set => {
                names.was_set(&field);
                Some(MigratedStep::Set { field, value })
            }
        }
    }
}

/// Leave out these fields. The text of a log stays in Hallow, but it is not sent. `always` is for each
/// log.
fn remove(fields: &[String], always: bool, names: &mut Names) -> Option<MigratedStep> {
    let mut fields: Vec<String> = fields
        .iter()
        .flat_map(|name| match field_of(name, names) {
            field if field == "body" => vec![field],
            _ => names.all_of(&plain_name(name)),
        })
        .collect();
    if always && fields.iter().any(|field| field == "body") {
        names.set("body", "");
    }
    fields.retain(|field| field != "body");
    (!fields.is_empty()).then_some(MigratedStep::DropFields { fields })
}

fn modify(
    id: &str,
    kind: &str,
    opts: &Opts<'_>,
    names: &mut Names,
    ir: &mut MigratedConfig,
) -> Vec<MigratedStep> {
    let mut steps = Vec::new();
    let conditions = opts.all("condition");
    let always = conditions.is_empty();
    let known = conditions.iter().map(|text| modify_condition(text, names));
    let known: Option<Vec<String>> = known.collect();
    for (name, change) in [
        ("set", Change::Set),
        ("add", Change::Add),
        ("record", Change::Set),
        ("rename", Change::Rename),
        ("hard_rename", Change::Rename),
        ("copy", Change::Copy),
        ("hard_copy", Change::Copy),
    ] {
        for rule in opts.all(name) {
            let Some((first, second)) = split_two_tokens(&rule) else {
                continue;
            };
            let Some(step) = change.step(first, second, always, names) else {
                continue;
            };
            // (those without "hard" leave a field that is there as it is)
            steps.push(if matches!(name, "rename" | "copy") {
                MigratedStep::When {
                    expr: format!("!exists({second})"),
                    steps: vec![step],
                    otherwise: Vec::new(),
                }
            } else {
                step
            });
        }
    }
    let all_like = |start: String| format!("{}*", start.trim());
    let like = opts.all("remove_wildcard").into_iter().map(all_like);
    let removed = [opts.all("remove"), opts.all("remove_key"), like.collect()].concat();
    steps.extend(remove(&removed, always, names));
    let kept = [opts.all("allowlist_key"), opts.all("whitelist_key")].concat();
    if !kept.is_empty() {
        let fields: Vec<String> = kept.iter().map(|name| field_of(name, names)).collect();
        if always && !fields.iter().any(|field| field == "body") {
            names.set("body", "");
        }
        steps.push(MigratedStep::KeepFields { fields });
    }
    match known {
        Some(known) if !known.is_empty() && !steps.is_empty() => {
            steps = vec![MigratedStep::When {
                expr: known.join(" && "),
                steps,
                otherwise: Vec::new(),
            }];
        }
        Some(_) => {}
        None => ir.warnings.push(format!(
            "Fluent Bit {kind} '{id}' has a condition that needs a translation by hand; until then its steps run for all logs"
        )),
    }
    steps
}

#[allow(clippy::too_many_lines)]
fn filter(
    id: &str,
    kind: &str,
    opts: &Opts<'_>,
    settings: &Settings,
    names: &mut Names,
    ir: &mut MigratedConfig,
) -> Vec<MigratedStep> {
    let mut steps = Vec::new();
    match kind {
        "grep" => {
            let op = opts.text("logical_op").unwrap_or_default();
            let (is_any, is_all) = (
                op.eq_ignore_ascii_case("or"),
                op.eq_ignore_ascii_case("and"),
            );
            for (setting, is_kept) in [("regex", true), ("exclude", false)] {
                let mut rules = Vec::new();
                for rule in opts.all(setting) {
                    let known = split_two_tokens(&rule).map(|(field, pattern)| {
                        let field = field_of(field, names);
                        format!("{field} ~= {}", toml_quote(pattern))
                    });
                    let known = known.filter(|known| is_condition(known));
                    let Some(known) = known else {
                        ir.warnings.push(format!(
                            "Fluent Bit grep '{rule}' could not be compiled as Hallow filter; review manually"
                        ));
                        continue;
                    };
                    rules.push(known);
                }
                if is_any && rules.len() > 1 {
                    rules = vec![format!("({})", rules.join(" || "))];
                } else if is_all && !is_kept && rules.len() > 1 {
                    // (only a log that fits all of them is left out)
                    rules = vec![rules.join(" && ")];
                }
                steps.extend(rules.into_iter().map(|rule| MigratedStep::Filter {
                    expr: if is_kept { rule } else { format!("!({rule})") },
                    drop_on_false: true,
                }));
            }
        }
        "modify" | "record_modifier" => steps = modify(id, kind, opts, names, ir),
        "content_modifier" => {
            let text = |name: &str| opts.text(name).unwrap_or_default();
            let (key, value) = (text("key"), text("value"));
            let change = match text("action").as_str() {
                "insert" => Change::Add,
                "upsert" => Change::Set,
                "rename" => Change::Rename,
                "delete" => {
                    steps.extend(remove(&[key], true, names));
                    return steps;
                }
                other => {
                    ir.warnings.push(format!(
                        "Fluent Bit content_modifier '{id}': {other} of '{key}' needs a step by hand"
                    ));
                    return steps;
                }
            };
            let is_of_logs = matches!(text("context").as_str(), "" | "attributes" | "body");
            if !is_of_logs {
                ir.warnings.push(format!(
                    "Fluent Bit content_modifier '{id}': '{key}' is no field of a log there, but in Hallow it is"
                ));
            }
            steps.extend(change.step(&key, &value, true, names));
        }
        "parser" => {
            let source = opts.text("key_name");
            let source = source.map(|name| field_of(&name, names));
            let source = source.filter(|field| field != "body").unwrap_or_default();
            let whole = Whole {
                keeps_others: opts.is_on("reserve_data"),
                keeps_source: opts.is_on("preserve_key"),
            };
            for name in opts.all("parser") {
                steps.extend(parser(&name, &source, &whole, settings, names, ir));
            }
        }
        "nest" => {
            let place = opts.text_of(&["nested_under", "nest_under"]);
            let place = place.unwrap_or_default();
            let prefix = opts.text("add_prefix").unwrap_or_default();
            let operation = opts.text("operation").unwrap_or_default();
            let is_lift = operation.eq_ignore_ascii_case("lift");
            if !(is_lift && names.lift(&place, &prefix)) {
                ir.warnings.push(format!(
                    "Fluent Bit nest '{id}': the fields stay where they are; name them in names of the destination"
                ));
            }
        }
        "kubernetes" => {
            // (the names of the pod, the namespace and the container are there already)
            if opts.is_on("merge_log") {
                let keeps_log = !is_off(opts, "keep_log");
                let place = opts.text("merge_log_key").unwrap_or_default();
                if keeps_log || !place.is_empty() {
                    steps.push(MigratedStep::ParseJson {
                        source: String::new(),
                        as_log: false,
                        keeps_text: true,
                        into: place.clone(),
                    });
                } else {
                    steps.push(MigratedStep::json_log(false));
                }
                if place.is_empty() {
                    names.read_text(false);
                    names.set(if keeps_log { "message" } else { "body" }, "message");
                }
            }
            names.add(&OF_KUBERNETES);
            for (name, what) in [
                ("k8s-logging.exclude", "fluentbit.io/exclude"),
                ("k8s-logging.parser", "fluentbit.io/parser"),
            ] {
                if opts.is_on(name) {
                    ir.warnings.push(format!(
                        "Fluent Bit kubernetes '{id}': Hallow does not read the annotation {what} of a pod, so its logs are like all others"
                    ));
                }
            }
            if !is_off(opts, "labels") {
                ir.warnings.push(format!(
                    "Fluent Bit kubernetes '{id}': logs have their pod, namespace and container in Hallow; for labels see enrich_k8s"
                ));
            }
            for name in [
                "kube_url",
                "kube_ca_file",
                "kube_token_file",
                "kube_tag_prefix",
                "use_kubelet",
                "kubelet_port",
            ] {
                let _ = opts.get(name);
            }
        }
        "multiline" => ir.files.get_or_insert_default().multiline = true,
        other => {
            ir.warnings.push(format!(
                "Fluent Bit [FILTER] Name='{other}' has no automatic mapping; translate to [pipelines] if needed"
            ));
        }
    }
    steps
}

/// What logs look like there: a JSON object with the names that they had, or only a text.
fn look(
    id: &str,
    opts: &Opts<'_>,
    names: &Names,
    dest: &mut MigratedDest,
    ir: &mut MigratedConfig,
) {
    let time = |name: &str, usual: &str| match opts.text(name) {
        Some(_) if is_off(opts, name) => String::new(),
        set => set.unwrap_or_else(|| usual.to_owned()),
    };
    let mut names = names.clone();
    let form = |name: &str, usual: &str| opts.text(name).unwrap_or_else(|| usual.to_owned());
    let iso = || "iso8601".to_owned();
    let (time, form) = match dest.kind {
        "elastic_bulk" => (time("time_key", "@timestamp"), iso()),
        "webhook" => (
            time("json_date_key", "date"),
            form("json_date_format", "double"),
        ),
        "object_storage" => (
            time("json_date_key", "date"),
            form("json_date_format", "iso8601"),
        ),
        "kafka" => (
            time("timestamp_key", "@timestamp"),
            form("timestamp_format", "double"),
        ),
        "kinesis" | "firehose" => (time("time_key", ""), iso()),
        // (they have another place for it)
        "loki" | "splunk_hec" | "cloudwatch_logs" => (String::new(), iso()),
        "datadog_logs" => {
            // (there it is always this)
            names.set("body", "message");
            dest.keep_names_of_fields(&names);
            return;
        }
        _ => return,
    };
    let only = opts.text_of(&["log_key", "event_key"]);
    let is_text = only.is_some_and(|name| field_of(&name, &names) == "body");
    let format = if is_text { "text" } else { "json" };
    if !matches!(dest.kind, "elastic_bulk" | "webhook" | "kinesis") {
        dest.more.push(("format", toml_quote(format)));
    }
    if is_text {
        if dest.kind == "splunk_hec" {
            dest.fields_at("");
        }
        return;
    }
    if !time.is_empty() {
        match form.as_str() {
            "double" | "epoch" => dest.more.push(("time_format", toml_quote("seconds"))),
            "epoch_ms" => dest.more.push(("time_format", toml_quote("milliseconds"))),
            "java_sql_timestamp" => ir.warnings.push(format!(
                "Fluent Bit [OUTPUT] '{id}': '{time}' is like 2026-12-01 08:00:00 there; Hallow writes it like 2026-12-01T08:00:00Z"
            )),
            _ => {}
        }
    }
    if !matches!(dest.kind, "loki" | "splunk_hec" | "cloudwatch_logs") {
        dest.fields_at(".");
    }
    for name in opts.list("remove_keys") {
        for ours in names.all_of(&plain_name(&name)) {
            names.set(&ours, "");
        }
    }
    dest.keep_names(&names, &time);
}

/// The labels of its streams in Loki.
fn labels(
    id: &str,
    opts: &Opts<'_>,
    names: &Names,
    ir: &mut MigratedConfig,
) -> Vec<(String, String)> {
    let mut labels = Vec::new();
    let set = [opts.list("labels"), opts.list("label_keys")].concat();
    for label in &set {
        if let Some((name, value)) = label.split_once('=') {
            labels.push((name.trim().to_owned(), filled(value.trim(), names)));
            continue;
        }
        let name = plain_name(label);
        labels.push((
            name.replace(['.', '-', '/'], "_"),
            place(&field_of(label, names)),
        ));
    }
    if set.is_empty() {
        labels.push(("job".to_owned(), "fluent-bit".to_owned()));
    }
    if opts
        .text("line_format")
        .is_some_and(|form| form == "key_value")
    {
        ir.warnings.push(format!(
            "Fluent Bit [OUTPUT] '{id}' writes lines like key=value; Hallow writes JSON"
        ));
    }
    labels
}

/// The folder of the files in a bucket. Hallow gives the files their names.
fn folder(id: &str, opts: &Opts<'_>, names: &Names, ir: &mut MigratedConfig) -> String {
    let set = opts.text("s3_key_format");
    let is_set = set.is_some();
    let key = set.unwrap_or_else(|| "/fluent-bit-logs/$TAG/%Y/%m/%d/%H/%M/%S".to_owned());
    let has_tag = |part: &str| part.contains("$TAG");
    let is_of_file = |part: &str| {
        ["%M", "%S", "%L", "$UUID", "$INDEX"]
            .iter()
            .any(|name| part.contains(name))
    };
    let mut parts: Vec<&str> = key.split('/').filter(|part| !part.is_empty()).collect();
    // (the last part is the name of the file, unless it is only a time)
    if parts
        .last()
        .is_some_and(|last| last.contains('.') && !is_of_file(last))
    {
        parts.pop();
    }
    if is_set && parts.iter().any(|part| has_tag(part)) {
        ir.warnings.push(format!(
            "Fluent Bit [OUTPUT] '{id}': Hallow has no tags, so the folder with $TAG is left out"
        ));
    }
    parts.retain(|part| !has_tag(part) && !is_of_file(part));
    let parts: Vec<String> = parts.iter().map(|part| filled(part, names)).collect();
    parts.join("/")
}

/// The steps that a log needs only for this output.
#[allow(clippy::too_many_lines)]
fn output(
    id: &str,
    kind: &str,
    opts: &Opts<'_>,
    names: &Names,
    ir: &mut MigratedConfig,
) -> Vec<MigratedStep> {
    let mut steps = Vec::new();
    let text = |name: &str, default: &str| opts.text(name).unwrap_or_else(|| default.to_owned());
    let is_tls = opts.is_on("tls");
    let scheme = if is_tls { "https" } else { "http" };
    let host = text("host", "127.0.0.1");
    let url = |port: &str| format!("{scheme}://{host}:{}", text("port", port));
    if matches!(kind, "stdout" | "null") {
        ir.warnings.push(format!(
            "Fluent Bit [OUTPUT] '{kind}' omitted; Hallow shows live logs on the page Logs"
        ));
        return steps;
    }
    let mut dest = MigratedDest {
        name: ir.unique_dest_name(id),
        ..MigratedDest::default()
    };
    if let Some(name) = opts.text_of(&["compress", "compression"]) {
        dest.compression = normalize_compression(&name);
    }
    match kind {
        "es" | "opensearch" => {
            dest.kind = "elastic_bulk";
            dest.endpoint = url("9200");
            let index = opts.text("index");
            let index = index.unwrap_or_else(|| "fluent-bit".to_owned());
            let form = opts.text("logstash_dateformat");
            let form = form.unwrap_or_else(|| "%Y.%m.%d".to_owned());
            let between = opts.text("logstash_prefix_separator");
            let between = between.unwrap_or_else(|| "-".to_owned());
            // (a field can say the start of the name)
            let (field, prefix) = (
                opts.text("logstash_prefix_key").map(|key| value_in(&key)),
                opts.text("logstash_prefix"),
            );
            let prefix = field.or(prefix);
            let prefix = prefix.unwrap_or_else(|| "logstash".to_owned());
            let index = if opts.is_on("logstash_format") {
                format!("{prefix}{between}{form}")
            } else {
                index
            };
            dest.index = filled(&index, names);
            let _ = opts.is_on("aws_auth");
        }
        "loki" => {
            dest.kind = "loki";
            dest.endpoint = url("3100");
            let tenant = opts.text("tenant_id");
            dest.headers
                .extend(tenant.map(|id| ("X-Scope-OrgID".to_owned(), id)));
            dest.set_labels(&labels(id, opts, names, ir));
        }
        "splunk" => {
            dest.kind = "splunk_hec";
            dest.endpoint = url("8088");
            // (without one, the token says it)
            for key in ["index", "source", "sourcetype"] {
                let field = opts.text(&format!("event_{key}_key"));
                let fixed = opts.text(&format!("event_{key}"));
                let value = field.map(|key| value_in(&key)).or(fixed);
                let value = filled(&value.unwrap_or_default(), names);
                dest.more.push((key, toml_quote(&value)));
            }
            if let Some(token) = opts.text("splunk_token") {
                dest.set_token(&token, id, ir);
            }
        }
        "datadog" => {
            dest.kind = "datadog_logs";
            let host = text("host", "http-intake.logs.datadoghq.com");
            let is_off = opts
                .text("tls")
                .is_some_and(|value| value.eq_ignore_ascii_case("off"));
            let scheme = if is_off { "http" } else { "https" };
            let port = opts.text("port").map(|port| format!(":{port}"));
            dest.endpoint = format!("{scheme}://{host}{}", port.unwrap_or_default());
            if let Some(key) = opts.text("apikey") {
                dest.set_token(&key, id, ir);
            }
            let set = [
                ("dd_service", "service"),
                ("dd_source", "dd.source"),
                ("dd_tags", "dd.tags"),
            ];
            let set = set.iter().filter_map(|(theirs, ours)| {
                Some(MigratedStep::Set {
                    field: (*ours).to_owned(),
                    value: opts.text(theirs)?,
                })
            });
            steps.extend(set);
            let _ = opts.text("dd_message_key");
        }
        "kafka" => {
            dest.kind = "kafka";
            dest.brokers = opts.list("brokers");
            if dest.brokers.is_empty() {
                dest.brokers.push("127.0.0.1:9092".to_owned());
            }
            let topics = opts.list("topics");
            let topic = topics.first().map_or("fluent-bit", String::as_str);
            dest.topic = filled(topic, names);
            if topics.len() > 1 {
                ir.warnings.push(format!(
                    "Fluent Bit [OUTPUT] '{id}' has {} topics; Hallow writes to '{}'",
                    topics.len(),
                    dest.topic
                ));
            }
            let _ = opts.text("format");
            let protocol = opts.text("rdkafka.security.protocol").unwrap_or_default();
            if protocol.to_ascii_lowercase().contains("ssl") {
                dest.more.push(("tls_enabled", "true".to_owned()));
            }
            let mechanism = opts.text_of(&["rdkafka.sasl.mechanism", "rdkafka.sasl.mechanisms"]);
            dest.more
                .extend(mechanism.map(|name| ("sasl_mechanism", toml_quote(&name))));
        }
        "http" => {
            dest.kind = "webhook";
            let uri = text("uri", "/");
            let slash = if uri.starts_with('/') { "" } else { "/" };
            dest.endpoint = format!("{}{slash}{uri}", url("80"));
            let _ = opts.text("format");
        }
        "opentelemetry" => {
            dest.kind = "otlp_http";
            dest.endpoint = url("4318");
            let _ = ["logs_uri", "metrics_uri", "traces_uri"].map(|name| opts.text(name));
        }
        "s3" => {
            dest.kind = "object_storage";
            let Some(bucket) = opts.text("bucket") else {
                ir.warnings
                    .push(format!("Fluent Bit [OUTPUT] '{id}' (s3) missing bucket"));
                return steps;
            };
            let folder = folder(id, opts, names, ir);
            dest.endpoint = format!("s3://{bucket}/{folder}");
            dest.endpoint
                .truncate(dest.endpoint.trim_end_matches('/').len());
            for (theirs, ours) in [("region", "region"), ("endpoint", "storage_endpoint")] {
                let value = opts.text(theirs);
                dest.more
                    .extend(value.map(|value| (ours, toml_quote(&value))));
            }
        }
        "kinesis_firehose" | "kinesis_streams" => {
            dest.kind = if kind == "kinesis_firehose" {
                "firehose"
            } else {
                "kinesis"
            };
            dest.topic = opts
                .text_of(&["delivery_stream", "stream"])
                .unwrap_or_default();
            dest.endpoint = opts.text("endpoint").unwrap_or_default();
            let region = opts
                .text("region")
                .map(|name| ("region", toml_quote(&name)));
            dest.more.extend(region);
        }
        "cloudwatch_logs" | "cloudwatch" => {
            dest.kind = "cloudwatch_logs";
            dest.endpoint = opts.text("endpoint").unwrap_or_default();
            let region = opts.text("region").map(|name| toml_quote(&name));
            dest.more.extend(region.map(|name| ("region", name)));
            let group = opts.text_of(&["log_group_template", "log_group_name"]);
            dest.index = filled(&group.unwrap_or_default(), names);
            let stream = opts.text_of(&["log_stream_template", "log_stream_name"]);
            dest.topic = filled(&stream.unwrap_or_default(), names);
            if let Some(prefix) = opts.text("log_stream_prefix")
                && dest.topic.is_empty()
            {
                prefix
                    .trim_end_matches(['-', '.', '/'])
                    .clone_into(&mut dest.topic);
                ir.warnings.push(format!(
                    "Fluent Bit [OUTPUT] '{id}': Hallow has no tags, so all logs go to the stream '{}'",
                    dest.topic
                ));
            }
            let _ = [opts.text("auto_create_group"), opts.text("log_format")];
        }
        "syslog" => {
            dest.kind = "syslog";
            dest.endpoint = format!("{host}:{}", text("port", "514"));
            dest.syslog_protocol = text("mode", "udp");
        }
        "prometheus_remote_write" => {
            dest.kind = "prom_remote_write";
            dest.endpoint = format!("{}{}", url("80"), text("uri", "/api/v1/write"));
        }
        other => {
            ir.warnings.push(format!(
                "Fluent Bit [OUTPUT] Name='{other}' has no automatic mapping; configure manually"
            ));
            return steps;
        }
    }
    look(id, opts, names, &mut dest, ir);
    if dest.kind == "elastic_bulk" && opts.is_on("aws_auth") {
        dest.sign_for_aws(opts.text("aws_region"));
    }
    let role = opts.text_of(&["aws_role_arn", "role_arn"]);
    dest.more
        .extend(role.map(|role| ("aws_role_arn", toml_quote(&role))));
    let user = opts.text_of(&["http_user", "rdkafka.sasl.username"]);
    if let Some(user) = user {
        dest.username = user;
    }
    if let Some(password) = opts.text_of(&["http_passwd", "rdkafka.sasl.password"]) {
        dest.set_password(&password, id, ir);
    }
    if let Some(token) = opts.text("bearer_token") {
        dest.set_token(&token, id, ir);
    }
    for header in opts.all("header") {
        if let Some((name, value)) = split_two_tokens(&header) {
            dest.set_header(name, value, id, ir);
        }
    }
    for (theirs, ours) in [
        ("tls.ca_file", "ca_path"),
        ("tls.crt_file", "cert_path"),
        ("tls.key_file", "key_path"),
    ] {
        dest.tls.extend(opts.text(theirs).map(|path| (ours, path)));
    }
    if opts
        .text("tls.verify")
        .is_some_and(|value| value.eq_ignore_ascii_case("off"))
    {
        ir.warnings.push(format!(
            "Fluent Bit [OUTPUT] '{id}' does not check certificates; Hallow always does, so give it the certificate in tls.ca_path"
        ));
    }
    ir.destinations.push(dest);
    ir.mapped_destinations += 1;
    steps
}

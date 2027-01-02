//! Changes to settings: what someone asks for, what the settings become, and what that does.
//!
//! A leader changes the settings of a group, a machine on its own changes its own. Both work out
//! the same plan first, so the console can show it before anything is sent.

use crate::config::{ConfigError, HallowConfig, LogsConfig};
use crate::control::api::json_resp;
use crate::control::packs::{TelemetryPack, find_pack};
use crate::control::secrets::is_reference;
use crate::control::{ControlBody, json_error};
use crate::destinations::{DestinationsConfig, push_json_str};
use crate::pipeline::PipelinesConfig;
use crate::sources::mini_json;
use http::{Response, StatusCode};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use toml::Value;
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, TableLike};

/// Shown in place of a token or password. Sent back unchanged, it keeps the one in use.
pub const HIDDEN: &str = "(hidden)";

/// Parts of the settings that a leader can change on a machine. The others need a restart, so they
/// are only read from the machine's own file.
pub const FROM_LEADER: &[&str] = &[
    "agents",
    "arena",
    "cardinality",
    "destinations",
    "log_types",
    "logging",
    "logs",
    "lookups",
    "metric_transforms",
    "pii",
    "pipelines",
    "red_metrics",
    "sampling",
    "secrets",
    "sources",
];

/// Why a change was not made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeError {
    /// The request or the settings in it are wrong.
    Wrong(String),
    /// There is no such group or pack.
    Missing(String),
    /// The settings changed after the person looked at them.
    Conflict(String),
}

impl ChangeError {
    pub fn message(&self) -> &str {
        match self {
            Self::Wrong(m) | Self::Missing(m) | Self::Conflict(m) => m,
        }
    }
}

/// Answer with JSON, or with what is wrong.
pub fn change_resp(answer: Result<String, ChangeError>) -> Response<ControlBody> {
    match answer {
        Ok(json) => json_resp(StatusCode::OK, json),
        Err(e) => {
            let status = match e {
                ChangeError::Wrong(_) => StatusCode::BAD_REQUEST,
                ChangeError::Missing(_) => StatusCode::NOT_FOUND,
                ChangeError::Conflict(_) => StatusCode::CONFLICT,
            };
            json_resp(status, json_error(e.message()))
        }
    }
}

impl From<String> for ChangeError {
    fn from(message: String) -> Self {
        Self::Wrong(message)
    }
}

/// How the sent settings go together with the current ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Add to the current settings. Entries with the same name are replaced.
    Add,
    /// These are all the settings.
    Replace,
}

/// What someone wants to change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangeRequest {
    /// Group of machines. Empty means `default`.
    pub group: String,
    pub config_toml: String,
    /// Name of a pack to add instead of `config_toml`.
    pub pack: String,
    /// Only for packs: the service whose logs the rules are for. `web*` means all that start with it.
    pub service: String,
    pub mode: Option<Mode>,
    /// `false` replaces the whole list of destinations when adding.
    pub merge_destinations: Option<bool>,
    /// Version that the person looked at.
    pub based_on: Option<u64>,
    pub description: String,
    /// Share of the machines that get the change first.
    pub canary_pct: Option<u8>,
    /// Only for a machine on its own: also write the settings file.
    pub save: bool,
    /// Send a version that the leader already has.
    pub version: Option<u64>,
    /// Only to look at a change: settings that someone is writing, in place of the current ones.
    pub onto: Option<String>,
}

const FIELDS: &str = "group, config_toml, version, pack, service, mode, merge_destinations, \
                      based_on, description, canary_pct, save, onto";

impl ChangeRequest {
    /// Read a request. A body that is not JSON is the settings themselves.
    ///
    /// # Errors
    /// Returns a message for unknown fields and values that make no sense, so that a typo cannot
    /// send a change to more machines than meant.
    pub fn parse(body: &[u8]) -> Result<Self, String> {
        let mut req = Self::default();
        if body.first().copied() != Some(b'{') {
            std::str::from_utf8(body)
                .map_err(|_| "the settings are not UTF-8 text".to_owned())?
                .clone_into(&mut req.config_toml);
            return Ok(req);
        }
        let mut wrong: Option<String> = None;
        let read = mini_json::for_each_object_field(body, |key, value| {
            if value == b"null" {
                return;
            }
            let text = || mini_json::value_as_string(value).trim().to_owned();
            match key {
                "group" => req.group = text(),
                "config_toml" => req.config_toml = mini_json::value_as_string(value),
                "onto" => req.onto = Some(mini_json::value_as_string(value)),
                "pack" | "id" => req.pack = text(),
                "service" => req.service = text(),
                "description" => req.description = text(),
                "mode" => match text().as_str() {
                    "add" => req.mode = Some(Mode::Add),
                    "replace" => req.mode = Some(Mode::Replace),
                    _ => wrong = Some("mode must be \"add\" or \"replace\"".to_owned()),
                },
                "merge_destinations" | "save" if value != b"true" && value != b"false" => {
                    wrong = Some(format!("{key} must be true or false"));
                }
                "merge_destinations" => req.merge_destinations = Some(value == b"true"),
                "save" => req.save = value == b"true",
                "based_on" | "version" => match (key, text().parse()) {
                    ("version", Ok(version)) => req.version = Some(version),
                    (_, Ok(version)) => req.based_on = Some(version),
                    _ => wrong = Some(format!("{key} must be a version number")),
                },
                "canary_pct" => match text().parse() {
                    Ok(pct @ 1..=100) => req.canary_pct = Some(pct),
                    _ => wrong = Some("canary_pct must be a number from 1 to 100".to_owned()),
                },
                _ => wrong = Some(format!("unknown field '{key}'. Known fields: {FIELDS}")),
            }
        });
        if !read {
            return Err("the request is not valid JSON".to_owned());
        }
        wrong.map_or(Ok(req), Err)
    }

    pub fn group(&self) -> &str {
        if self.group.is_empty() {
            "default"
        } else {
            &self.group
        }
    }

    /// The words that stand next to the new version.
    pub fn title(&self) -> String {
        if !self.description.is_empty() {
            return self.description.clone();
        }
        find_pack(&self.pack).map_or_else(
            || "Changed in the console".to_owned(),
            |pack| format!("Added the pack {}", pack.name),
        )
    }

    /// Whether this can be sent, and not only looked at.
    ///
    /// # Errors
    /// Returns a [`ChangeError`] for a change to a text that is not in use anywhere.
    pub fn check_can_send(&self) -> Result<(), ChangeError> {
        if self.onto.is_some() {
            return Err(ChangeError::Wrong(
                "onto is only for looking at a change".to_owned(),
            ));
        }
        Ok(())
    }

    /// Work out what this does to the current settings.
    ///
    /// # Errors
    /// Returns a [`ChangeError`] when the result would not be valid settings.
    pub fn plan(&self, current: &str, otherwise: Mode) -> Result<Plan, ChangeError> {
        let current = self.onto.as_deref().unwrap_or(current);
        let mut kept = Vec::new();
        let mut warnings = Vec::new();
        let after = if self.pack.is_empty() {
            let sent = parse_doc(&self.config_toml)?;
            if sent.as_table().is_empty() {
                return Err(ChangeError::Wrong("there are no settings in it".to_owned()));
            }
            let sent = fill_hidden(sent, &parse_doc(current)?)?;
            if self.mode.unwrap_or(otherwise) == Mode::Replace {
                sent
            } else {
                let mut doc = parse_doc(current)?;
                if self.merge_destinations == Some(false) && sent.contains_key("destinations") {
                    doc.remove("destinations");
                }
                merge(&mut doc, &sent, None);
                doc
            }
        } else {
            let pack = find_pack(&self.pack)
                .ok_or_else(|| ChangeError::Missing(format!("unknown pack '{}'", self.pack)))?;
            if !self.config_toml.trim().is_empty() {
                return Err(ChangeError::Wrong(
                    "send a pack or settings, not both".to_owned(),
                ));
            }
            let mut doc = parse_doc(current)?;
            add_pack(&mut doc, &pack, &self.service, &mut kept)?;
            if self.service.is_empty() && pack.for_all_logs {
                warnings.push(
                    "These rules run on the logs of every service. Name a service to limit them."
                        .to_owned(),
                );
            }
            doc
        };
        let after = after.to_string();
        HallowConfig::from_toml_str(&after).map_err(|e| {
            ChangeError::Wrong(format!("These settings do not work. {}", plain(&e)))
        })?;
        let mut plan = Plan::between(current, &after)?;
        plan.kept = kept;
        warnings.append(&mut plan.warnings);
        plan.warnings = warnings;
        Ok(plan)
    }
}

/// What is wrong with the settings, on one line.
fn plain(error: &ConfigError) -> String {
    match error {
        ConfigError::Validation(errors) => errors.join(". "),
        other => other.to_string(),
    }
}

fn parse_doc(text: &str) -> Result<DocumentMut, ChangeError> {
    text.parse()
        .map_err(|e| ChangeError::Wrong(format!("the settings are not valid TOML: {e}")))
}

// ---------------------------------------------------------------------------------------------
// Adding settings to settings
// ---------------------------------------------------------------------------------------------

/// Add settings. With `kept`, values that are already set stay, and are listed there.
fn merge(into: &mut Table, from: &Table, mut kept: Option<&mut Vec<String>>) {
    for (key, item) in from {
        merge_entry(into, key, item, key, &mut kept);
    }
}

fn merge_entry(
    into: &mut dyn TableLike,
    key: &str,
    new: &Item,
    path: &str,
    kept: &mut Option<&mut Vec<String>>,
) {
    let Some(old) = into.get_mut(key).filter(|old| !old.is_none()) else {
        // Not written down can still mean on, and a pack switches nothing off.
        if kept.is_some() && path.contains('.') && new.as_bool() == Some(false) {
            return;
        }
        let mut item = new.clone();
        place_after(&mut item);
        into.insert(key, item);
        return;
    };
    if let (Some(mut list), Some(add)) = (tables(old), tables(new)) {
        for entry in &add {
            put_named(&mut list, entry);
        }
        *old = Item::ArrayOfTables(list);
    } else if let (Some(old), Some(new)) = (old.as_table_like_mut(), new.as_table_like()) {
        for (key, item) in new.iter() {
            merge_entry(old, key, item, &format!("{path}.{key}"), kept);
        }
    } else if let (Some(was), Some(value)) = (old.as_value(), new.as_value()) {
        if was.to_string().trim() == value.to_string().trim() {
            return;
        }
        // A pack may switch something on, but not off, and it does not change numbers or words.
        if let Some(kept) = kept
            && value.as_bool() != Some(true)
        {
            if value.as_bool().is_none() {
                kept.push(format!(
                    "{path} stays {}. The pack suggests {}.",
                    was.to_string().trim(),
                    value.to_string().trim()
                ));
            }
            return;
        }
        let mut value = value.clone();
        *value.decor_mut() = was.decor().clone();
        *old = Item::Value(value);
    } else {
        *old = new.clone();
        place_after(old);
    }
}

/// The entries of a `[[list]]`, also when it is written as `list = [{ … }]`.
fn tables(item: &Item) -> Option<ArrayOfTables> {
    item.clone().into_array_of_tables().ok()
}

fn name_of(table: &Table) -> Option<&str> {
    ["name", "id"]
        .iter()
        .find_map(|key| table.get(key).and_then(Item::as_str))
}

/// Replace the entry with the same name, or add it at the end.
fn put_named(list: &mut ArrayOfTables, entry: &Table) {
    let mut entry = entry.clone();
    place_table_after(&mut entry);
    let name = name_of(&entry).map(str::to_owned);
    let same = list
        .iter_mut()
        .find(|old| name.is_some() && name_of(old) == name.as_deref());
    match same {
        Some(old) => {
            entry.set_position(old.position());
            *entry.decor_mut() = old.decor().clone();
            *old = entry;
        }
        None => list.push(entry),
    }
}

/// Forget where a table stood in the other text, so that it is written after its neighbours here.
fn place_after(item: &mut Item) {
    match item {
        Item::Table(table) => place_table_after(table),
        Item::ArrayOfTables(list) => list.iter_mut().for_each(place_table_after),
        _ => {}
    }
}

fn place_table_after(table: &mut Table) {
    table.set_position(None);
    let first_in_its_text = table
        .decor()
        .prefix()
        .and_then(|p| p.as_str())
        .is_some_and(|p| !p.starts_with(['\n', '\r']));
    if first_in_its_text {
        let prefix = table.decor().prefix().and_then(|p| p.as_str());
        let prefix = format!("\n{}", prefix.unwrap_or_default());
        table.decor_mut().set_prefix(prefix);
    }
    for (_, item) in table.iter_mut() {
        place_after(item);
    }
}

/// Add the rules of a pack in front of the others. They run on the logs they are for, and those
/// logs then go through the rules that were there before.
fn add_pack(
    doc: &mut DocumentMut,
    pack: &TelemetryPack,
    service: &str,
    kept: &mut Vec<String>,
) -> Result<(), ChangeError> {
    let mut add = parse_doc(pack.config_toml)?;
    let mut routes = take_routes(&mut add);
    let mut others = take_routes(doc);
    others.retain(|old| routes.iter().all(|new| name_of(new) != name_of(old)));
    let place = others.get(0).and_then(Table::position);
    for route in routes.iter_mut() {
        if let Some(only) = only_service(service)? {
            let filter = route.get("filter").and_then(Item::as_str).unwrap_or("true");
            let filter = if filter == "true" {
                only
            } else {
                format!("{only} && ({filter})")
            };
            route.insert("filter", toml_edit::value(filter));
        }
        if !others.is_empty() {
            route.insert("final_route", toml_edit::value(false));
        }
        place_table_after(route);
        route.set_position(place);
    }
    merge(doc, &add, Some(kept));
    for old in &others {
        routes.push(old.clone());
    }
    if let Some(pipelines) = doc.get_mut("pipelines").and_then(Item::as_table_like_mut) {
        pipelines.insert("routes", Item::ArrayOfTables(routes));
    }
    Ok(())
}

fn take_routes(doc: &mut DocumentMut) -> ArrayOfTables {
    doc.get_mut("pipelines")
        .and_then(Item::as_table_like_mut)
        .and_then(|p| p.remove("routes"))
        .and_then(|item| tables(&item))
        .unwrap_or_default()
}

fn only_service(service: &str) -> Result<Option<String>, ChangeError> {
    if service.is_empty() {
        return Ok(None);
    }
    if service.contains(['"', '\\']) || service.chars().any(char::is_control) {
        return Err(ChangeError::Wrong(
            "a service name cannot have quotes or backslashes".to_owned(),
        ));
    }
    Ok(Some(service.strip_suffix('*').map_or_else(
        || format!("service == \"{service}\""),
        |start| format!("service starts_with \"{start}\""),
    )))
}

// ---------------------------------------------------------------------------------------------
// Tokens and passwords
// ---------------------------------------------------------------------------------------------

/// Whether a setting with this name holds a token or password.
pub fn is_secret_name(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    [
        "token",
        "password",
        "secret",
        "secret_access_key",
        "secret_id",
        "connection_string",
        "api_key",
        "key_hex",
        "salt",
    ]
    .iter()
    .any(|end| key.ends_with(end))
}

/// An address without what gives access to it. `None` if it can be shown as it is.
pub(crate) fn hidden_address(address: &str) -> Option<String> {
    hidden(None, "", address)
}

/// Headers can carry keys under any name, so only the harmless ones are shown.
fn is_secret(parent: Option<&str>, key: &str) -> bool {
    if matches!(parent, Some("extra_headers" | "headers")) {
        return ![
            "accept",
            "content-type",
            "user-agent",
            "x-sumo-category",
            "x-sumo-name",
            "x-sumo-host",
            "cx-application-name",
            "cx-subsystem-name",
            "stream-name",
            "x-axiom-dataset",
            "x-hdx-table",
            "x-p-stream",
        ]
        .contains(&key.to_ascii_lowercase().as_str());
    }
    is_secret_name(key)
}

/// What to show for a value, when it is not the value itself.
fn hidden(parent: Option<&str>, key: &str, value: &str) -> Option<String> {
    if value.is_empty() || is_reference(value) || value.starts_with("file://") {
        return None;
    }
    if is_secret(parent, key) {
        return Some(HIDDEN.to_owned());
    }
    let (scheme, rest) = value.split_once("://")?;
    let mut shown = format!("{scheme}://");
    let mut rest = rest;
    let host_end = rest.find(['/', '?']).unwrap_or(rest.len());
    if let Some(at) = rest[..host_end].rfind('@')
        && let Some((user, _)) = rest[..at].split_once(':')
    {
        let _ = write!(shown, "{user}:{HIDDEN}");
        rest = &rest[at..];
    }
    // The address of a chat webhook is its password.
    for (at, path) in [
        ("hooks.slack.com", "/services/"),
        ("discord.com", "/api/webhooks/"),
        (".webhook.office.com", "/webhookb2/"),
    ] {
        if let Some((host, _)) = rest.split_once(path)
            && host.ends_with(at)
        {
            let _ = write!(shown, "{host}{path}{HIDDEN}");
            return Some(shown);
        }
    }
    let (path, query) = rest
        .split_once('?')
        .map_or((rest, None), |(p, q)| (p, Some(q)));
    // The code in a Sumo Logic HTTP Source address is its secret.
    if let Some(secret) = crate::tls::sumo_secret_range(path) {
        let _ = write!(
            shown,
            "{}{HIDDEN}{}",
            &path[..secret.start],
            &path[secret.end..]
        );
    } else {
        shown.push_str(path);
    }
    if let Some(query) = query {
        let query: Vec<String> = query
            .split('&')
            .map(|pair| match pair.split_once('=') {
                Some((name, _)) if name == "sig" || name == "key" || is_secret_name(name) => {
                    format!("{name}={HIDDEN}")
                }
                _ => pair.to_owned(),
            })
            .collect();
        let _ = write!(shown, "?{}", query.join("&"));
    }
    (shown != value).then_some(shown)
}

/// The settings without tokens and passwords, for showing them to people.
pub fn hide_secrets(text: &str) -> String {
    let Ok(mut doc) = text.parse::<DocumentMut>() else {
        return String::new();
    };
    each_text(doc.as_table_mut(), &mut Vec::new(), &mut |path, value| {
        let (parent, key) = last_two(path);
        hidden(parent, key, value).map(Ok)
    })
    .map_or_else(|_| String::new(), |()| doc.to_string())
}

/// Where each text is, and the text.
fn texts_in(doc: &DocumentMut) -> Vec<(Vec<String>, String)> {
    let mut texts = Vec::new();
    let _ = each_text(
        doc.clone().as_table_mut(),
        &mut Vec::new(),
        &mut |path, value| {
            texts.push((path.to_vec(), value.to_owned()));
            None
        },
    );
    texts
}

/// Put the tokens and passwords back that [`hide_secrets`] took out.
fn fill_hidden(mut doc: DocumentMut, current: &DocumentMut) -> Result<DocumentMut, ChangeError> {
    let (after, before) = (texts_in(&doc), texts_in(current));
    // The same place in an entry with the same address that had another name, if no other entry can be
    // meant.
    let renamed = |path: &[String], value: &str| {
        let was_here = |old: &[String]| {
            let others = path
                .iter()
                .zip(old)
                .enumerate()
                .filter(|(_, (a, b))| a != b);
            let [(at, _)] = others.collect::<Vec<_>>()[..] else {
                return false;
            };
            let (new, old_entry) = (&path[..=at], &old[..=at]);
            let same_address = before.iter().all(|(place, address)| {
                let Some([key]) = place.strip_prefix(old_entry) else {
                    return true;
                };
                let shown = hidden(None, key, address).unwrap_or_else(|| address.clone());
                !["endpoint", "url"].contains(&key.as_str())
                    || after.iter().any(|(place, now)| {
                        now == &shown && place.strip_prefix(new) == Some(std::slice::from_ref(key))
                    })
            });
            at > 0
                && at + 1 < path.len()
                && old.len() == path.len()
                && same_address
                && !after.iter().any(|(new, _)| new.starts_with(old_entry))
        };
        let (parent, key) = last_two(path);
        let fits = |known: &str| hidden(parent, key, known).as_deref() == Some(value);
        let mut found = before
            .iter()
            .filter(|(old, known)| was_here(old) && fits(known));
        let (_, known) = found.next()?;
        found.next().is_none().then_some(known.as_str())
    };
    each_text(doc.as_table_mut(), &mut Vec::new(), &mut |path, value| {
        if !value.contains(HIDDEN) {
            return None;
        }
        let (parent, key) = last_two(path);
        let known = find_text(current.as_table(), path)
            .filter(|known| hidden(parent, key, known).as_deref() == Some(value))
            .or_else(|| renamed(path, value));
        Some(known.map(str::to_owned).ok_or_else(|| {
            ChangeError::Wrong(format!(
                "{} is hidden and there is no such value yet. Type it in.",
                path.join(".")
            ))
        }))
    })?;
    Ok(doc)
}

/// Settings that a person sends back, with the hidden tokens and passwords filled in.
///
/// # Errors
/// Returns a [`ChangeError`] if there is nothing to fill in, or if this is not TOML.
pub fn restore_secrets(text: &str, current: &str) -> Result<String, ChangeError> {
    if !text.contains(HIDDEN) {
        return Ok(text.to_owned());
    }
    Ok(fill_hidden(parse_doc(text)?, &parse_doc(current)?)?.to_string())
}

fn last_two(path: &[String]) -> (Option<&str>, &str) {
    let key = path.last().map_or("", String::as_str);
    let parent = path.len().checked_sub(2).map(|i| path[i].as_str());
    (parent, key)
}

type Swap<'a> = dyn FnMut(&[String], &str) -> Option<Result<String, ChangeError>> + 'a;

/// Call `f` with every text in a table. What it returns takes the place of the text.
fn each_text(
    table: &mut dyn TableLike,
    path: &mut Vec<String>,
    f: &mut Swap<'_>,
) -> Result<(), ChangeError> {
    for (key, item) in table.iter_mut() {
        path.push(key.get().to_owned());
        each_text_in(item, path, f)?;
        path.pop();
    }
    Ok(())
}

fn each_text_in(
    item: &mut Item,
    path: &mut Vec<String>,
    f: &mut Swap<'_>,
) -> Result<(), ChangeError> {
    if let Some(text) = item.as_str() {
        if let Some(new) = f(path, text) {
            let mut new = toml_edit::Value::from(new?);
            if let Some(old) = item.as_value() {
                *new.decor_mut() = old.decor().clone();
            }
            *item = Item::Value(new);
        }
    } else if let Some(list) = item.as_array_of_tables_mut() {
        for (i, entry) in list.iter_mut().enumerate() {
            path.push(name_of(entry).map_or_else(|| i.to_string(), str::to_owned));
            each_text(entry, path, f)?;
            path.pop();
        }
    } else if let Some(table) = item.as_table_like_mut() {
        each_text(table, path, f)?;
    } else if let Some(list) = item.as_array_mut() {
        let entries = list.iter_mut().filter_map(|v| v.as_inline_table_mut());
        for (i, entry) in entries.enumerate() {
            let name = ["name", "id"].iter().find_map(|k| entry.get(k)?.as_str());
            path.push(name.map_or_else(|| i.to_string(), str::to_owned));
            each_text(entry, path, f)?;
            path.pop();
        }
    }
    Ok(())
}

fn find_text<'a>(table: &'a dyn TableLike, path: &[String]) -> Option<&'a str> {
    let (first, rest) = path.split_first()?;
    find_in(table.get(first)?, rest)
}

fn find_in<'a>(item: &'a Item, path: &[String]) -> Option<&'a str> {
    let Some((first, rest)) = path.split_first() else {
        return item.as_str();
    };
    if let Some(list) = item.as_array_of_tables() {
        let mut entries = list.iter().enumerate();
        let entry = entries.find(|(i, t)| is_entry(name_of(t), *i, first))?.1;
        return find_text(entry, rest);
    }
    if let Some(list) = item.as_array() {
        let mut entries = list.iter().filter_map(|v| v.as_inline_table()).enumerate();
        let entry = entries.find(|(i, t)| {
            let name = ["name", "id"].iter().find_map(|k| t.get(k)?.as_str());
            is_entry(name, *i, first)
        })?;
        return find_text(entry.1, rest);
    }
    find_text(item.as_table_like()?, path)
}

fn is_entry(name: Option<&str>, index: usize, wanted: &str) -> bool {
    name.map_or_else(|| index.to_string() == wanted, |name| name == wanted)
}

// ---------------------------------------------------------------------------------------------
// What a change does
// ---------------------------------------------------------------------------------------------

/// What a change does to the settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub before: String,
    pub after: String,
    pub changes: Vec<Change>,
    /// Values that a pack suggested and that stay as they are.
    pub kept: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub kind: Kind,
    /// Such as "Destination splunk".
    pub what: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Added,
    Changed,
    Removed,
}

impl Kind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Changed => "changed",
            Self::Removed => "removed",
        }
    }

    fn of(before: Option<&Value>, after: Option<&Value>) -> Self {
        match (before, after) {
            (None, _) => Self::Added,
            (_, None) => Self::Removed,
            _ => Self::Changed,
        }
    }
}

/// What to call a part of the settings.
const PARTS: &[(&str, &str)] = &[
    ("agents", "AI agents"),
    ("arena", "Memory for traces"),
    ("cardinality", "Limit on metrics"),
    ("cluster", "Cluster"),
    ("cold_tap", "Archive"),
    ("control_plane", "Leader"),
    ("destinations", "Destinations"),
    ("hot_export", "OpenTelemetry export"),
    ("ingress", "Ports and limits"),
    ("io_uring", "Fast network mode"),
    ("log_types", "Log types"),
    ("logging", "Hallow's own log"),
    ("logs", "Which logs are new"),
    ("lookups", "Lookup tables"),
    ("metric_transforms", "Metric rules"),
    ("pii", "Hiding personal data"),
    ("pipelines", "Rules"),
    ("red_metrics", "Request metrics"),
    ("sampling", "Trace sampling"),
    ("search", "Search"),
    ("secrets", "Secrets"),
];

/// Lists with named entries, and what to call an entry.
const LISTS: &[(&str, &str, &str)] = &[
    ("agents", "prices", "Price"),
    ("destinations", "destinations", "Destination"),
    ("destinations", "routes", "Destination route"),
    ("pipelines", "routes", "Rule"),
    ("pipelines", "pipelines", "Steps"),
    ("sources", "collectors", "Collector"),
];

impl Plan {
    /// Compare two settings.
    ///
    /// # Errors
    /// Returns a [`ChangeError`] if one of them is not TOML.
    pub fn between(before: &str, after: &str) -> Result<Self, ChangeError> {
        let read = |text: &str| {
            toml::from_str::<Value>(text)
                .map_err(|e| ChangeError::Wrong(format!("the settings are not valid TOML: {e}")))
        };
        let (old, new) = (read(before)?, read(after)?);
        let mut changes = Vec::new();
        for section in keys(Some(&old), Some(&new)) {
            compare_section(&section, old.get(&section), new.get(&section), &mut changes);
        }
        Ok(Self {
            before: before.to_owned(),
            after: after.to_owned(),
            changes,
            kept: Vec::new(),
            warnings: warnings(&old, &new),
        })
    }

    pub const fn changes_nothing(&self) -> bool {
        self.changes.is_empty()
    }

    /// Top-level parts that this change touches.
    pub fn sections(&self) -> BTreeSet<String> {
        let read = |text: &str| toml::from_str::<Value>(text).ok();
        let (old, new) = (read(&self.before), read(&self.after));
        let mut touched = keys(old.as_ref(), new.as_ref());
        touched
            .retain(|k| old.as_ref().and_then(|v| v.get(k)) != new.as_ref().and_then(|v| v.get(k)));
        touched
    }

    /// The lines that change, without tokens and passwords.
    pub fn diff(&self) -> String {
        line_diff(
            "now",
            &hide_secrets(&self.before),
            "after",
            &hide_secrets(&self.after),
        )
    }

    /// The fields of a JSON object, without the braces.
    pub fn write_json(&self, out: &mut String) {
        out.push_str("\"config_toml\":");
        push_json_str(out, &hide_secrets(&self.after));
        out.push_str(",\"diff\":");
        push_json_str(out, &self.diff());
        out.push_str(",\"changes\":[");
        for (i, change) in self.changes.iter().enumerate() {
            let _ = write!(
                out,
                "{}{{\"kind\":\"{}\",\"what\":",
                if i > 0 { "," } else { "" },
                change.kind.as_str()
            );
            push_json_str(out, &change.what);
            out.push_str(",\"detail\":");
            push_json_str(out, &change.detail);
            out.push('}');
        }
        out.push(']');
        for (name, list) in [("kept", &self.kept), ("warnings", &self.warnings)] {
            let _ = write!(out, ",\"{name}\":[");
            for (i, text) in list.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_json_str(out, text);
            }
            out.push(']');
        }
    }
}

/// The lines that differ, with three lines around them.
pub fn line_diff(from: &str, before: &str, to: &str, after: &str) -> String {
    similar::TextDiff::from_lines(before, after)
        .unified_diff()
        .context_radius(3)
        .header(from, to)
        .to_string()
}

fn keys(a: Option<&Value>, b: Option<&Value>) -> BTreeSet<String> {
    [a, b]
        .into_iter()
        .flatten()
        .filter_map(Value::as_table)
        .flat_map(|t| t.keys().cloned())
        .collect()
}

fn compare_section(
    section: &str,
    old: Option<&Value>,
    new: Option<&Value>,
    changes: &mut Vec<Change>,
) {
    if old == new {
        return;
    }
    let mut listed = Vec::new();
    for (_, list, label) in LISTS.iter().filter(|(s, _, _)| *s == section) {
        listed.push(*list);
        let before = entries(old.and_then(|v| v.get(list)));
        let after = entries(new.and_then(|v| v.get(list)));
        compare_entries(label, &before, &after, changes);
    }
    if section == "sources" {
        let more = |v: Option<&Value>| v.and_then(|v| v.get("more")).cloned();
        let (old_more, new_more) = (more(old), more(new));
        for name in keys(old_more.as_ref(), new_more.as_ref()) {
            let of = |v: &Option<Value>| v.as_ref().and_then(|v| v.get(&name)).cloned();
            let (a, b) = (of(&old_more), of(&new_more));
            for source in keys(a.as_ref(), b.as_ref()) {
                let of = |v: &Option<Value>| v.as_ref().and_then(|v| v.get(&source)).cloned();
                let what = format!("Source {source} {name}");
                push_change(&what, of(&a).as_ref(), of(&b).as_ref(), changes);
            }
        }
        for source in keys(old, new) {
            if source != "more" && !listed.contains(&source.as_str()) {
                let (a, b) = (
                    old.and_then(|v| v.get(&source)),
                    new.and_then(|v| v.get(&source)),
                );
                push_change(&format!("Source {source}"), a, b, changes);
            }
        }
        return;
    }
    let rest = |v: Option<&Value>| {
        let mut v = v?.clone();
        if let Some(t) = v.as_table_mut() {
            for list in &listed {
                t.remove(*list);
            }
        }
        Some(v)
    };
    let name = PARTS.iter().find(|(key, _)| *key == section);
    push_change(
        name.map_or(section, |(_, name)| name),
        rest(old).as_ref(),
        rest(new).as_ref(),
        changes,
    );
}

fn entries(list: Option<&Value>) -> Vec<(String, &Value)> {
    let list = list.and_then(Value::as_array);
    list.into_iter()
        .flatten()
        .enumerate()
        .map(|(i, entry)| {
            let name = entry.get("name").or_else(|| entry.get("model"));
            let name = name.and_then(Value::as_str);
            (name.map_or_else(|| i.to_string(), str::to_owned), entry)
        })
        .collect()
}

fn compare_entries(
    label: &str,
    old: &[(String, &Value)],
    new: &[(String, &Value)],
    changes: &mut Vec<Change>,
) {
    let find = |list: &[(String, &Value)], name: &str| list.iter().position(|(n, _)| n == name);
    for (name, value) in old {
        let after = find(new, name).map(|i| new[i].1);
        push_change(&format!("{label} {name}"), Some(value), after, changes);
    }
    for (name, value) in new {
        if find(old, name).is_none() {
            push_change(&format!("{label} {name}"), None, Some(value), changes);
        }
    }
    let stays = |a: &[(String, &Value)], b: &[(String, &Value)]| -> Vec<String> {
        a.iter()
            .filter(|(n, _)| find(b, n).is_some())
            .map(|(n, _)| n.clone())
            .collect()
    };
    if label == "Rule" && stays(old, new) != stays(new, old) {
        changes.push(Change {
            kind: Kind::Changed,
            what: "Order of the rules".to_owned(),
            detail: new
                .iter()
                .map(|(n, _)| n.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        });
    }
}

/// Values to list for one change.
const SHOWN: usize = 12;
/// The same for something new or gone.
const SHOWN_NEW: usize = 4;
/// Values that say what a thing is.
const FIRST: &[&str] = &[
    "kind", "endpoint", "addr", "filter", "pipeline", "output", "steps", "preset", "url",
];

fn push_change(what: &str, old: Option<&Value>, new: Option<&Value>, changes: &mut Vec<Change>) {
    let mut details = Vec::new();
    let mut path = Vec::new();
    // The values of something that goes away are listed like those of something new.
    let (from, to) = if new.is_none() {
        (None, old)
    } else {
        (old, new)
    };
    collect(from, to, &mut path, &mut details);
    if old.is_some() && new.is_some() && details.is_empty() {
        return;
    }
    // An empty `[pipelines]` next to its lists is not worth a line.
    let nothing = |v: Option<&Value>| {
        v.and_then(Value::as_table)
            .is_none_or(toml::Table::is_empty)
    };
    if nothing(old) && nothing(new) {
        return;
    }
    let mut shown = SHOWN;
    if old.is_none() || new.is_none() {
        // The lines are all there below, so only the ones that say what it is.
        let rank = |detail: &String| {
            let key = detail.split(' ').next().unwrap_or_default();
            FIRST.iter().position(|k| *k == key).unwrap_or(FIRST.len())
        };
        details.sort_by_key(rank);
        shown = SHOWN_NEW;
    }
    let more = details.len().saturating_sub(shown);
    details.truncate(shown);
    if more > 0 {
        details.push(format!("{more} more"));
    }
    changes.push(Change {
        kind: Kind::of(old, new),
        what: what.to_owned(),
        detail: details.join(", "),
    });
}

/// List the values that differ, such as `table: events → events_v2`.
fn collect(
    old: Option<&Value>,
    new: Option<&Value>,
    path: &mut Vec<String>,
    out: &mut Vec<String>,
) {
    // (a pipeline without `steps` has none, like one with an empty list)
    let no_steps = |v: Option<&Value>| v.is_none_or(|v| v.as_array().is_some_and(Vec::is_empty));
    let is_steps = path.last().is_some_and(|key| key == "steps");
    if old == new || is_steps && no_steps(old) && no_steps(new) {
        return;
    }
    let table = |v: Option<&Value>| v.is_none_or(Value::is_table);
    if table(old) && table(new) {
        for key in keys(old, new) {
            path.push(key.clone());
            collect(
                old.and_then(|v| v.get(&key)),
                new.and_then(|v| v.get(&key)),
                path,
                out,
            );
            path.pop();
        }
        return;
    }
    let name = path.join(".");
    if name == "name" && (old.is_none() || new.is_none()) {
        return;
    }
    let (parent, key) = last_two(path);
    let show = |v: &Value| short(parent, key, v);
    out.push(match (old, new) {
        (Some(a), Some(b)) => match (show(a), show(b)) {
            (a, b) if a == b => format!("{name} is different"),
            (a, b) => format!("{name}: {a} → {b}"),
        },
        (Some(v), None) => format!("{name}: {} → not set", show(v)),
        (None, Some(v)) => format!("{name} = {}", show(v)),
        (None, None) => return,
    });
}

fn short(parent: Option<&str>, key: &str, value: &Value) -> String {
    match value {
        Value::String(text) => hidden(parent, key, text).unwrap_or_else(|| {
            if text.chars().count() > 80 {
                format!("{}…", text.chars().take(80).collect::<String>())
            } else {
                text.clone()
            }
        }),
        Value::Array(list) if list.iter().any(Value::is_table) => {
            let types: Option<Vec<&str>> = list.iter().map(|v| v.get("type")?.as_str()).collect();
            match (types, list.len()) {
                (Some(types), _) => types.join(", "),
                (None, 1) => "1 entry".to_owned(),
                (None, n) => format!("{n} entries"),
            }
        }
        Value::Array(list) => {
            let shown: Vec<String> = list.iter().take(6).map(|v| short(parent, key, v)).collect();
            let more = if list.len() > 6 { ", …" } else { "" };
            format!("[{}{more}]", shown.join(", "))
        }
        Value::Table(_) => "set".to_owned(),
        other => other.to_string(),
    }
}

fn is_on(entry: &Value, otherwise: bool) -> bool {
    entry
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(otherwise)
}

pub const NOWHERE: &str = "No destination is left, so logs are not sent anywhere.";

/// Warning that some logs go nowhere.
pub const LEFT_OUT: &str = "Logs that no route takes are not sent anywhere. To keep them, add a \
                            destination that gets all logs.";

/// Consequences that are easy to miss in a list of values.
fn warnings(old: &Value, new: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let closed: Vec<(String, String)> = listening(old)
        .into_iter()
        .filter(|port| !listening(new).contains(port))
        .collect();
    for (source, address) in closed {
        out.push(format!(
            "The {source} source stops listening on {address}. Logs sent there are refused."
        ));
    }

    let (had, has) = (destinations(old), destinations(new));
    let gone: Vec<&str> = had.difference(&has).map(String::as_str).collect();
    if !had.is_empty() && has.is_empty() {
        out.push(NOWHERE.to_owned());
    } else if !gone.is_empty() {
        out.push(format!("Nothing is sent to {} any more.", gone.join(", ")));
    }

    let rules = entries(new.get("pipelines").and_then(|p| p.get("routes")));
    let takes_all = |rule: &Value| {
        let text = |key| rule.get(key).and_then(Value::as_str);
        let is = |key| rule.get(key).and_then(Value::as_bool);
        let ends = is("final_route").unwrap_or(true) && !is("copy").unwrap_or(false);
        matches!(text("filter").map(str::trim), None | Some("" | "true")) && ends
    };
    if let Some(first) = rules.iter().position(|(_, rule)| takes_all(rule))
        && first + 1 < rules.len()
    {
        let never: Vec<&str> = rules[first + 1..].iter().map(|(n, _)| n.as_str()).collect();
        out.push(format!(
            "The rule {} takes every log, so these rules after it never run: {}.",
            rules[first].0,
            never.join(", ")
        ));
    }

    let had = left_out(old);
    out.extend(left_out(new).into_iter().filter(|w| !had.contains(w)));

    let shown = no_longer_hidden(old, new);
    if !shown.is_empty() {
        out.push(format!("No longer hidden in logs: {}.", shown.join(", ")));
    }

    let known = variables(old);
    let missing: Vec<String> = variables(new).difference(&known).cloned().collect();
    if !missing.is_empty() {
        out.push(format!(
            "Every machine needs {} in the environment of Hallow.",
            missing.join(", ")
        ));
    }
    out
}

/// Kinds of personal data in `[pii]`, and whether they are hidden when nothing is said.
const HIDDEN_KINDS: &[(&str, &str, bool)] = &[
    ("detect_ssn", "US Social Security numbers", true),
    ("detect_credit_card", "card numbers", true),
    ("detect_email", "email addresses", true),
    ("detect_jwt", "login tokens", true),
    ("detect_aws_key", "AWS keys", true),
    ("detect_gcp_key", "Google Cloud keys", true),
    ("detect_github_token", "GitHub tokens", true),
    ("detect_ipv4", "IP addresses", false),
    ("detect_phone", "phone numbers", false),
];

/// What was hidden before and is not after.
fn no_longer_hidden(old: &Value, new: &Value) -> Vec<&'static str> {
    let hides = |settings: &Value, key: &str, otherwise: bool| {
        settings.get("pii").is_some_and(|pii| {
            let on = |key, otherwise| pii.get(key).and_then(Value::as_bool).unwrap_or(otherwise);
            on("enabled", false) && on(key, otherwise)
        })
    };
    HIDDEN_KINDS
        .iter()
        .filter(|(key, _, on)| hides(old, key, *on) && !hides(new, key, *on))
        .map(|(_, name, _)| *name)
        .collect()
}

fn left_out(settings: &Value) -> Vec<String> {
    let part = |key: &str| settings.get(key).cloned();
    let destinations = part("destinations").and_then(|d| d.try_into::<DestinationsConfig>().ok());
    let pipelines = part("pipelines").and_then(|p| p.try_into::<PipelinesConfig>().ok());
    let logs = part("logs").and_then(|logs| logs.try_into::<LogsConfig>().ok());
    let mut out = logs.map_or_else(Vec::new, |logs| logs.warnings());
    if let Some(d) = destinations {
        out.extend(d.left_out(&pipelines.unwrap_or_default()));
        if d.leaves_logs_out() {
            out.push(LEFT_OUT.to_owned());
        }
    }
    out
}

/// Sources that wait for logs on a port, with the port.
fn listening(settings: &Value) -> BTreeSet<(String, String)> {
    let sources = settings.get("sources").and_then(Value::as_table);
    let more = sources.and_then(|sources| sources.get("more")?.as_table());
    let more = more.into_iter().flatten();
    let more = more.filter_map(|(_, more)| more.as_table());
    sources
        .into_iter()
        .chain(more)
        .flatten()
        .filter(|(_, source)| is_on(source, false))
        .flat_map(|(name, source)| {
            let fields = source.as_table().into_iter().flatten();
            fields
                .filter(|(key, _)| *key == "addr" || key.ends_with("_addr"))
                .filter_map(|(_, v)| v.as_str().filter(|v| !v.is_empty()))
                // NATS has an address too, but that is a server to connect to.
                .filter(move |v| !v.contains("://") && name != "nats")
                .map(|address| (name.clone(), address.to_owned()))
        })
        .collect()
}

/// Destinations that are switched on.
fn destinations(settings: &Value) -> BTreeSet<String> {
    let Some(section) = settings.get("destinations") else {
        return BTreeSet::new();
    };
    if !is_on(section, false) {
        return BTreeSet::new();
    }
    entries(section.get("destinations"))
        .into_iter()
        .filter(|(_, entry)| is_on(entry, true))
        .map(|(name, _)| name)
        .collect()
}

/// Environment variables that the settings read.
fn variables(settings: &Value) -> BTreeSet<String> {
    fn walk(value: &Value, out: &mut BTreeSet<String>) {
        match value {
            Value::Table(table) => {
                for (key, value) in table {
                    match value.as_str() {
                        Some(name) if key.ends_with("_env") && !name.trim().is_empty() => {
                            out.insert(name.trim().to_owned());
                        }
                        Some(text) => {
                            if let Some(name) = text.trim().strip_prefix("env://") {
                                out.insert(name.to_owned());
                            }
                        }
                        None => walk(value, out),
                    }
                }
            }
            Value::Array(list) => list.iter().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    walk(settings, &mut out);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::control::packs::builtin_packs;
    use crate::control::preview::{PreviewEngine, PreviewRequest};

    const NOW: &str = r#"# Our edge machines
[pii]
enabled = true
detect_ssn = false # not in Canada

[sources.syslog]
enabled = true
udp_addr = "0.0.0.0:6101"

[pipelines]
enabled = true

[[pipelines.routes]]
name = "everything"
filter = "true"
pipeline = "clean"

[[pipelines.pipelines]]
name = "clean"
steps = [{ type = "redact_pii" }]

[destinations]
enabled = true

# Security team
[[destinations.destinations]]
name = "splunk"
kind = "splunk_hec"
endpoint = "https://splunk:8088"
token = "abc-123"

[[destinations.destinations]]
name = "s3"
kind = "webhook"
endpoint = "https://me:pass@files/in?sig=xyz&day=1"
"#;

    fn ask(json: &str) -> ChangeRequest {
        ChangeRequest::parse(json.as_bytes()).unwrap()
    }

    fn add(toml: &str) -> ChangeRequest {
        ChangeRequest {
            config_toml: toml.to_owned(),
            mode: Some(Mode::Add),
            ..Default::default()
        }
    }

    fn whats(plan: &Plan) -> Vec<String> {
        let line = |c: &Change| format!("{} {}: {}", c.kind.as_str(), c.what, c.detail);
        plan.changes.iter().map(line).collect()
    }

    #[test]
    fn a_typo_is_refused() {
        for (body, message) in [
            (r#"{"canary":10}"#, "unknown field 'canary'"),
            (r#"{"canary_pct":0}"#, "from 1 to 100"),
            (r#"{"canary_pct":300}"#, "from 1 to 100"),
            (r#"{"canary_pct":"some"}"#, "from 1 to 100"),
            (r#"{"mode":"merge"}"#, "add"),
            (r#"{"save":1}"#, "true or false"),
            (r#"{"based_on":"x"}"#, "version number"),
            (r#"{"group":"#, "not valid JSON"),
        ] {
            let error = ChangeRequest::parse(body.as_bytes()).unwrap_err();
            assert!(error.contains(message), "{body}: {error}");
        }
        let req = ask(r#"{"id":"pci-hipaa-pii","canary_pct":10,"based_on":3,"group":null}"#);
        assert_eq!((req.canary_pct, req.based_on), (Some(10), Some(3)));
        assert_eq!(req.group(), "default");
        assert_eq!(req.title(), "Added the pack Personal and card data");
        assert_eq!(
            ChangeRequest::parse(b"[pii]\n").unwrap().config_toml,
            "[pii]\n"
        );
        assert!(add("  \n").plan(NOW, Mode::Add).is_err());
        assert!(add("# nothing").plan(NOW, Mode::Replace).is_err());
        assert!(add("[pii]\nenabled = 7").plan(NOW, Mode::Add).is_err());
    }

    #[test]
    fn a_pipeline_without_steps_is_the_same_with_an_empty_list() {
        let now = "[pipelines]\nenabled = true\n\n[[pipelines.pipelines]]\nname = \"as_it_is\"\n";
        let plan = |steps: &str| {
            let after = format!("{now}steps = {steps}\n");
            let ask = ChangeRequest {
                config_toml: after,
                mode: Some(Mode::Replace),
                ..Default::default()
            };
            whats(&ask.plan(now, Mode::Replace).unwrap())
        };
        assert_eq!(plan("[]"), Vec::<String>::new());
        assert_eq!(plan("[{ type = \"parse_json\" }]").len(), 1);
    }

    #[test]
    fn adding_keeps_everything_else_and_the_comments() {
        let plan = add(
            "# From the form\n[destinations]\nenabled = true\n\n[[destinations.destinations]]\n\
             name = \"splunk\"\nkind = \"splunk_hec\"\nendpoint = \"https://splunk-2:8088\"\n\
             token_env = \"SPLUNK_TOKEN\"\n\n[[destinations.destinations]]\nname = \"lake\"\n\
             kind = \"webhook\"\nendpoint = \"https://lake\"\n\n[sampling]\nkeep_errors = true\n",
        )
        .plan(NOW, Mode::Replace)
        .unwrap();
        for stays in [
            "# Our edge machines\n[pii]",
            "detect_ssn = false # not in Canada",
            "udp_addr = \"0.0.0.0:6101\"",
            "\n# Security team\n[[destinations.destinations]]\nname = \"splunk\"",
            "name = \"s3\"",
            "name = \"everything\"",
        ] {
            assert!(plan.after.contains(stays), "{stays}\n---\n{}", plan.after);
        }
        assert_eq!(plan.after.matches("name = \"splunk\"").count(), 1);
        let at = |text: &str| plan.after.find(text).unwrap();
        assert!(at("name = \"splunk\"") < at("name = \"s3\""));
        assert!(at("name = \"s3\"") < at("name = \"lake\""));
        assert_eq!(
            whats(&plan),
            [
                "changed Destination splunk: endpoint: https://splunk:8088 → \
                 https://splunk-2:8088, token: (hidden) → not set, token_env = SPLUNK_TOKEN",
                "added Destination lake: kind = webhook, endpoint = https://lake",
                "added Trace sampling: keep_errors = true",
            ]
        );
        assert_eq!(
            plan.warnings,
            ["Every machine needs SPLUNK_TOKEN in the environment of Hallow."]
        );
        // The same once more changes nothing.
        let again = add(&plan.after).plan(&plan.after, Mode::Replace).unwrap();
        assert_eq!(again.before, again.after);
        assert!(again.changes.is_empty() && again.diff().is_empty());
        // Entries written on one line are the same list.
        let plan = add("destinations.destinations = [{ name = \"s3\", kind = \"webhook\", endpoint = \"https://b\" }]")
            .plan(NOW, Mode::Add)
            .unwrap();
        assert_eq!(whats(&plan).len(), 1, "{:?}", whats(&plan));
        assert!(plan.after.contains("https://b") && plan.after.contains("abc-123"));
    }

    #[test]
    fn replacing_says_what_goes_away() {
        let plan = ChangeRequest {
            config_toml: "[pii]\nenabled = true\n\n[ingress]\nhttp_addr = \"0.0.0.0:4400\"\n"
                .into(),
            ..Default::default()
        }
        .plan(NOW, Mode::Replace)
        .unwrap();
        assert_eq!(
            whats(&plan),
            [
                "removed Destination splunk: kind = splunk_hec, endpoint = https://splunk:8088, \
                 token = (hidden)",
                "removed Destination s3: kind = webhook, \
                 endpoint = https://me:(hidden)@files/in?sig=(hidden)&day=1",
                "removed Destinations: enabled = true",
                "added Ports and limits: http_addr = 0.0.0.0:4400",
                "changed Hiding personal data: detect_ssn: false → not set",
                "removed Rule everything: filter = true, pipeline = clean",
                "removed Steps clean: steps = redact_pii",
                "removed Rules: enabled = true",
                "removed Source syslog: enabled = true, udp_addr = 0.0.0.0:6101",
            ]
        );
        assert_eq!(
            plan.warnings,
            [
                "The syslog source stops listening on 0.0.0.0:6101. Logs sent there are refused.",
                "No destination is left, so logs are not sent anywhere.",
            ]
        );
        let less = add("[pii]\ndetect_email = false\ndetect_phone = false")
            .plan(NOW, Mode::Add)
            .unwrap();
        assert_eq!(
            less.warnings,
            ["No longer hidden in logs: email addresses."]
        );
        assert!(plan.sections().contains("ingress"));
        assert!(plan.diff().contains("-token = \"(hidden)\""));
        assert!(!plan.diff().contains("abc-123"));
        let mut json = String::new();
        plan.write_json(&mut json);
        assert!(!json.contains("abc-123") && !json.contains("xyz"));
    }

    #[test]
    fn hidden_values_come_back() {
        let shown = hide_secrets(NOW);
        assert!(shown.contains("token = \"(hidden)\""));
        assert!(shown.contains("https://me:(hidden)@files/in?sig=(hidden)&day=1"));
        assert!(!shown.contains("abc-123") && !shown.contains("pass@"));
        assert_eq!(restore_secrets(&shown, NOW).unwrap(), NOW);
        // A connection with another name keeps them.
        let moved = shown.replace("name = \"splunk\"", "name = \"splunk-eu\"");
        let wanted = NOW.replace("name = \"splunk\"", "name = \"splunk-eu\"");
        assert_eq!(restore_secrets(&moved, NOW).unwrap(), wanted);
        // In another place, or for a changed address, there is nothing to put back.
        let moved = moved.replacen("endpoint = \"", "endpoint = \"https://elsewhere/", 1);
        let error = restore_secrets(&moved, NOW).unwrap_err();
        assert!(
            error
                .message()
                .contains("destinations.destinations.splunk-eu.token is hidden")
        );
        let moved = shown.replace("me:(hidden)@files", "me:(hidden)@elsewhere");
        assert!(restore_secrets(&moved, NOW).is_err());
        // One-line lists, headers, references and chat webhooks.
        let text = "a = [{ name = \"x\", token = \"t1\" }, { password = \"p\" }]\n\
                    b = [\n  { a = 1 }, # one\n  { a = 2 },\n]\n\
                    token = \"env://A\"\n\
                    [extra_headers]\nX-Scope = \"s\"\nAccept = \"json\"\nX-Sumo-Category = \"prod/app\"\n\
                    [hot_export.headers]\nX-Team = \"s\"\n[pii]\nhash_salt = \"s\"\n\
                    [slack]\nurl = \"https://hooks.slack.com/services/T0/B0/zz\"\n\
                    teams = \"https://acme.webhook.office.com/webhookb2/zz\"\n\
                    [sumo]\nendpoint = \"https://collectors.us2.sumologic.com/receiver/v1/http/ZaVnC4_secret\"\n\
                    upper = \"https://collectors.us2.sumologic.com/Receiver/v1/HTTP/ZaVnC4_mixed==\"\n";
        let shown = hide_secrets(text);
        for part in [
            "{ name = \"x\", token = \"(hidden)\" }",
            "{ password = \"(hidden)\" }",
            "b = [\n  { a = 1 }, # one\n  { a = 2 },\n]\n",
            "token = \"env://A\"",
            "X-Scope = \"(hidden)\"",
            "Accept = \"json\"",
            "X-Sumo-Category = \"prod/app\"",
            "X-Team = \"(hidden)\"",
            "hash_salt = \"(hidden)\"",
            "https://hooks.slack.com/services/(hidden)",
            "https://acme.webhook.office.com/webhookb2/(hidden)",
            "https://collectors.us2.sumologic.com/receiver/v1/http/(hidden)",
            "https://collectors.us2.sumologic.com/Receiver/v1/HTTP/(hidden)",
        ] {
            assert!(shown.contains(part), "{part}\n---\n{shown}");
        }
        assert!(!shown.contains("ZaVnC4_secret"));
        assert!(!shown.contains("ZaVnC4_mixed"));
        assert_eq!(restore_secrets(&shown, text).unwrap(), text);
        let sumo_before = "[destinations]\nenabled = true\n[[destinations.destinations]]\nname = \"s\"\nkind = \"sumo_logic\"\nendpoint = \"https://collectors.us2.sumologic.com/Receiver/v1/http/OldSecretCode==\"\n";
        let sumo_after = "[destinations]\nenabled = true\n[[destinations.destinations]]\nname = \"s\"\nkind = \"sumo_logic\"\nendpoint = \"https://collectors.eu.sumologic.com/Receiver/v1/http/NewSecretCode==\"\n";
        let sumo_plan = Plan::between(sumo_before, sumo_after).unwrap();
        let sumo_diff = sumo_plan.diff();
        assert!(!sumo_diff.contains("OldSecretCode"), "{sumo_diff}");
        assert!(!sumo_diff.contains("NewSecretCode"), "{sumo_diff}");
        assert!(
            sumo_diff.contains("collectors.us2.sumologic.com/Receiver/v1/http/(hidden)"),
            "{sumo_diff}"
        );
        assert!(
            sumo_diff.contains("collectors.eu.sumologic.com/Receiver/v1/http/(hidden)"),
            "{sumo_diff}"
        );
        assert_eq!(hide_secrets("not toml ["), "");
    }

    #[test]
    fn every_part_has_a_name() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../docs/schema/hallow-config.schema.json"))
                .unwrap();
        for part in schema["properties"].as_object().unwrap().keys() {
            assert!(
                part == "sources" || PARTS.iter().any(|(key, _)| key == part),
                "{part}"
            );
        }
    }

    /// Every setting whose name looks like a secret is hidden, or is known to be harmless.
    #[test]
    fn no_secret_setting_is_forgotten() {
        const HARMLESS: &[&str] = &[
            "access_key_id",
            "allowlist_keys",
            "aws_access_key_id",
            "detect_aws_key",
            "detect_gcp_key",
            "detect_github_token",
            "k8s_secret_mount_dir",
            "key",
            "key_column",
            "key_field",
            "keys",
            "max_keys",
            "oauth2_client_credentials",
            "oauth_token_url",
            "secrets",
            "source_key",
            "target_key",
            "token_uri",
        ];
        let schema = include_str!("../../docs/schema/hallow-config.schema.json");
        let mut names = BTreeSet::new();
        for part in schema.split('"') {
            let word = part
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
            let like = [
                "token",
                "password",
                "secret",
                "key",
                "credential",
                "connection_string",
            ];
            if word && like.iter().any(|l| part.contains(l)) {
                names.insert(part);
            }
        }
        assert!(names.contains("splunk_hec_token"), "{names:?}");
        for name in names {
            let place = ["_env", "_path", "_file"]
                .iter()
                .any(|end| name.ends_with(end));
            assert!(
                place != is_secret_name(name) || HARMLESS.contains(&name),
                "is '{name}' a secret?"
            );
        }
    }

    #[test]
    fn a_pack_goes_first_and_leaves_the_rest_alone() {
        let plan = ask(r#"{"pack":"nginx-envoy-access","service":"web*"}"#)
            .plan(NOW, Mode::Replace)
            .unwrap();
        let rules = toml::from_str::<Value>(&plan.after).unwrap();
        let rules = rules["pipelines"]["routes"].as_array().unwrap().clone();
        let names: Vec<&str> = rules.iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            ["http-access-text", "http-access-trim", "everything"]
        );
        assert_eq!(rules[1]["final_route"].as_bool(), Some(false));
        assert_eq!(
            rules[1]["filter"].as_str(),
            Some(
                "service starts_with \"web\" && (body contains \"path\" && body contains \"status\")"
            )
        );
        assert!(plan.after.contains("udp_addr = \"0.0.0.0:6101\""));
        assert!(plan.after.contains("detect_ssn = false # not in Canada"));
        assert_eq!(plan.warnings, Vec::<String>::new());
        assert!(
            whats(&plan)
                .iter()
                .any(|w| w.starts_with("added Rule http-access-trim: "))
        );

        // A second one goes in front of both, switches on what it needs, and says so.
        let next = ask(r#"{"pack":"pci-hipaa-pii"}"#)
            .plan(&plan.after, Mode::Replace)
            .unwrap();
        assert!(next.after.contains("detect_ssn = true # not in Canada"));
        assert!(
            next.warnings[0].contains("every service"),
            "{:?}",
            next.warnings
        );
        assert_eq!(next.warnings.len(), 1);
        let again = ask(r#"{"pack":"pci-hipaa-pii"}"#)
            .plan(&next.after, Mode::Replace)
            .unwrap();
        assert_eq!(
            again.before, again.after,
            "installing twice changes nothing"
        );

        // What is on without being written down stays on.
        let plan = ask(r#"{"pack":"aws-cloudtrail"}"#)
            .plan("[pii]\nenabled = true\n", Mode::Add)
            .unwrap();
        assert!(!plan.after.contains("= false"), "{}", plan.after);
        assert_eq!(plan.warnings.len(), 0, "{:?}", plan.warnings);

        for pack in builtin_packs() {
            assert!(
                !pack.config_toml.contains("detect_") || !pack.config_toml.contains("= false"),
                "{}",
                pack.id
            );
        }

        // Numbers and words stay.
        let logs = "[logs]\nquiet_after = \"9m\"\n";
        let plan = ask(r#"{"pack":"otel-noise-cut"}"#)
            .plan(logs, Mode::Add)
            .unwrap();
        assert!(plan.after.contains("quiet_after = \"9m\""));
        assert_eq!(
            plan.kept,
            ["logs.quiet_after stays \"9m\". The pack suggests \"10m\"."]
        );
        let missing = ask(r#"{"pack":"nope"}"#).plan("", Mode::Add).unwrap_err();
        assert!(matches!(missing, ChangeError::Missing(_)));
        assert!(
            ask(r#"{"pack":"pci-hipaa-pii","config_toml":"[pii]"}"#)
                .plan("", Mode::Add)
                .is_err()
        );
        assert!(
            ask(r#"{"pack":"pci-hipaa-pii","service":"a\"b"}"#)
                .plan("", Mode::Add)
                .is_err()
        );
    }

    /// With all packs in, each still does the same to its own sample logs, and none touches the
    /// format of another's.
    #[test]
    fn packs_work_next_to_each_other() {
        let mut all = String::new();
        for pack in builtin_packs() {
            let req = ChangeRequest {
                pack: pack.id.to_owned(),
                ..Default::default()
            };
            all = req.plan(&all, Mode::Replace).unwrap().after;
        }
        let run = |config_toml: &str, pack: &TelemetryPack| {
            let req = PreviewRequest {
                config_toml: config_toml.to_owned(),
                group: None,
                events: pack.sample_events.clone(),
                use_captured: false,
                cost_per_gb_usd: 1.0,
                daily_gb: 1.0,
                iterations: 1,
            };
            PreviewEngine::run(&req).unwrap()
        };
        for pack in builtin_packs() {
            let (alone, together) = (run(pack.config_toml, &pack), run(&all, &pack));
            for (a, b) in alone.diffs.iter().zip(&together.diffs) {
                if pack.for_all_logs || pack.id == "k8s-container-logs" {
                    continue;
                }
                assert_eq!(a.dropped, b.dropped, "{}: {}", pack.id, a.before_body);
                let ocsf = |body: &str| body.contains("class_uid");
                assert_eq!(ocsf(&a.after_body), ocsf(&b.after_body), "{}", pack.id);
            }
        }
    }

    #[test]
    fn rules_that_never_run_are_named() {
        let plan = add(
            "[[pipelines.routes]]\nname = \"late\"\nfilter = 'severity > 9'\npipeline = \"clean\"\n",
        )
        .plan(NOW, Mode::Add)
        .unwrap();
        assert_eq!(
            plan.warnings,
            ["The rule everything takes every log, so these rules after it never run: late."]
        );
        let route = "[[destinations.routes]]\ntargets = [\"splunk\", \"s3\"]\n";
        let all = format!("{NOW}{route}");
        let some = all.replace(route, &format!("{route}match_service = \"pay\"\n"));
        let warnings = Plan::between(&all, &some).unwrap().warnings;
        assert_eq!(warnings, [LEFT_OUT]);
        let swapped = Plan::between(
            "[[pipelines.routes]]\nname = \"a\"\n[[pipelines.routes]]\nname = \"b\"\n",
            "[[pipelines.routes]]\nname = \"b\"\n[[pipelines.routes]]\nname = \"a\"\n",
        )
        .unwrap();
        assert_eq!(whats(&swapped), ["changed Order of the rules: b, a"]);
    }
}

//! Looks for logs on this machine that nobody has to set up, for the first start.

use crate::config::{HallowConfig, state_dir};
use crate::sources::tail::{container_name, expand_watch_paths};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Where programs usually keep their logs. Of the places of one program, the first counts.
const PLACES: &[(&str, &[&str])] = &[
    (
        "containers",
        &[
            "var/log/pods/*/*/*.log",
            "var/lib/docker/containers/*/*-json.log",
        ],
    ),
    ("nginx", &["var/log/nginx/*.log"]),
    ("apache", &["var/log/apache2/*.log", "var/log/httpd/*_log"]),
    (
        "postgresql",
        &["var/log/postgresql/*.log", "var/lib/pgsql/data/log/*.log"],
    ),
    ("mysql", &["var/log/mysql/*.log"]),
    ("redis", &["var/log/redis/*.log"]),
];
/// What the system itself writes, if it has no journal.
const SYSTEM: &[&str] = &["var/log/syslog", "var/log/messages"];
const JOURNALS: &[&str] = &["var/log/journal/*/*.journal", "run/log/journal/*/*.journal"];

/// How long to watch the files to see how much comes in.
const WATCH: Duration = Duration::from_secs(1);
const MAX_READ: u64 = 4 << 20;
const MAX_NAMES: usize = 3;

#[derive(Debug)]
struct Found {
    id: &'static str,
    /// What to put into the settings. The journal has none.
    path: String,
    files: Vec<PathBuf>,
    /// Hallow may not read all of it.
    locked: bool,
}

/// The folder that has to be read for a pattern.
fn folder(pattern: &str) -> &Path {
    let fixed = pattern.find('*').map_or(pattern, |star| &pattern[..star]);
    let end = fixed.rfind('/').unwrap_or(0);
    Path::new(&pattern[..end])
}

fn is_locked(path: &Path) -> bool {
    let denied = |e: std::io::Error| e.kind() == ErrorKind::PermissionDenied;
    if path.is_file() {
        File::open(path).is_err_and(denied)
    } else {
        fs::read_dir(path).is_err_and(denied)
    }
}

fn look_at(root: &Path, id: &'static str, places: &[&str]) -> Option<Found> {
    places.iter().find_map(|place| {
        let path = root.join(place).to_string_lossy().into_owned();
        let files = expand_watch_paths(std::slice::from_ref(&path));
        let locked = is_locked(folder(&path)) || files.iter().any(|file| is_locked(file));
        (locked || !files.is_empty()).then_some(Found {
            id,
            path,
            files,
            locked,
        })
    })
}

fn look(root: &Path, has_journalctl: bool) -> Vec<Found> {
    let mut all: Vec<Found> = PLACES
        .iter()
        .filter_map(|(id, places)| look_at(root, id, places))
        .collect();
    let journal = has_journalctl.then(|| look_at(root, "journal", JOURNALS));
    all.extend(
        journal
            .flatten()
            .or_else(|| look_at(root, "system", SYSTEM)),
    );
    all
}

fn size(file: &Path) -> u64 {
    fs::metadata(file).map_or(0, |meta| meta.len())
}

/// Lines that were written after `from`.
fn new_lines(path: &Path, from: u64) -> usize {
    let mut text = Vec::new();
    let read = File::open(path).and_then(|mut file| {
        file.seek(SeekFrom::Start(from))?;
        file.take(MAX_READ).read_to_end(&mut text)
    });
    read.map_or(0, |_| memchr::memchr_iter(b'\n', &text).count())
}

/// The programs that write them, those that wrote last first.
fn names(found: &Found) -> Vec<String> {
    let changed = |path: &PathBuf| fs::metadata(path).and_then(|meta| meta.modified()).ok();
    let mut files = found.files.clone();
    files.sort_by_cached_key(|path| std::cmp::Reverse(changed(path)));
    let mut names: Vec<String> = Vec::new();
    for path in files {
        let name = container_name(&path)
            .or_else(|| Some(path.file_name()?.to_string_lossy().into_owned()));
        names.extend(name.filter(|name| !names.contains(name)));
    }
    names
}

fn describe(root: &Path, has_journalctl: bool, watch: Duration) -> Vec<Value> {
    let all = look(root, has_journalctl);
    let before: Vec<Vec<u64>> = all
        .iter()
        .map(|found| found.files.iter().map(|file| size(file)).collect())
        .collect();
    std::thread::sleep(watch);
    all.iter()
        .zip(before)
        .map(|(found, before)| {
            let is_journal = found.id == "journal";
            let grown = found.files.iter().zip(before);
            let lines: usize = grown.map(|(file, from)| new_lines(file, from)).sum();
            let names = names(found);
            json!({
                "id": found.id,
                "path": if is_journal { "" } else { &found.path },
                "count": if is_journal { 0 } else { names.len() },
                "names": if is_journal { &[] } else { &names[..names.len().min(MAX_NAMES)] },
                "locked": found.locked,
                // (the journal is not text)
                "a_second": (!is_journal && !found.locked).then_some(lines),
            })
        })
        .collect()
}

fn has_program(name: &str) -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).any(|dir| dir.join(name).is_file())
}

/// What there is to read here, and what is read and kept now.
pub(crate) async fn found_json(running: &HallowConfig) -> String {
    let look = || describe(Path::new("/"), has_program("journalctl"), WATCH);
    let found = tokio::task::spawn_blocking(look).await.unwrap_or_default();
    let state = state_dir();
    json!({
        "found": found,
        "archive": running.cold_tap.enabled,
        // (systemd names the folder of a service)
        "is_service": std::env::var_os("STATE_DIRECTORY").is_some(),
        "positions": state.join("files.json"),
        "journal_position": state.join("journal.cursor"),
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::io::Write as _;

    fn put(root: &Path, path: &str, text: &str) -> PathBuf {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn it_finds_what_is_there_and_how_much_comes_in() {
        let root = std::env::temp_dir().join(format!("hallow-found-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        assert!(describe(&root, true, Duration::ZERO).is_empty());

        let id = "ab".repeat(32);
        let docker = format!("var/lib/docker/containers/{id}");
        put(&root, &format!("{docker}/{id}-json.log"), "{}\n");
        put(
            &root,
            &format!("{docker}/config.v2.json"),
            r#"{"ID":"x","Name":"/checkout"}"#,
        );
        let access = put(&root, "var/log/nginx/access.log", "old\n");
        put(&root, "var/log/syslog", "old\n");
        put(&root, "var/log/journal/m1/system.journal", "binary\n");

        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            let mut file = fs::OpenOptions::new().append(true).open(access).unwrap();
            file.write_all(b"one\ntwo\nthr").unwrap();
        });
        let all = describe(&root, false, Duration::from_millis(600));
        writer.join().unwrap();
        let ids: Vec<&str> = all.iter().filter_map(|f| f["id"].as_str()).collect();
        assert_eq!(ids, ["containers", "nginx", "system"]);
        assert_eq!(all[0]["names"], json!(["checkout"]));
        assert_eq!(all[1]["names"], json!(["access.log"]));
        assert_eq!(all[1]["a_second"], 2);
        assert_eq!(all[2]["a_second"], 0);
        assert!(
            all[1]["path"]
                .as_str()
                .unwrap()
                .ends_with("/var/log/nginx/*.log")
        );

        // With journalctl, the journal has what syslog has.
        let all = describe(&root, true, Duration::ZERO);
        assert_eq!(
            all[2],
            json!({
                "id": "journal", "path": "", "count": 0, "names": [], "locked": false, "a_second": null,
            })
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn it_says_what_it_may_not_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!("hallow-locked-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let file = put(&root, "var/log/nginx/access.log", "old\n");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
        // (root may read everything)
        if File::open(&file).is_err() {
            let all = describe(&root, false, Duration::ZERO);
            assert_eq!(all[0]["locked"], true);
            assert_eq!(all[0]["a_second"], Value::Null);
        }
        let _ = fs::remove_dir_all(&root);
    }
}

//! A machine starts the version that its leader has, and goes back when that does not work.
//!
//! The program from the package always starts first. When a newer version was put into the state
//! folder, it hands over to that one, under the same process id. So nothing has to write to the
//! folders of the package, and a package that is newer wins.

use crate::VERSION;
use crate::config::LogLevel;
use crate::control::handover::{self, Ports};
use crate::obslog::log_event;
use crate::sources::unix_now_ns;
use bytes::Bytes;
use semver::Version;
use serde::{Deserialize, Serialize};
use sigstore_verify::trust_root::{SigstoreInstance, TrustedRoot};
use sigstore_verify::types::{Artifact, Bundle};
use sigstore_verify::{VerificationPolicy, verify};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// A release has this file with the signature of all its other files.
pub const SIGNATURE_FILE: &str = "hallow-provenance.sigstore.json";
/// Who signs a release: the build of its tag, and nobody else.
const SIGNER: &str =
    "https://github.com/surya-koritala/Hallow/.github/workflows/release.yml@refs/tags/v";
const SIGNER_SAYS: &str = "https://token.actions.githubusercontent.com";
/// A new version that stops this often right after its start does not work.
const MAX_STARTS: u32 = 3;
/// A new version works once it runs for this long and the leader answers.
const STEADY: Duration = Duration::from_secs(20);
const MAX_WITHOUT_LEADER: Duration = Duration::from_mins(5);
const TRY_OUT: Duration = Duration::from_secs(30);
/// Holds the path of the program from the package, for a version from the state folder.
const INSTALLED: &str = "HALLOW_INSTALLED";

/// The release for machines like this one, or nothing.
const PLATFORM: &str = if cfg!(target_os = "macos") && cfg!(target_arch = "aarch64") {
    "darwin-arm64"
} else if !cfg!(all(target_os = "linux", target_env = "gnu")) {
    ""
} else if cfg!(target_arch = "x86_64") {
    "linux-amd64"
} else if cfg!(target_arch = "aarch64") {
    "linux-arm64"
} else {
    ""
};

/// Name of the release file for a platform.
pub fn archive_file(platform: &str) -> String {
    format!("hallow-{platform}.tar.gz")
}

/// Whether version `a` is newer than `b`.
pub fn is_newer(a: &str, b: &str) -> bool {
    match (Version::parse(a), Version::parse(b)) {
        (Ok(a), Ok(b)) => a > b,
        _ => false,
    }
}

/// Check that `archive` is a file of the release `version`.
///
/// # Errors
/// Returns what is wrong with it.
pub fn check_signature(archive: &[u8], signature: &[u8], version: &str) -> Result<(), String> {
    check_artifact(archive.into(), signature, version)
}

fn check_artifact(file: Artifact<'_>, signature: &[u8], version: &str) -> Result<(), String> {
    let wrong = |e: String| format!("the signature of Hallow {version} is not right: {e}");
    let signature = std::str::from_utf8(signature).map_err(|e| wrong(e.to_string()))?;
    let signature = Bundle::from_json(signature).map_err(|e| wrong(e.to_string()))?;
    let known = TrustedRoot::from_embedded(SigstoreInstance::PublicGood)
        .map_err(|e| wrong(e.to_string()))?;
    let signer = VerificationPolicy::new(format!("{SIGNER}{version}"), SIGNER_SAYS);
    verify(file, &signature, &signer, &known)
        .map(|_| ())
        .map_err(|e| wrong(e.to_string()))
}

/// How a machine is doing with its upgrade, for the leader.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpgradeReport {
    pub platform: String,
    /// Why the leader cannot upgrade it.
    pub blocked: String,
    /// The version that it changes to now.
    pub to: String,
    /// The version that did not work, why, and how long ago that was.
    pub failed: String,
    pub why: String,
    pub failed_ago_ms: u64,
}

impl UpgradeReport {
    pub(super) const fn platform_here() -> &'static str {
        PLATFORM
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Failed {
    version: String,
    why: String,
    at_ms: u64,
}

/// What the state folder says.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct State {
    /// The version to start. Empty = the one from the package.
    version: String,
    works: bool,
    starts: u32,
    /// The version from the state folder that worked before.
    before: String,
    failed: Option<Failed>,
}

impl State {
    fn go_back(&mut self, why: &str) {
        self.failed = Some(Failed {
            version: std::mem::take(&mut self.version),
            why: why.to_owned(),
            at_ms: unix_now_ns() / 1_000_000,
        });
        self.version = std::mem::take(&mut self.before);
        self.works = !self.version.is_empty();
        self.starts = 0;
    }
}

type Check = fn(&[u8], &[u8], &str) -> Result<(), String>;

/// The folder with the newer versions.
#[derive(Debug, Clone)]
struct Folder {
    dir: PathBuf,
    check: Check,
}

impl Folder {
    fn of_this_machine() -> Self {
        Self {
            dir: crate::config::state_dir().join("upgrade"),
            check: check_signature,
        }
    }

    fn state(&self) -> State {
        std::fs::read(self.dir.join("state.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
    }

    fn save(&self, state: &State) -> Result<(), String> {
        let raw = serde_json::to_vec(state).map_err(|e| e.to_string())?;
        self.put(&self.dir.join("state.json"), &raw)
    }

    /// Write a file so that a power cut leaves the old one or the new one.
    fn put(&self, path: &Path, content: &[u8]) -> Result<(), String> {
        let write = || {
            let part = path.with_extension("part");
            let dir = path.parent().unwrap_or(&self.dir);
            std::fs::create_dir_all(dir)?;
            let mut file = std::fs::File::create(&part)?;
            std::io::Write::write_all(&mut file, content)?;
            file.sync_all()?;
            std::fs::rename(&part, path)
        };
        write().map_err(|e: std::io::Error| format!("{} is not writable: {e}", path.display()))
    }

    /// The program of a version, taken out of its signed archive again, so that nobody can put
    /// another one there.
    fn program(&self, version: &str) -> Result<PathBuf, String> {
        // It becomes part of a path.
        let version = Version::parse(version).map_err(|e| format!("bad version: {e}"))?;
        let version = version.to_string();
        let dir = self.dir.join(&version);
        let read = |name: &str| {
            std::fs::read(dir.join(name)).map_err(|e| format!("{name} of {version}: {e}"))
        };
        let archive = read(&archive_file(PLATFORM))?;
        (self.check)(&archive, &read(SIGNATURE_FILE)?, &version)?;
        let program = dir.join("hallow");
        take_out(&archive, &program)
            .map_err(|e| format!("Hallow {version} could not be unpacked: {e}"))?;
        Ok(program)
    }

    fn remove_all_but(&self, keep: &[&str]) {
        for entry in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let name = entry.file_name();
            if entry.path().is_dir() && !keep.iter().any(|keep| name == **keep) {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }

    /// The program to start in place of the one from the package, which has the version `own`.
    fn choose(&self, own: &str) -> Option<PathBuf> {
        let mut state = self.state();
        if state == State::default() {
            return None;
        }
        if !state.version.is_empty() && !is_newer(&state.version, own) {
            // Someone installed a package that is as new.
            state = State::default();
            self.remove_all_but(&[]);
        }
        let mut chosen = None;
        while chosen.is_none() && !state.version.is_empty() {
            let program = if state.works {
                self.program(&state.version)
            } else if state.starts >= MAX_STARTS {
                Err(format!(
                    "it stopped {MAX_STARTS} times right after its start"
                ))
            } else {
                state.starts += 1;
                self.program(&state.version)
            };
            match program {
                Ok(program) => chosen = Some(program),
                Err(why) => {
                    log_failure(&state.version, &why);
                    state.go_back(&why);
                }
            }
        }
        // Without this the starts are not counted, and a version that stops would come up forever.
        if let Err(error) = self.save(&state) {
            log_failure(&state.version, &error);
            return None;
        }
        chosen
    }
}

fn log_failure(version: &str, why: &str) {
    log_event(
        LogLevel::Error,
        "upgrade_failed",
        &[("version", version), ("error", why)],
    );
}

/// Take the program out of a release archive.
fn take_out(archive: &[u8], to: &Path) -> std::io::Result<()> {
    let mut files = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    for file in files.entries()? {
        let mut file = file?;
        if file.path()?.as_os_str() != "hallow" || !file.header().entry_type().is_file() {
            continue;
        }
        // Under a new name first, because the old file may be running.
        let part = to.with_extension("part");
        let mut out = std::fs::File::create(&part)?;
        std::io::copy(&mut file, &mut out)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            out.set_permissions(std::fs::Permissions::from_mode(0o755))?;
        }
        out.sync_all()?;
        return std::fs::rename(&part, to);
    }
    Err(std::io::Error::other("there is no program in it"))
}

/// Run a program for a short time and return what it says.
fn ask(program: &Path, args: &[OsString]) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .env_remove(INSTALLED)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("it does not start: {e}"))?;
    let end = Instant::now() + TRY_OUT;
    while child.try_wait().map_err(|e| e.to_string())?.is_none() {
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            return Err("it does not answer".to_owned());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let said = child.wait_with_output().map_err(|e| e.to_string())?;
    let text = |raw: &[u8]| String::from_utf8_lossy(raw).trim().to_owned();
    if said.status.success() {
        return Ok(text(&said.stdout));
    }
    let lines = text(&said.stderr);
    let first = lines.lines().next().unwrap_or("it stops at once");
    Err(first.to_owned())
}

/// Why the leader cannot upgrade this machine, or nothing.
fn blocked(folder: &Folder) -> String {
    let own_build = cfg!(feature = "fips")
        || cfg!(feature = "io-uring")
        || !cfg!(all(feature = "enterprise", feature = "hw-accel"));
    let container = || {
        ["/.dockerenv", "/run/.containerenv"]
            .iter()
            .any(|file| Path::new(file).exists())
    };
    let why = if std::env::var_os("KUBERNETES_SERVICE_HOST").is_some() {
        "It runs in Kubernetes. Upgrade the Helm release there."
    } else if container() {
        "It runs in a container. Start it again with the new image."
    } else if PLATFORM.is_empty() {
        "Install the new version there by hand. This is only possible on Linux and on Macs."
    } else if own_build {
        "It runs a version that you built yourselves."
    } else {
        let probe = folder.dir.join("probe");
        if folder.put(&probe, b"").is_err() {
            return format!(
                "It cannot write to {}. Let Hallow write there, or set STATE_DIRECTORY.",
                folder.dir.display()
            );
        }
        let _ = std::fs::remove_file(probe);
        ""
    };
    why.to_owned()
}

/// Where the program from the package is. It is asked for at the start, because the path is no
/// longer right after someone installed another one.
fn installed() -> Option<&'static PathBuf> {
    static PATH: OnceLock<Option<PathBuf>> = OnceLock::new();
    PATH.get_or_init(|| match std::env::var_os(INSTALLED) {
        Some(path) => Some(PathBuf::from(path)),
        None => std::env::current_exe().ok(),
    })
    .as_ref()
}

/// Put `program`, or the one from the package, in the place of this one. It only returns if that
/// fails.
#[cfg(unix)]
fn start(program: Option<&Path>, ports: &Ports) -> std::io::Error {
    use std::os::unix::process::CommandExt as _;
    let Some(installed) = installed() else {
        return std::io::Error::other("the path of this program is not known");
    };
    let mut args = std::env::args_os();
    let mut next = Command::new(program.unwrap_or(installed));
    if let Some(name) = args.next() {
        next.arg0(name);
    }
    next.args(args);
    if program.is_some() {
        next.env(INSTALLED, installed);
    } else {
        next.env_remove(INSTALLED);
    }
    let _held = ports.give(&mut next);
    next.exec()
}

#[cfg(not(unix))]
fn start(_: Option<&Path>, _: &Ports) -> std::io::Error {
    std::io::Error::other("not possible on this system")
}

/// Go on with the newer version from the state folder, if there is one. Call it before there are
/// other threads.
pub fn start_newest() {
    handover::receive();
    if installed().is_some() && std::env::var_os(INSTALLED).is_none() {
        let folder = Folder::of_this_machine();
        if let Some(program) = folder.choose(VERSION) {
            let error = start(Some(&program), &Ports::default()).to_string();
            log_failure(&folder.state().version, &error);
        }
    }
}

/// Start the version that the state folder names now. It only returns if that fails.
pub fn switch(ports: &Ports) -> std::io::Error {
    // Any version is right here, also an older one.
    let next = Folder::of_this_machine().choose("0.0.0");
    start(next.as_deref(), ports)
}

/// This version stopped because of an `error`. When it is new, go back to the one before.
pub fn stopped(error: &str) {
    if std::env::var_os(INSTALLED).is_none() {
        return;
    }
    let folder = Folder::of_this_machine();
    let mut state = folder.state();
    if state.version == VERSION && !state.works {
        log_failure(VERSION, error);
        state.go_back(error);
        if folder.save(&state).is_ok() {
            let error = switch(&Ports::default()).to_string();
            log_failure(VERSION, &error);
        }
    }
}

/// The upgrades of a running machine.
#[derive(Debug)]
pub struct Upgrader {
    folder: Folder,
    blocked: String,
    settings: Option<PathBuf>,
    started: Instant,
    /// The version that it changes to now, and what the state folder says.
    now: Mutex<(String, State)>,
    ready: Notify,
}

impl Upgrader {
    /// `settings` is the file with the settings of this machine.
    pub fn new(settings: Option<PathBuf>) -> Self {
        let folder = Folder::of_this_machine();
        let blocked = blocked(&folder);
        Self::of(folder, blocked, settings, VERSION)
    }

    fn of(folder: Folder, blocked: String, settings: Option<PathBuf>, own: &str) -> Self {
        let state = folder.state();
        // It runs, but nobody knows yet whether it works.
        let to = if state.version == own && !state.works {
            state.version.clone()
        } else {
            String::new()
        };
        Self {
            folder,
            blocked,
            settings,
            started: Instant::now(),
            now: Mutex::new((to, state)),
            ready: Notify::new(),
        }
    }

    fn now(&self) -> MutexGuard<'_, (String, State)> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn report(&self) -> UpgradeReport {
        let now = self.now();
        let failed = now.1.failed.clone().unwrap_or_default();
        UpgradeReport {
            platform: PLATFORM.to_owned(),
            blocked: self.blocked.clone(),
            to: now.0.clone(),
            failed_ago_ms: (unix_now_ns() / 1_000_000).saturating_sub(failed.at_ms),
            failed: failed.version,
            why: failed.why,
        }
    }

    /// Whether to get `version` now. From then on this machine is busy with it.
    pub(super) fn begin(&self, version: &str) -> bool {
        let mut now = self.now();
        let begins = self.blocked.is_empty() && now.0.is_empty() && is_newer(version, VERSION);
        if begins {
            version.clone_into(&mut now.0);
            now.1.failed = None;
            log_event(LogLevel::Info, "upgrade_begins", &[("version", version)]);
        }
        begins
    }

    /// Try the files of a version that `begin` allowed, and get ready to change to it.
    pub(super) async fn take(self: &Arc<Self>, files: Result<(Bytes, Bytes), String>) {
        let me = Arc::clone(self);
        let prepared = tokio::task::spawn_blocking(move || {
            let (archive, signature) = files?;
            me.prepare(&archive, &signature)
        });
        let prepared = prepared.await.unwrap_or_else(|e| Err(e.to_string()));
        let mut now = self.now();
        match prepared {
            Ok(state) => {
                now.1 = state;
                drop(now);
                self.ready.notify_one();
            }
            Err(why) => {
                let version = std::mem::take(&mut now.0);
                log_failure(&version, &why);
                now.1.failed = Some(Failed {
                    version,
                    why,
                    at_ms: unix_now_ns() / 1_000_000,
                });
                let _ = self.folder.save(&now.1);
            }
        }
    }

    fn prepare(&self, archive: &[u8], signature: &[u8]) -> Result<State, String> {
        let (version, state) = self.now().clone();
        let dir = self.folder.dir.join(&version);
        self.folder
            .put(&dir.join(archive_file(PLATFORM)), archive)?;
        self.folder.put(&dir.join(SIGNATURE_FILE), signature)?;
        let program = self.folder.program(&version)?;
        let says = ask(&program, &["--version".into()])?;
        if says != format!("hallow {version}") {
            return Err(format!("it says that it is {says}"));
        }
        // (its own file is only there after someone saved settings)
        let is_there = |file: &&PathBuf| file.exists() || **file != crate::config::own_settings();
        if let Some(file) = self.settings.as_ref().filter(is_there) {
            ask(&program, &["validate".into(), "-c".into(), file.into()])
                .map_err(|e| format!("it does not accept the settings of this machine: {e}"))?;
        }
        let next = State {
            before: if state.works {
                state.version
            } else {
                String::new()
            },
            version,
            ..State::default()
        };
        self.folder.save(&next)?;
        Ok(next)
    }

    /// The leader answered, or not. A new version has to get that far to stay.
    pub(super) fn note_leader(&self, answers: bool) {
        let mut now = self.now();
        let is_new = !now.0.is_empty() && now.0 == now.1.version && now.0 == VERSION;
        self.judge(&mut now, is_new, answers, self.started.elapsed());
    }

    fn judge(&self, now: &mut (String, State), is_new: bool, answers: bool, since: Duration) {
        if !is_new {
            return;
        }
        if answers && since >= STEADY {
            now.1.works = true;
            now.1.before.clear();
            let _ = self.folder.save(&now.1);
            self.folder.remove_all_but(&[&now.0]);
            log_event(LogLevel::Info, "upgrade_works", &[("version", &now.0)]);
            now.0.clear();
        } else if !answers && since >= MAX_WITHOUT_LEADER {
            let why = "it could not reach the leader for 5 minutes";
            log_failure(&now.0, why);
            now.1.go_back(why);
            if self.folder.save(&now.1).is_ok() {
                self.ready.notify_one();
            }
        }
    }

    /// Resolves when it is time for [`switch`].
    pub async fn ready(&self) {
        self.ready.notified().await;
    }
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use sigstore_verify::types::Sha256Hash;

    const NEXT: &str = "99.0.0";

    /// An empty folder where every signature is right.
    fn folder(name: &str) -> Folder {
        let name = format!("hallow-upgrade-{name}-{}", unix_now_ns());
        Folder {
            dir: std::env::temp_dir().join(name),
            check: |_, _, _| Ok(()),
        }
    }

    /// A release whose program answers with `script`.
    fn release(script: &str) -> Bytes {
        let content = format!("#!/bin/sh\n{script}\n");
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, "hallow", content.as_bytes())
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap().into()
    }

    fn put(folder: &Folder, version: &str) {
        let dir = folder.dir.join(version);
        folder
            .put(&dir.join(archive_file(PLATFORM)), &release("exit 0"))
            .unwrap();
        folder.put(&dir.join(SIGNATURE_FILE), b"signature").unwrap();
    }

    fn state(version: &str, works: bool) -> State {
        State {
            version: version.to_owned(),
            works,
            ..State::default()
        }
    }

    #[test]
    fn only_the_build_of_a_release_can_sign_it() {
        // The signature and the checksum of the real v0.28.3 for Linux.
        let signature =
            include_bytes!("../../tests/data/hallow-0.28.3-provenance.sigstore.json").as_slice();
        let sum = "e2842fb63a92e68b5f4c7950dfefc588f2494d6f0a30a4fd4488b29ede65746f";
        let file = Artifact::from(Sha256Hash::from_hex(sum).unwrap());
        assert_eq!(check_artifact(file.clone(), signature, "0.28.3"), Ok(()));
        // An old release does not pass as a new one, and another file does not pass at all.
        assert!(check_artifact(file, signature, "0.29.0").is_err());
        assert!(check_signature(b"something else", signature, "0.28.3").is_err());
        assert!(check_signature(b"something else", b"no signature", "0.28.3").is_err());
    }

    #[test]
    fn a_version_that_stops_is_given_up() {
        let folder = folder("stops");
        assert_eq!(folder.choose("1.0.0"), None);
        put(&folder, NEXT);
        folder.save(&state(NEXT, false)).unwrap();
        for _ in 0..MAX_STARTS {
            let program = folder.choose("1.0.0").unwrap();
            assert_eq!(program, folder.dir.join(NEXT).join("hallow"));
        }
        assert_eq!(folder.choose("1.0.0"), None);
        let failed = folder.state().failed.unwrap();
        assert_eq!(failed.version, NEXT);
        assert_eq!(failed.why, "it stopped 3 times right after its start");
        std::fs::remove_dir_all(folder.dir).unwrap();
    }

    #[test]
    fn a_version_that_works_starts_each_time_until_the_package_is_as_new() {
        let folder = folder("works");
        put(&folder, NEXT);
        folder.save(&state(NEXT, true)).unwrap();
        for _ in 0..=MAX_STARTS {
            assert!(folder.choose("1.0.0").is_some());
        }
        assert_eq!(folder.choose(NEXT), None);
        assert_eq!(folder.state(), State::default());
        assert!(!folder.dir.join(NEXT).exists());
        std::fs::remove_dir_all(folder.dir).unwrap();
    }

    #[test]
    fn a_changed_file_does_not_start() {
        let mut folder = folder("changed");
        put(&folder, NEXT);
        folder.save(&state(NEXT, true)).unwrap();
        folder.check = |_, _, _| Err("not signed".to_owned());
        assert_eq!(folder.choose("1.0.0"), None);
        assert_eq!(folder.state().failed.unwrap().why, "not signed");
        std::fs::remove_dir_all(folder.dir).unwrap();
    }

    #[tokio::test]
    async fn a_new_version_is_tried_before_the_change() {
        let folder = folder("tried");
        let settings = folder.dir.join("hallow.toml");
        let upgrader = |blocked: &str| {
            let blocked = blocked.to_owned();
            Arc::new(Upgrader::of(
                folder.clone(),
                blocked,
                Some(settings.clone()),
                VERSION,
            ))
        };
        assert!(!upgrader("It runs in a container.").begin(NEXT));
        let machine = upgrader("");
        assert!(!machine.begin("0.0.1") && !machine.begin("../../etc"));

        let says = |script: &str| Ok((release(script), Bytes::new()));
        for (files, why) in [
            (Err("no answer".to_owned()), "no answer"),
            (Ok((Bytes::new(), Bytes::new())), "could not be unpacked"),
            (says("echo hallow 1.2.3"), "it says that it is hallow 1.2.3"),
            (
                says("[ $1 = validate ] && echo bad key >&2 && exit 1; echo hallow 99.0.0"),
                "it does not accept the settings of this machine: bad key",
            ),
        ] {
            assert!(machine.begin(NEXT));
            assert!(!machine.begin(NEXT), "it is busy");
            assert_eq!(machine.report().to, NEXT);
            machine.take(files).await;
            let report = machine.report();
            assert_eq!((report.to.as_str(), report.failed.as_str()), ("", NEXT));
            assert!(report.why.contains(why), "{}", report.why);
        }
        assert!(machine.begin(NEXT));
        machine.take(says("echo hallow 99.0.0")).await;
        machine.ready().await;
        assert_eq!(folder.state(), state(NEXT, false));
        assert_eq!(machine.report().to, NEXT);
        std::fs::remove_dir_all(folder.dir).unwrap();
    }

    #[test]
    fn a_new_version_stays_when_it_reaches_the_leader() {
        let folder = folder("stays");
        put(&folder, "98.0.0");
        put(&folder, NEXT);
        let new = State {
            before: "98.0.0".to_owned(),
            ..state(NEXT, false)
        };
        folder.save(&new).unwrap();
        let machine = Upgrader::of(folder.clone(), String::new(), None, NEXT);
        assert_eq!(machine.report().to, NEXT);
        let judge = |answers, since| {
            let mut now = machine.now();
            machine.judge(&mut now, true, answers, since);
        };
        judge(true, Duration::from_secs(1));
        judge(false, Duration::from_secs(200));
        assert_eq!(folder.state(), new);
        judge(true, STEADY);
        assert_eq!(folder.state(), state(NEXT, true));
        assert_eq!(machine.report().to, "");
        assert!(!folder.dir.join("98.0.0").exists());

        folder.save(&new).unwrap();
        let machine = Upgrader::of(folder.clone(), String::new(), None, NEXT);
        machine.judge(&mut machine.now(), true, false, MAX_WITHOUT_LEADER);
        let back = folder.state();
        assert_eq!((back.version.as_str(), back.works), ("98.0.0", true));
        assert_eq!(back.failed.unwrap().version, NEXT);
        std::fs::remove_dir_all(folder.dir).unwrap();
    }
}

// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! People, keys and sign-in sessions.
//!
//! Passwords are stored as Argon2id hashes. Keys and sessions are stored as SHA-256 hashes, so
//! the saved file lets nobody sign in.

use crate::control::secrets::save_private;
use crate::control::{base64url_decode, base64url_encode, hex_encode};
use crate::enterprise::auth::{Principal, Role};
use crate::enterprise::passkeys::{
    MAX_PASSKEYS_PER_USER, Passkey, VerifiedRegistration, verify_counter,
};
use crate::sources::unix_now_ns;
use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use tokio::sync::Semaphore;

const SECOND_NS: u64 = 1_000_000_000;
const HOUR_NS: u64 = 3_600 * SECOND_NS;
const DAY_NS: u64 = 86_400 * SECOND_NS;
const MIN_PASSWORD: usize = 12;
const MAX_PASSWORD: usize = 1_024;
const FREE_TRIES: u32 = 5;
const MOST_TRIES: usize = 10_000;
const REMEMBER_TRIES_NS: u64 = 15 * 60 * SECOND_NS;
const MAX_WAIT_SECS: u64 = 60;
const MAX_LINKS: usize = 1_024;
/// Key in the wrong-try map for one-time sign-in links (cannot collide with any user name).
const LINK_TRIES_KEY: &str = "\0link";
/// Argon2 uses 19 MiB for each password it checks, so only a few run at once.
const HASHES_AT_ONCE: usize = 4;
const POISONED: &str = "accounts lock poisoned";

/// A person who can sign in to the console.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct User {
    pub role: Role,
    pub groups: Vec<String>,
    /// Argon2id hash. Empty for people who sign in with the company login.
    password: String,
    /// Who this is at the company login, as "issuer|subject". Empty for local accounts.
    company_id: String,
    pub disabled: bool,
    /// The password was made by Hallow, so the person has to choose their own first.
    pub must_change: bool,
    pub created_ns: u64,
    pub last_seen_ns: u64,
    /// `Base64url`-encoded opaque handle shared by all passkeys of this person.
    passkey_handle: String,
    passkeys: Vec<Passkey>,
    /// Sign-in links from before this time do not count, for example after a new password.
    links_after_ns: u64,
}

/// A key for a machine or a script.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Key {
    pub id: String,
    pub name: String,
    pub role: Role,
    pub groups: Vec<String>,
    pub created_by: String,
    pub created_ns: u64,
    /// 0 = never.
    pub expires_ns: u64,
    pub last_used_ns: u64,
}

/// Who a session belongs to. The role is looked up on every request, so a change counts at once.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Who {
    /// Name in the list of people.
    User(String),
    /// SHA-256 of an access token from the settings file, or of a key.
    Token(String),
    /// Someone another system signed in, such as a JWT.
    Fixed {
        subject: String,
        role: Role,
        groups: Vec<String>,
        method: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Session {
    who: Who,
    until_ns: u64,
    #[serde(default)]
    method: String,
    /// Until then a password can be set without the one before, because a link was opened.
    #[serde(default)]
    link_until_ns: u64,
}

/// Active session details looked up from a cookie.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub who: Who,
    pub method: String,
    pub via_link: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignInLink {
    user: String,
    until_ns: u64,
    #[serde(default)]
    made_ns: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    users: BTreeMap<String, User>,
    /// By SHA-256 of the key.
    keys: BTreeMap<String, Key>,
    /// By SHA-256 of the cookie.
    sessions: BTreeMap<String, Session>,
    /// One-time sign-in links, by SHA-256 of the key.
    links: BTreeMap<String, SignInLink>,
    /// Answers of the company login that were used, by SHA-256, until they are out of date.
    used: BTreeMap<String, u64>,
    /// Machines may connect without a key. Only on after an upgrade from a leader without sign-in.
    open_machines: bool,
}

/// Why a sign-in failed.
#[derive(Debug, PartialEq, Eq)]
pub enum SignInError {
    Wrong,
    /// Too many wrong passwords: seconds to wait.
    Wait(u64),
    Failed(String),
}

#[derive(Debug, Default)]
struct Tries {
    count: u32,
    until_ns: u64,
    last_ns: u64,
}

/// A change to one person. Fields that are left out stay as they are.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UserChange {
    pub name: String,
    pub role: Option<Role>,
    pub groups: Option<Vec<String>>,
    pub disabled: Option<bool>,
    pub reset_password: bool,
}

/// A key to create.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NewKey {
    pub name: String,
    pub role: Role,
    pub groups: Vec<String>,
    /// Days until it stops working. 0 = never.
    pub days: u64,
}

/// People, keys and sessions of one leader.
#[derive(Debug)]
pub struct Accounts {
    path: Option<PathBuf>,
    state: RwLock<State>,
    tries: Mutex<HashMap<(String, IpAddr), Tries>>,
    hashing: Semaphore,
    /// Only "last seen" times changed: saved by [`Accounts::save_times`].
    times_changed: AtomicBool,
}

/// SHA-256 as hex.
pub fn sha256_hex(secret: &str) -> String {
    hex_encode(digest::digest(&digest::SHA256, secret.as_bytes()).as_ref())
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut raw = [0u8; N];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| "the system gave no random numbers".to_owned())?;
    Ok(raw)
}

/// A name for something in a list.
pub(super) fn random_id() -> Result<String, String> {
    Ok(hex_encode(&random_bytes::<8>()?))
}

/// A new secret with 256 random bits.
pub(super) fn new_secret() -> Result<String, String> {
    Ok(base64url_encode(&random_bytes::<32>()?))
}

/// A password that is easy to type: 100 random bits, without letters that look alike.
fn new_password() -> Result<String, String> {
    const LETTERS: &[u8; 32] = b"abcdefghjkmnpqrstuvwxyz23456789w";
    let raw = random_bytes::<20>()?;
    let mut out = String::with_capacity(23);
    for (i, b) in raw.iter().enumerate() {
        if i > 0 && i % 5 == 0 {
            out.push('-');
        }
        out.push(char::from(LETTERS[usize::from(b % 32)]));
    }
    Ok(out)
}

fn check_password_rules(password: &str) -> Result<(), String> {
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!(
            "the password needs at least {MIN_PASSWORD} characters"
        ));
    }
    if password.len() > MAX_PASSWORD {
        return Err("the password is too long".to_owned());
    }
    Ok(())
}

fn hash_password(password: &str) -> Result<String, String> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| format!("could not hash the password: {e}"))
}

fn password_fits(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}

/// Checked for names that do not exist, so an answer takes the same time for every name.
fn nobody_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| hash_password("nobody has this password").unwrap_or_default())
}

fn clean_name(raw: &str) -> Result<String, String> {
    let name = raw.trim().to_ascii_lowercase();
    if name.is_empty()
        || name.len() > 128
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || "@._+-".contains(c))
    {
        return Err("a name has letters, numbers and @ . _ + - only".to_owned());
    }
    Ok(name)
}

fn clean_groups(groups: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = groups
        .into_iter()
        .map(|g| g.trim().to_owned())
        .filter(|g| !g.is_empty())
        .collect();
    out.sort();
    out.dedup();
    if out.is_empty() || out.iter().any(|g| g == "*") {
        return vec!["*".to_owned()];
    }
    out
}

impl User {
    fn principal(&self, name: &str) -> Principal {
        Principal {
            subject: name.to_owned(),
            role: self.role,
            groups: self.groups.clone(),
            auth_method: if self.company_id.is_empty() {
                "password".to_owned()
            } else {
                "company".to_owned()
            },
        }
    }

    fn json(&self, name: &str) -> Value {
        json!({
            "name": name, "role": self.role, "groups": self.groups,
            "company": !self.company_id.is_empty(), "disabled": self.disabled,
            "must_change": self.must_change, "created_ns": self.created_ns,
            "last_seen_ns": self.last_seen_ns,
            "has_password": !self.password.is_empty(),
            "passkeys": self.passkeys.iter().map(Passkey::json).collect::<Vec<_>>(),
        })
    }
}

impl Key {
    fn json(&self) -> Value {
        json!({
            "id": self.id, "name": self.name, "role": self.role, "groups": self.groups,
            "created_by": self.created_by, "created_ns": self.created_ns,
            "expires_ns": self.expires_ns, "last_used_ns": self.last_used_ns,
        })
    }
}

impl State {
    fn has_admin(&self) -> bool {
        self.users
            .values()
            .any(|u| u.role == Role::Admin && !u.disabled)
    }

    fn drop_sessions_of(&mut self, name: &str) {
        self.sessions
            .retain(|_, s| !matches!(&s.who, Who::User(n) if n == name));
    }

    fn drop_links_of(&mut self, name: &str) {
        for (hash, link) in self.links.iter().filter(|(_, link)| link.user == name) {
            self.used.insert(hash.clone(), link.until_ns);
        }
        self.links.retain(|_, link| link.user != name);
        // (this leader may not know all of them yet)
        if let Some(user) = self.users.get_mut(name) {
            user.links_after_ns = unix_now_ns();
        }
    }

    /// Add the links in `saved` accounts that this leader does not know, because somebody made them
    /// with `hallow leader sign-in-link` while it ran.
    fn take_links(&mut self, saved: &[u8]) {
        let Ok(saved) = serde_json::from_slice::<Self>(saved) else {
            return;
        };
        for (hash, link) in saved.links {
            let Some(user) = self.users.get(&link.user) else {
                continue;
            };
            // (0.31.1 does not say when it made one, and the command line makes them for a day)
            let made_ns = match link.made_ns {
                0 => link.until_ns.saturating_sub(DAY_NS),
                made_ns => made_ns,
            };
            let counts = made_ns > user.links_after_ns.max(user.created_ns);
            if counts && !self.used.contains_key(&hash) {
                self.links.entry(hash).or_insert(link);
            }
        }
    }
}

impl Accounts {
    /// Open the saved accounts, or start empty. Without a path nothing is kept after a restart.
    ///
    /// # Errors
    /// Returns a message if the file cannot be read or is damaged.
    pub fn open(path: Option<PathBuf>) -> Result<Self, String> {
        let state = match path.as_deref().map(fs::read_to_string) {
            None => State::default(),
            Some(Ok(raw)) => {
                serde_json::from_str(&raw).map_err(|e| format!("accounts.json is damaged: {e}"))?
            }
            Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            Some(Err(e)) => return Err(format!("cannot read accounts.json: {e}")),
        };
        Ok(Self {
            path,
            state: RwLock::new(state),
            tries: Mutex::new(HashMap::new()),
            hashing: Semaphore::new(HASHES_AT_ONCE),
            times_changed: AtomicBool::new(false),
        })
    }

    /// Everything as JSON, to share with the other leaders.
    ///
    /// # Errors
    /// Returns a message if the lock is poisoned.
    pub fn to_json(&self) -> Result<String, String> {
        let state = self.state.read().map_err(|_| POISONED.to_owned())?;
        serde_json::to_string(&*state).map_err(|e| e.to_string())
    }

    /// Take over what another leader saved.
    ///
    /// # Errors
    /// Returns a message if the JSON is damaged or cannot be saved here.
    pub fn replace(&self, raw: &str) -> Result<(), String> {
        let new: State =
            serde_json::from_str(raw).map_err(|e| format!("shared accounts are damaged: {e}"))?;
        self.change(|state| {
            *state = new;
            Ok(())
        })
    }

    /// Change the state and save it. Nothing changes when `f` fails.
    fn change<T>(&self, f: impl FnOnce(&mut State) -> Result<T, String>) -> Result<T, String> {
        let mut state = self.state.write().map_err(|_| POISONED.to_owned())?;
        if let Some(saved) = self.path.as_ref().and_then(|path| fs::read(path).ok()) {
            state.take_links(&saved);
        }
        let out = f(&mut state)?;
        let now = unix_now_ns();
        state.sessions.retain(|_, s| s.until_ns > now);
        state.links.retain(|_, l| l.until_ns > now);
        state.used.retain(|_, until_ns| *until_ns > now);
        if let Some(ref path) = self.path {
            save(path, &state)?;
        }
        self.times_changed.store(false, Ordering::Relaxed);
        Ok(out)
    }

    /// Save the "last seen" times when there are new ones. Returns whether it did.
    ///
    /// # Errors
    /// Returns a message if the file cannot be written.
    pub fn save_times(&self) -> Result<bool, String> {
        if !self.times_changed.load(Ordering::Relaxed) {
            return Ok(false);
        }
        self.change(|_| Ok(true))
    }

    /// Whether anyone can sign in here.
    pub fn has_people(&self) -> bool {
        self.state.read().is_ok_and(|s| !s.users.is_empty())
    }

    /// Whether machines may connect without a key.
    pub fn open_machines(&self) -> bool {
        self.state.read().is_ok_and(|s| s.open_machines)
    }

    /// Let machines connect without a key, or stop that.
    ///
    /// # Errors
    /// Returns a message if it cannot be saved.
    pub fn set_open_machines(&self, open: bool) -> Result<(), String> {
        self.change(|s| {
            s.open_machines = open;
            Ok(())
        })
    }

    /// Create or reset the account `admin`. Returns the password when Hallow made it.
    ///
    /// # Errors
    /// Returns a message if the password is too short or cannot be saved.
    pub fn set_admin(&self, password: Option<&str>) -> Result<Option<String>, String> {
        let made = match password {
            Some(p) => {
                check_password_rules(p)?;
                None
            }
            None => Some(new_password()?),
        };
        let hash = hash_password(password.or(made.as_deref()).unwrap_or_default())?;
        self.change(|s| {
            s.drop_sessions_of("admin");
            s.drop_links_of("admin");
            let user = s.users.entry("admin".to_owned()).or_default();
            let passkey_handle = std::mem::take(&mut user.passkey_handle);
            let passkeys = std::mem::take(&mut user.passkeys);
            *user = User {
                role: Role::Admin,
                groups: vec!["*".to_owned()],
                password: hash,
                must_change: made.is_some(),
                created_ns: unix_now_ns(),
                passkey_handle,
                passkeys,
                ..User::default()
            };
            Ok(())
        })?;
        Ok(made)
    }

    async fn hash(&self, password: String) -> Result<String, String> {
        let _turn = self.hashing.acquire().await.map_err(|e| e.to_string())?;
        tokio::task::spawn_blocking(move || hash_password(&password))
            .await
            .map_err(|e| e.to_string())?
    }

    async fn fits(&self, password: String, hash: String) -> Result<bool, String> {
        let _turn = self.hashing.acquire().await.map_err(|e| e.to_string())?;
        tokio::task::spawn_blocking(move || password_fits(&password, &hash))
            .await
            .map_err(|e| e.to_string())
    }

    fn seconds_to_wait(&self, who: &(String, IpAddr)) -> u64 {
        let now = unix_now_ns();
        self.tries.lock().map_or(0, |t| {
            t.get(who)
                .map_or(0, |t| t.until_ns.saturating_sub(now).div_ceil(SECOND_NS))
        })
    }

    fn count_try(&self, who: (String, IpAddr), ok: bool) {
        let Ok(mut tries) = self.tries.lock() else {
            return;
        };
        if ok {
            tries.remove(&who);
            return;
        }
        let now = unix_now_ns();
        if tries.len() >= MOST_TRIES {
            // Many names with one guess each do not make room for more guesses of one name.
            let is_recent = |t: &Tries| now.saturating_sub(t.last_ns) < REMEMBER_TRIES_NS;
            tries.retain(|_, t| t.count > 1 && is_recent(t));
        }
        if tries.len() >= MOST_TRIES {
            // Those with the most guesses stay, and of the same many the newest.
            let weight = |t: &Tries| (t.count, t.last_ns);
            let mut weights: Vec<_> = tries.values().map(weight).collect();
            let half = weights.len() / 2;
            let (_, middle, _) = weights.select_nth_unstable(half);
            let middle = *middle;
            tries.retain(|_, t| weight(t) > middle);
        }
        let t = tries.entry(who).or_default();
        t.last_ns = now;
        t.count = t.count.saturating_add(1);
        if t.count >= FREE_TRIES {
            let secs = 1u64 << (t.count - FREE_TRIES).min(6);
            t.until_ns = now + secs.min(MAX_WAIT_SECS) * SECOND_NS;
        }
    }

    /// Check a name and password. Returns the clean name and whether a new password is needed.
    ///
    /// # Errors
    /// Returns why the sign-in failed. A wrong name and a wrong password look the same.
    pub async fn check_password(
        &self,
        name: &str,
        password: &str,
        from: IpAddr,
    ) -> Result<(String, bool), SignInError> {
        let name = clean_name(name).map_err(|_| SignInError::Wrong)?;
        let who = (name.clone(), network_of(from));
        let wait = self.seconds_to_wait(&who);
        if wait > 0 {
            return Err(SignInError::Wait(wait));
        }
        // (that is no guess, and would be a cheap way to push others out of the list of them)
        if password.len() > MAX_PASSWORD {
            return Err(SignInError::Wrong);
        }
        let user = self
            .state
            .read()
            .map_err(|_| SignInError::Failed(POISONED.to_owned()))?
            .users
            .get(&name)
            .filter(|u| !u.password.is_empty())
            .cloned();
        let hash = user
            .as_ref()
            .map_or_else(|| nobody_hash().to_owned(), |u| u.password.clone());
        let fits = self.fits(password.to_owned(), hash).await;
        let fits = fits.map_err(SignInError::Failed)?;
        let ok = user.filter(|u| fits && !u.disabled);
        self.count_try(who, ok.is_some());
        ok.map_or(Err(SignInError::Wrong), |u| Ok((name, u.must_change)))
    }

    /// Make a one-time sign-in link key for `name`, valid for `hours`. Only its SHA-256 is stored.
    ///
    /// # Errors
    /// Returns a message if the person does not exist, is turned off, or uses company login.
    pub fn add_sign_in_link(&self, name: &str, hours: u64) -> Result<String, String> {
        let name = clean_name(name)?;
        let hours = hours.clamp(1, 24 * 30);
        let key = new_secret()?;
        let hash = sha256_hex(&key);
        let now = unix_now_ns();
        self.change(|s| {
            s.links.retain(|_, l| l.until_ns > now);
            if s.links.len() >= MAX_LINKS {
                return Err("too many unused sign-in links exist right now".to_owned());
            }
            let user = s
                .users
                .get(&name)
                .ok_or_else(|| format!("{name} has no account"))?;
            if user.disabled {
                return Err(format!("{name} is turned off"));
            }
            if !user.company_id.is_empty() {
                return Err(format!(
                    "{name} signs in with the company login and cannot use a sign-in link"
                ));
            }
            s.links.insert(
                hash,
                SignInLink {
                    user: name,
                    until_ns: now.saturating_add(hours.saturating_mul(HOUR_NS)),
                    made_ns: now,
                },
            );
            Ok(())
        })?;
        Ok(key)
    }

    /// Check and consume a one-time sign-in link key.
    ///
    /// Wrong keys count against the same rate limit as wrong passwords.
    ///
    /// # Errors
    /// Returns [`SignInError::Wrong`] if invalid/expired/used, or [`SignInError::Wait`] when limited.
    pub fn use_sign_in_link(&self, key: &str, from: IpAddr) -> Result<(String, bool), SignInError> {
        let who = (LINK_TRIES_KEY.to_owned(), network_of(from));
        let wait = self.seconds_to_wait(&who);
        if wait > 0 {
            return Err(SignInError::Wait(wait));
        }
        if key.is_empty() || key.len() > 256 {
            self.count_try(who, false);
            return Err(SignInError::Wrong);
        }
        let hash = sha256_hex(key);
        let now = unix_now_ns();
        let unknown = || "unknown link".to_owned();
        let outcome = self.change(|state| {
            let link = state.links.remove(&hash).ok_or_else(unknown)?;
            state.used.insert(hash.clone(), link.until_ns);
            let user = state.users.get(&link.user);
            let user = user.filter(|u| !u.disabled && u.company_id.is_empty());
            let in_time = user.filter(|_| link.until_ns > now);
            Ok(in_time.map(|user| (link.user.clone(), user.must_change)))
        });
        let outcome = match outcome {
            Err(error) if error != unknown() => return Err(SignInError::Failed(error)),
            outcome => outcome.ok().flatten(),
        };
        self.count_try(who, outcome.is_some());
        outcome.ok_or(SignInError::Wrong)
    }

    /// Whether the link with this key has to be looked for where several leaders share accounts.
    pub fn lacks_link(&self, key: &str, from: IpAddr) -> bool {
        let who = (LINK_TRIES_KEY.to_owned(), network_of(from));
        if key.is_empty() || key.len() > 256 || self.seconds_to_wait(&who) > 0 {
            return false;
        }
        let hash = sha256_hex(key);
        let is_new = |s: &State| !s.links.contains_key(&hash) && !s.used.contains_key(&hash);
        self.state.read().is_ok_and(|state| is_new(&state))
    }

    /// Add the links in the `saved` accounts of several leaders that this one does not know.
    pub fn take_links(&self, saved: &str) {
        if let Ok(mut state) = self.state.write() {
            state.take_links(saved.as_bytes());
        }
    }

    /// Start a session. Returns the secret for the cookie.
    ///
    /// # Errors
    /// Returns a message if it cannot be saved.
    pub fn start_session(&self, who: Who, hours: u64) -> Result<String, String> {
        self.start_session_with(who, hours, "", false)
    }

    /// Start a session recording how the person signed in. Returns the secret for the cookie.
    ///
    /// # Errors
    /// Returns a message if it cannot be saved.
    pub fn start_session_with(
        &self,
        who: Who,
        hours: u64,
        method: &str,
        via_link: bool,
    ) -> Result<String, String> {
        let secret = new_secret()?;
        let now = unix_now_ns();
        let method = method.to_owned();
        self.change(|s| {
            if let Who::User(ref name) = who
                && let Some(u) = s.users.get_mut(name)
            {
                u.last_seen_ns = now;
            }
            s.sessions.insert(
                sha256_hex(&secret),
                Session {
                    who,
                    until_ns: now.saturating_add(hours.saturating_mul(HOUR_NS)),
                    method,
                    link_until_ns: if via_link { now + HOUR_NS } else { 0 },
                },
            );
            Ok(())
        })?;
        Ok(secret)
    }

    /// End every session belonging to `name`.
    ///
    /// # Errors
    /// Returns a message if it cannot be saved.
    pub fn end_all_sessions(&self, name: &str) -> Result<(), String> {
        self.change(|s| {
            s.drop_sessions_of(name);
            Ok(())
        })
    }

    /// Note that an answer of the company login was used, so a copy of it lets nobody in.
    ///
    /// # Errors
    /// Returns a message if it was used before or cannot be saved.
    pub fn use_once(&self, answer: &str, until_ns: u64) -> Result<(), String> {
        self.change(|s| {
            if s.used.insert(sha256_hex(answer), until_ns).is_some() {
                return Err("this sign-in was used before, please try again".to_owned());
            }
            Ok(())
        })
    }

    /// End the session with this secret.
    ///
    /// # Errors
    /// Returns a message if it cannot be saved.
    pub fn end_session(&self, secret: &str) -> Result<(), String> {
        self.change(|s| {
            s.sessions.remove(&sha256_hex(secret));
            Ok(())
        })
    }

    /// Who a session belongs to, or `None` when it ended.
    pub fn session(&self, secret: &str) -> Option<Who> {
        self.session_info(secret).map(|info| info.who)
    }

    /// Details of an active session, or `None` when it ended.
    pub fn session_info(&self, secret: &str) -> Option<SessionInfo> {
        let state = self.state.read().ok()?;
        let session = state.sessions.get(&sha256_hex(secret))?;
        (session.until_ns > unix_now_ns()).then(|| SessionInfo {
            who: session.who.clone(),
            method: session.method.clone(),
            via_link: session.link_until_ns > unix_now_ns(),
        })
    }

    /// Whether `name` is an active local account (not a company login).
    pub fn is_local_user(&self, name: &str) -> bool {
        self.state.read().is_ok_and(|s| {
            s.users
                .get(name)
                .is_some_and(|u| !u.disabled && u.company_id.is_empty())
        })
    }

    /// Whether `name` currently has a password set.
    pub fn has_password(&self, name: &str) -> bool {
        self.state.read().is_ok_and(|s| {
            s.users
                .get(name)
                .is_some_and(|u| !u.disabled && !u.password.is_empty())
        })
    }

    /// Whether any active local account has at least one passkey.
    pub fn has_passkeys(&self) -> bool {
        self.state.read().is_ok_and(|s| {
            s.users
                .values()
                .any(|u| !u.disabled && u.company_id.is_empty() && !u.passkeys.is_empty())
        })
    }

    /// Whether `name` has at least one passkey.
    pub fn user_has_passkey(&self, name: &str) -> bool {
        self.state.read().is_ok_and(|s| {
            s.users
                .get(name)
                .is_some_and(|u| !u.disabled && !u.passkeys.is_empty())
        })
    }

    /// Ensure `name` has a `WebAuthn` user handle and return it with existing credential IDs.
    ///
    /// # Errors
    /// Returns a message if the person cannot add another passkey.
    pub fn ensure_user_handle(&self, name: &str) -> Result<(Vec<u8>, Vec<String>), String> {
        let existing = {
            let state = self.state.read().map_err(|_| POISONED.to_owned())?;
            let user = state
                .users
                .get(name)
                .ok_or_else(|| "this account is gone".to_owned())?;
            if user.disabled {
                return Err("this account is turned off".to_owned());
            }
            if !user.company_id.is_empty() {
                return Err("accounts from a company login cannot add local passkeys".to_owned());
            }
            if user.passkeys.len() >= MAX_PASSKEYS_PER_USER {
                return Err(format!(
                    "you already have {MAX_PASSKEYS_PER_USER} passkeys. Remove one before adding \
                     another."
                ));
            }
            let ids: Vec<String> = user
                .passkeys
                .iter()
                .map(|p| p.credential_id.clone())
                .collect();
            if user.passkey_handle.is_empty() {
                None
            } else {
                base64url_decode(&user.passkey_handle).map(|h| (h, ids))
            }
        };
        if let Some(ready) = existing {
            return Ok(ready);
        }
        let raw = random_bytes::<32>()?;
        let encoded = base64url_encode(&raw);
        let ids = self.change(|s| {
            let user = s.users.get_mut(name).ok_or("this account is gone")?;
            if user.passkey_handle.is_empty() {
                user.passkey_handle = encoded;
            }
            Ok(user
                .passkeys
                .iter()
                .map(|p| p.credential_id.clone())
                .collect())
        })?;
        let handle = self
            .state
            .read()
            .map_err(|_| POISONED.to_owned())?
            .users
            .get(name)
            .and_then(|u| base64url_decode(&u.passkey_handle))
            .ok_or_else(|| "could not read user handle".to_owned())?;
        Ok((handle, ids))
    }

    /// Store a verified passkey for `name`. Completes first-start setup if `must_change` was set.
    ///
    /// # Errors
    /// Returns a message if the limit is reached, the credential exists, or saving fails.
    pub fn add_passkey(&self, name: &str, reg: VerifiedRegistration) -> Result<Passkey, String> {
        let id = random_id()?;
        let now = unix_now_ns();
        self.change(|s| {
            let duplicate = s.users.values().any(|u| {
                u.passkeys
                    .iter()
                    .any(|p| p.credential_id == reg.credential_id)
            });
            if duplicate {
                return Err("this passkey is already registered".to_owned());
            }
            let user = s.users.get_mut(name).ok_or("this account is gone")?;
            if user.disabled {
                return Err("this account is turned off".to_owned());
            }
            if !user.company_id.is_empty() {
                return Err("accounts from a company login cannot add local passkeys".to_owned());
            }
            if user.passkeys.len() >= MAX_PASSKEYS_PER_USER {
                return Err(format!(
                    "you already have {MAX_PASSKEYS_PER_USER} passkeys. Remove one before adding \
                     another."
                ));
            }
            let passkey = Passkey {
                id,
                name: reg.name,
                credential_id: reg.credential_id,
                alg: reg.alg,
                public_key: reg.public_key,
                sign_count: reg.sign_count,
                created_ns: now,
                last_used_ns: 0,
            };
            user.passkeys.push(passkey.clone());
            if user.must_change {
                user.must_change = false;
                // Drop Hallow's generated one-time password once a passkey completes setup.
                user.password.clear();
                s.drop_links_of(name);
            }
            Ok(passkey)
        })
    }

    /// Look up an active local user and passkey by `Base64url` credential ID.
    pub fn find_passkey(&self, credential_id: &str) -> Option<(String, Vec<u8>, Passkey)> {
        let state = self.state.read().ok()?;
        for (name, user) in &state.users {
            if user.disabled || !user.company_id.is_empty() {
                continue;
            }
            if let Some(pk) = user
                .passkeys
                .iter()
                .find(|p| p.credential_id == credential_id)
            {
                let handle = base64url_decode(&user.passkey_handle)?;
                return Some((name.clone(), handle, pk.clone()));
            }
        }
        None
    }

    /// Update a passkey's counter and last-used time after signature verification.
    ///
    /// # Errors
    /// Returns a message if the counter went backwards or saving fails.
    pub fn record_passkey_use(
        &self,
        name: &str,
        credential_id: &str,
        new_count: u32,
    ) -> Result<(), String> {
        let now = unix_now_ns();
        self.change(|s| {
            let user = s.users.get_mut(name).ok_or("this account is gone")?;
            if user.disabled || !user.company_id.is_empty() {
                return Err("this account cannot sign in".to_owned());
            }
            let pk = user
                .passkeys
                .iter_mut()
                .find(|p| p.credential_id == credential_id)
                .ok_or("this passkey is gone")?;
            verify_counter(pk.sign_count, new_count)?;
            pk.sign_count = new_count;
            pk.last_used_ns = now;
            user.last_seen_ns = now;
            Ok(())
        })
    }

    /// List passkeys for `name`, or `None` if no such user exists.
    pub fn passkeys_of(&self, name: &str) -> Option<Vec<Passkey>> {
        let state = self.state.read().ok()?;
        state.users.get(name).map(|u| u.passkeys.clone())
    }

    /// Remove one passkey by its short ID. Returns the removed passkey's name.
    ///
    /// # Errors
    /// Returns a message if the user or passkey does not exist or cannot be saved.
    pub fn remove_passkey(&self, name: &str, passkey_id: &str) -> Result<String, String> {
        self.change(|s| {
            let user = s
                .users
                .get_mut(name)
                .ok_or_else(|| format!("{name} has no account"))?;
            let pos = user
                .passkeys
                .iter()
                .position(|p| p.id == passkey_id)
                .ok_or("there is no such passkey")?;
            Ok(user.passkeys.remove(pos).name)
        })
    }

    /// The person with this name and whether they need a new password first.
    pub fn person(&self, name: &str) -> Option<(Principal, bool)> {
        let state = self.state.read().ok()?;
        let user = state.users.get(name).filter(|u| !u.disabled)?;
        Some((user.principal(name), user.must_change))
    }

    /// The key with this SHA-256, unless it ended.
    pub fn key_by_hash(&self, hash: &str) -> Option<Principal> {
        let now = unix_now_ns();
        let (principal, last_used) = {
            let state = self.state.read().ok()?;
            let key = state.keys.get(hash)?;
            if key.expires_ns != 0 && key.expires_ns <= now {
                return None;
            }
            let principal = Principal {
                subject: key.name.clone(),
                role: key.role,
                groups: key.groups.clone(),
                auth_method: "key".to_owned(),
            };
            (principal, key.last_used_ns)
        };
        // Written down once a minute: heartbeats come every few seconds.
        if now.saturating_sub(last_used) > 60 * SECOND_NS
            && let Ok(mut state) = self.state.write()
            && let Some(key) = state.keys.get_mut(hash)
        {
            key.last_used_ns = now;
            self.times_changed.store(true, Ordering::Relaxed);
        }
        Some(principal)
    }

    /// Change someone's own password and end their other sessions and links.
    ///
    /// # Errors
    /// Returns a message if the current password is wrong or the new one does not fit the rules.
    pub async fn change_password(
        &self,
        name: &str,
        current: &str,
        new: &str,
        from: IpAddr,
    ) -> Result<(), String> {
        check_password_rules(new)?;
        if current == new {
            return Err("choose a password that is different from the current one".to_owned());
        }
        match self.check_password(name, current, from).await {
            Ok(_) => {}
            Err(SignInError::Wrong) => return Err("the current password is wrong".to_owned()),
            Err(SignInError::Wait(s)) => {
                return Err(format!("too many wrong passwords, wait {s} seconds"));
            }
            Err(SignInError::Failed(e)) => return Err(e),
        }
        let hash = self.hash(new.to_owned()).await?;
        self.change(|s| {
            let user = s.users.get_mut(name).ok_or("this account is gone")?;
            user.password = hash;
            user.must_change = false;
            s.drop_sessions_of(name);
            s.drop_links_of(name);
            Ok(())
        })
    }

    /// Set a password without the one before, for someone who opened a one-time link or only has a
    /// passkey. Ends all their sessions and links.
    ///
    /// # Errors
    /// Returns a message if the password does not fit the rules or the account is unavailable.
    pub async fn set_first_password(&self, name: &str, new: &str) -> Result<(), String> {
        check_password_rules(new)?;
        let hash = self.hash(new.to_owned()).await?;
        self.change(|s| {
            let user = s.users.get_mut(name).ok_or("this account is gone")?;
            if user.disabled {
                return Err("this account is turned off".to_owned());
            }
            if !user.company_id.is_empty() {
                return Err(format!(
                    "{name} signs in with the company login, which decides the password"
                ));
            }
            user.password = hash;
            user.must_change = false;
            s.drop_sessions_of(name);
            s.drop_links_of(name);
            Ok(())
        })
    }

    /// Add a person. Returns `(name, first_password, invite_link_key)`, shown once.
    ///
    /// # Errors
    /// Returns a message if the name is taken or not allowed.
    pub async fn add_user(&self, new: UserChange) -> Result<(String, String, String), String> {
        let name = clean_name(&new.name)?;
        let password = new_password()?;
        let link_key = new_secret()?;
        let link_hash = sha256_hex(&link_key);
        let hash = self.hash(password.clone()).await?;
        let now = unix_now_ns();
        self.change(|s| {
            if s.users.contains_key(&name) {
                return Err(format!("{name} already has an account"));
            }
            s.links.retain(|_, l| l.until_ns > now);
            if s.links.len() >= MAX_LINKS {
                return Err("too many unused sign-in links exist right now".to_owned());
            }
            s.users.insert(
                name.clone(),
                User {
                    role: person_role(new.role.unwrap_or_default())?,
                    groups: clean_groups(new.groups.unwrap_or_default()),
                    password: hash,
                    must_change: true,
                    created_ns: now,
                    ..User::default()
                },
            );
            s.links.insert(
                link_hash,
                SignInLink {
                    user: name.clone(),
                    until_ns: now.saturating_add(7 * DAY_NS),
                    made_ns: now,
                },
            );
            Ok(())
        })?;
        Ok((name, password, link_key))
    }

    /// Change a person. Returns a new password when one was asked for.
    ///
    /// # Errors
    /// Returns a message if there is no such person or no admin would be left.
    pub async fn change_user(&self, change: UserChange) -> Result<Option<String>, String> {
        let name = clean_name(&change.name)?;
        let made = if change.reset_password {
            let password = new_password()?;
            let hash = self.hash(password.clone()).await?;
            Some((password, hash))
        } else {
            None
        };
        self.change_people(|s| {
            let user = s
                .users
                .get_mut(&name)
                .ok_or_else(|| format!("{name} has no account"))?;
            if !user.company_id.is_empty()
                && (made.is_some() || change.role.is_some() || change.groups.is_some())
            {
                return Err(format!(
                    "{name} signs in with the company login, which decides the role and password"
                ));
            }
            if let Some(role) = change.role {
                user.role = person_role(role)?;
            }
            if let Some(groups) = change.groups {
                user.groups = clean_groups(groups);
            }
            if let Some(off) = change.disabled {
                user.disabled = off;
            }
            let end_sessions = user.disabled || made.is_some();
            if let Some((_, ref hash)) = made {
                user.password.clone_from(hash);
                user.must_change = true;
            }
            if end_sessions {
                s.drop_sessions_of(&name);
                s.drop_links_of(&name);
            }
            Ok(())
        })?;
        Ok(made.map(|(password, _)| password))
    }

    /// Remove a person and end their sessions.
    ///
    /// # Errors
    /// Returns a message if there is no such person or no admin would be left.
    pub fn remove_user(&self, name: &str) -> Result<(), String> {
        self.change_people(|s| {
            s.users
                .remove(name)
                .ok_or_else(|| format!("{name} has no account"))?;
            s.drop_sessions_of(name);
            s.drop_links_of(name);
            Ok(())
        })
    }

    /// A change to people that must not leave the leader without an admin.
    fn change_people(
        &self,
        f: impl FnOnce(&mut State) -> Result<(), String>,
    ) -> Result<(), String> {
        self.change(|s| {
            let had_admin = s.has_admin();
            let before = s.users.clone();
            let sessions = s.sessions.clone();
            let links = s.links.clone();
            let done = f(s);
            if done.is_ok() && (!had_admin || s.has_admin()) {
                return Ok(());
            }
            s.users = before;
            s.sessions = sessions;
            s.links = links;
            done?;
            Err("someone has to stay admin: make another person admin first".to_owned())
        })
    }

    /// Someone the company login let in: note them, so admins see them and can turn them off.
    ///
    /// # Errors
    /// Returns a message if the name belongs to someone else or the account is off.
    pub fn company_user(
        &self,
        name: &str,
        company_id: &str,
        role: Role,
        groups: Vec<String>,
    ) -> Result<String, String> {
        let mut name = clean_name(name)?;
        let role = person_role(role)?;
        self.change(|s| {
            // (the name can change, or be missing when the service does not answer)
            let own = |(_, user): &(&String, &User)| user.company_id == company_id;
            if let Some((off, _)) = s.users.iter().filter(own).find(|(_, user)| user.disabled) {
                return Err(format!("the account {off} is turned off"));
            }
            let has_name = s
                .users
                .get(&name)
                .is_some_and(|u| u.company_id == company_id);
            if !has_name && let Some((known, _)) = s.users.iter().find(own) {
                name.clone_from(known);
            }
            let user = s.users.entry(name.clone()).or_insert_with(|| User {
                company_id: company_id.to_owned(),
                created_ns: unix_now_ns(),
                ..User::default()
            });
            if user.company_id != company_id {
                return Err(format!("the name {name} belongs to another account here"));
            }
            if user.disabled {
                return Err(format!("the account {name} is turned off"));
            }
            user.role = role;
            user.groups = clean_groups(groups);
            Ok(())
        })?;
        Ok(name)
    }

    /// Create a key. Returns its id and the key itself, shown once.
    ///
    /// # Errors
    /// Returns a message if it has no name.
    pub fn add_key(&self, new: NewKey, by: &str) -> Result<(String, String), String> {
        let name = new.name.trim().to_owned();
        if name.is_empty() || name.len() > 128 {
            return Err("give the key a name".to_owned());
        }
        let secret = format!("hk_{}", new_secret()?);
        let hash = sha256_hex(&secret);
        let id = hash[..12].to_owned();
        let now = unix_now_ns();
        self.change(|s| {
            s.keys.insert(
                hash,
                Key {
                    id: id.clone(),
                    name,
                    role: new.role,
                    groups: clean_groups(new.groups),
                    created_by: by.to_owned(),
                    created_ns: now,
                    expires_ns: if new.days == 0 {
                        0
                    } else {
                        now.saturating_add(new.days.saturating_mul(DAY_NS))
                    },
                    last_used_ns: 0,
                },
            );
            Ok(())
        })?;
        Ok((id, secret))
    }

    /// Remove a key. It stops working at once. Returns its name.
    ///
    /// # Errors
    /// Returns a message if there is no such key.
    pub fn remove_key(&self, id: &str) -> Result<String, String> {
        self.change(|s| {
            let hash = s
                .keys
                .iter()
                .find(|(_, k)| k.id == id)
                .map(|(h, _)| h.clone())
                .ok_or("there is no such key")?;
            Ok(s.keys.remove(&hash).map(|k| k.name).unwrap_or_default())
        })
    }

    /// People for the console.
    pub fn users_json(&self) -> Value {
        self.state.read().map_or(
            Value::Null,
            |s| json!({ "users": s.users.iter().map(|(n, u)| u.json(n)).collect::<Vec<_>>() }),
        )
    }

    /// Keys for the console, without the keys themselves.
    pub fn keys_json(&self) -> Value {
        self.state.read().map_or(Value::Null, |s| {
            json!({
                "keys": s.keys.values().map(Key::json).collect::<Vec<_>>(),
                "machines_need_key": !s.open_machines,
            })
        })
    }
}

fn person_role(role: Role) -> Result<Role, String> {
    if role == Role::Machine {
        return Err("the role machine is for keys only".to_owned());
    }
    Ok(role)
}

/// Who has one IPv6 address has 2^64 of them, so those count together.
fn network_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip) & (!0 << 64))),
        ip @ IpAddr::V4(_) => ip,
    }
}

fn save(path: &Path, state: &State) -> Result<(), String> {
    save_private(path, &serde_json::to_vec(state).map_err(|e| e.to_string())?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    fn new_user(name: &str, role: Role, groups: &[&str]) -> UserChange {
        UserChange {
            name: name.to_owned(),
            role: Some(role),
            groups: Some(groups.iter().map(|g| (*g).to_owned()).collect()),
            ..UserChange::default()
        }
    }

    #[tokio::test]
    async fn other_names_do_not_make_room_for_more_guesses() {
        let accounts = Accounts::open(None).unwrap();
        let admin = ("admin".to_owned(), HERE);
        for _ in 0..FREE_TRIES - 1 {
            accounts.count_try(admin.clone(), false);
        }
        let most = u32::try_from(MOST_TRIES).unwrap();
        // Each of them from another address.
        let guess = |name: &str, n: u32, times: u32| {
            let from = IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + n));
            for _ in 0..times {
                accounts.count_try((format!("{name}{n}"), from), false);
            }
        };
        (0..most + 10).for_each(|n| guess("nobody", n, 1));
        assert!(accounts.tries.lock().unwrap().len() <= MOST_TRIES);
        // Not with two guesses each either, which also take no more memory.
        (0..most + 10).for_each(|n| guess("somebody", n, 2));
        assert!(accounts.tries.lock().unwrap().len() <= MOST_TRIES);
        assert_eq!(accounts.seconds_to_wait(&admin), 0);
        accounts.count_try(admin.clone(), false);
        assert!(accounts.seconds_to_wait(&admin) > 0);

        // All addresses of one IPv6 network count as one.
        let of = |ip: &str| network_of(ip.parse().unwrap());
        assert_eq!(of("2001:db8:1:2::1"), of("2001:db8:1:2:3:4:5:6"));
        assert_ne!(of("2001:db8:1:2::1"), of("2001:db8:1:3::1"));
        assert_eq!(of("::ffff:192.0.2.1"), of("192.0.2.1"));
    }

    #[tokio::test]
    async fn first_admin_signs_in_and_everything_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("hallow-accounts-{}", unix_now_ns()));
        let path = dir.join("accounts.json");
        let accounts = Accounts::open(Some(path.clone())).unwrap();
        assert!(!accounts.has_people());

        let password = accounts.set_admin(None).unwrap().unwrap();
        assert_eq!(password.len(), 23);
        let (name, must_change) = accounts
            .check_password(" Admin ", &password, HERE)
            .await
            .unwrap();
        assert_eq!((name.as_str(), must_change), ("admin", true));

        let cookie = accounts.start_session(Who::User(name), 12).unwrap();
        let (_, key) = accounts
            .add_key(
                NewKey {
                    name: "web servers".to_owned(),
                    role: Role::Machine,
                    groups: vec!["web".to_owned()],
                    days: 0,
                },
                "admin",
            )
            .unwrap();

        // The file holds no password, key or cookie.
        let saved = fs::read_to_string(&path).unwrap();
        for secret in [&password, &key, &cookie] {
            assert!(!saved.contains(secret.as_str()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let again = Accounts::open(Some(path)).unwrap();
        assert!(matches!(again.session(&cookie), Some(Who::User(n)) if n == "admin"));
        let machine = again.key_by_hash(&sha256_hex(&key)).unwrap();
        assert_eq!(machine.role, Role::Machine);
        assert_eq!(machine.groups, vec!["web".to_owned()]);
        assert!(again.save_times().unwrap());
        assert!(!again.save_times().unwrap());

        // A second leader takes over the same accounts.
        let other = Accounts::open(None).unwrap();
        other.replace(&again.to_json().unwrap()).unwrap();
        assert!(other.session(&cookie).is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wrong_passwords_wait_longer_and_names_are_not_given_away() {
        let accounts = Accounts::open(None).unwrap();
        accounts.set_admin(Some("correct horse battery")).unwrap();
        for name in ["admin", "nobody"] {
            for _ in 0..FREE_TRIES {
                assert_eq!(
                    accounts.check_password(name, "wrong", HERE).await,
                    Err(SignInError::Wrong)
                );
            }
            assert!(matches!(
                accounts
                    .check_password(name, "correct horse battery", HERE)
                    .await,
                Err(SignInError::Wait(1..=2))
            ));
        }
        // Someone else guessing does not lock out the admin.
        let elsewhere = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));
        assert!(
            accounts
                .check_password("admin", "correct horse battery", elsewhere)
                .await
                .is_ok()
        );
        assert!(accounts.set_admin(Some("short")).is_err());
    }

    #[tokio::test]
    async fn people_can_be_changed_turned_off_and_removed() {
        let accounts = Accounts::open(None).unwrap();
        accounts.set_admin(Some("correct horse battery")).unwrap();
        let (name, first, invite_key) = accounts
            .add_user(new_user(
                "Ana@Example.com",
                Role::Editor,
                &["web", "web", " "],
            ))
            .await
            .unwrap();
        assert_eq!(name, "ana@example.com");
        assert!(!invite_key.is_empty());
        assert!(
            accounts
                .add_user(new_user("ana@example.com", Role::Viewer, &[]))
                .await
                .is_err()
        );
        assert!(
            accounts
                .add_user(new_user("bot", Role::Machine, &[]))
                .await
                .is_err()
        );
        assert!(
            accounts
                .add_user(new_user("<script>", Role::Viewer, &[]))
                .await
                .is_err()
        );

        let cookie = accounts.start_session(Who::User(name.clone()), 12).unwrap();
        let (who, must_change) = accounts.person(&name).unwrap();
        assert_eq!((who.role, must_change), (Role::Editor, true));
        assert_eq!(who.groups, vec!["web".to_owned()]);

        assert!(
            accounts
                .change_password(&name, "not it", "a long new password", HERE)
                .await
                .is_err()
        );
        assert!(
            accounts
                .change_password(&name, &first, "short", HERE)
                .await
                .is_err()
        );
        accounts
            .change_password(&name, &first, "a long new password", HERE)
            .await
            .unwrap();
        assert!(accounts.session(&cookie).is_none(), "old sessions end");
        assert!(!accounts.person(&name).unwrap().1);

        // Off: the session ends and the password stops working.
        let cookie = accounts.start_session(Who::User(name.clone()), 12).unwrap();
        let off = UserChange {
            name: name.clone(),
            disabled: Some(true),
            ..UserChange::default()
        };
        assert_eq!(accounts.change_user(off).await.unwrap(), None);
        assert!(accounts.session(&cookie).is_none());
        assert!(accounts.person(&name).is_none());
        assert_eq!(
            accounts
                .check_password(&name, "a long new password", HERE)
                .await,
            Err(SignInError::Wrong)
        );

        // The last admin stays.
        for change in [
            new_user("admin", Role::Viewer, &["*"]),
            UserChange {
                name: "admin".to_owned(),
                disabled: Some(true),
                ..UserChange::default()
            },
        ] {
            let err = accounts.change_user(change).await.unwrap_err();
            assert!(err.contains("stay admin"), "{err}");
        }
        assert!(accounts.remove_user("admin").is_err());
        assert_eq!(accounts.person("admin").unwrap().0.role, Role::Admin);

        accounts.remove_user(&name).unwrap();
        assert!(accounts.remove_user(&name).is_err());
        let names = accounts.users_json().to_string();
        assert!(names.contains("admin") && !names.contains("argon2"));
    }

    #[tokio::test]
    async fn company_login_cannot_take_over_a_local_account() {
        let accounts = Accounts::open(None).unwrap();
        accounts.set_admin(Some("correct horse battery")).unwrap();
        let all = || vec!["*".to_owned()];
        assert!(
            accounts
                .company_user("admin", "https://login|1", Role::Admin, all())
                .is_err()
        );
        let name = accounts
            .company_user("sam@example.com", "https://login|2", Role::Viewer, all())
            .unwrap();
        assert!(
            accounts
                .company_user("sam@example.com", "https://login|3", Role::Admin, all())
                .is_err()
        );
        assert_eq!(accounts.person(&name).unwrap().0.auth_method, "company");
        // No password works for a company account.
        assert_eq!(
            accounts.check_password(&name, "", HERE).await,
            Err(SignInError::Wrong)
        );
        // The company decides the role; an admin here can turn the account off.
        assert!(
            accounts
                .change_user(new_user(&name, Role::Admin, &["*"]))
                .await
                .is_err()
        );
        let off = UserChange {
            name: name.clone(),
            disabled: Some(true),
            ..UserChange::default()
        };
        // With a new name, or none, it is still the same person.
        let again = accounts.company_user("2", "https://login|2", Role::Viewer, all());
        assert_eq!(again.unwrap(), name);
        accounts.change_user(off).await.unwrap();
        for now in ["sam@example.com", "sam.new@example.com", "2"] {
            let back = accounts.company_user(now, "https://login|2", Role::Admin, all());
            assert!(back.unwrap_err().contains("turned off"));
        }
    }

    #[test]
    fn keys_end_when_removed_or_out_of_date() {
        let accounts = Accounts::open(None).unwrap();
        let new = |days| NewKey {
            name: "ci".to_owned(),
            role: Role::Editor,
            groups: Vec::new(),
            days,
        };
        let (id, key) = accounts.add_key(new(1), "admin").unwrap();
        let hash = sha256_hex(&key);
        assert_eq!(accounts.key_by_hash(&hash).unwrap().subject, "ci");
        assert!(!accounts.keys_json().to_string().contains(&key));
        if let Some(k) = accounts.state.write().unwrap().keys.get_mut(&hash) {
            k.expires_ns = 1;
        }
        assert!(accounts.key_by_hash(&hash).is_none());
        assert_eq!(accounts.remove_key(&id).unwrap(), "ci");
        assert!(accounts.remove_key(&id).is_err());
        assert!(accounts.add_key(NewKey::default(), "admin").is_err());

        assert!(!accounts.open_machines());
        accounts.set_open_machines(true).unwrap();
        assert!(accounts.open_machines());
    }

    #[test]
    fn damaged_file_stops_the_start_and_is_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("hallow-accounts-bad-{}", unix_now_ns()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("accounts.json");
        fs::write(&path, "{\"users\":").unwrap();
        assert!(Accounts::open(Some(path.clone())).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"users\":");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn sign_in_links_work_once_expire_rate_limit_and_stop_when_removed() {
        let dir = std::env::temp_dir().join(format!("hallow-links-{}", unix_now_ns()));
        let path = dir.join("accounts.json");
        let accounts = Accounts::open(Some(path.clone())).unwrap();
        accounts.set_admin(None).unwrap();

        let key = accounts.add_sign_in_link("admin", 24).unwrap();
        let saved = fs::read_to_string(&path).unwrap();
        assert!(!saved.contains(&key), "only the hash is saved");
        assert!(saved.contains(&sha256_hex(&key)));

        // Works once, fails on second use.
        assert_eq!(
            accounts.use_sign_in_link(&key, HERE),
            Ok(("admin".to_owned(), true))
        );
        assert_eq!(
            accounts.use_sign_in_link(&key, HERE),
            Err(SignInError::Wrong)
        );

        // Too late (expired).
        let late = accounts.add_sign_in_link("admin", 24).unwrap();
        let late_hash = sha256_hex(&late);
        if let Some(link) = accounts.state.write().unwrap().links.get_mut(&late_hash) {
            link.until_ns = 1;
        }
        assert_eq!(
            accounts.use_sign_in_link(&late, HERE),
            Err(SignInError::Wrong)
        );

        // Wrong keys count against the same rate limit as wrong passwords.
        let valid = accounts.add_sign_in_link("admin", 24).unwrap();
        let guesser = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8));
        for _ in 0..FREE_TRIES {
            assert_eq!(
                accounts.use_sign_in_link("not-a-valid-key", guesser),
                Err(SignInError::Wrong)
            );
        }
        assert!(matches!(
            accounts.use_sign_in_link(&valid, guesser),
            Err(SignInError::Wait(1..=2))
        ));
        let elsewhere = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
        assert!(accounts.use_sign_in_link(&valid, elsewhere).is_ok());

        // Links that the command line makes while the leader runs are not lost by what it saves.
        let from_outside = || Accounts::open(Some(path.clone())).unwrap();
        let first = from_outside().add_sign_in_link("admin", 24).unwrap();
        accounts.set_open_machines(false).unwrap();
        let second = from_outside().add_sign_in_link("admin", 24).unwrap();
        for key in [first, second] {
            assert!(accounts.use_sign_in_link(&key, elsewhere).is_ok());
            assert_eq!(
                accounts.use_sign_in_link(&key, elsewhere),
                Err(SignInError::Wrong)
            );
        }

        // Person removed invalidates their invite link immediately.
        let (ana, _, invite) = accounts
            .add_user(new_user("ana@example.com", Role::Viewer, &["*"]))
            .await
            .unwrap();
        accounts.remove_user(&ana).unwrap();
        assert_eq!(
            accounts.use_sign_in_link(&invite, elsewhere),
            Err(SignInError::Wrong)
        );

        // Company accounts cannot receive local sign-in links.
        accounts
            .company_user("sam", "https://idp|1", Role::Viewer, vec!["*".to_owned()])
            .unwrap();
        assert!(accounts.add_sign_in_link("sam", 24).is_err());

        // Link written directly to disk (by CLI) is picked up by a running leader and used once.
        let cli_view = Accounts::open(Some(path.clone())).unwrap();
        let disk_key = cli_view.add_sign_in_link("admin", 24).unwrap();
        assert_eq!(
            accounts.use_sign_in_link(&disk_key, elsewhere),
            Ok(("admin".to_owned(), true))
        );
        assert_eq!(
            accounts.use_sign_in_link(&disk_key, elsewhere),
            Err(SignInError::Wrong)
        );

        // Setting a password via link works without knowing the old password and ends sessions.
        let sess = accounts
            .start_session_with(Who::User("admin".to_owned()), 12, "link", true)
            .unwrap();
        assert!(accounts.session_info(&sess).unwrap().via_link);
        accounts
            .set_first_password("admin", "brand new admin password")
            .await
            .unwrap();
        assert!(accounts.session(&sess).is_none());
        assert!(
            accounts
                .check_password("admin", "brand new admin password", elsewhere)
                .await
                .is_ok()
        );

        // One from before a new password is no way around it, also when nobody here knew of it.
        let stolen = from_outside().add_sign_in_link("admin", 24).unwrap();
        let saved = fs::read_to_string(&path).unwrap();
        accounts.set_admin(Some("another good password")).unwrap();
        accounts.take_links(&saved);
        assert_eq!(
            accounts.use_sign_in_link(&stolen, elsewhere),
            Err(SignInError::Wrong)
        );
        // Neither when the person knew the password before, nor for one of 0.31.1, which does not
        // say when it was made.
        let link = accounts.add_sign_in_link("admin", 24).unwrap();
        let (old, _, invite) = accounts
            .add_user(new_user("old", Role::Viewer, &[]))
            .await
            .unwrap();
        let saved = fs::read_to_string(&path).unwrap();
        let mut saved: serde_json::Value = serde_json::from_str(&saved).unwrap();
        for link in saved["links"].as_object_mut().unwrap().values_mut() {
            link.as_object_mut().unwrap().remove("made_ns").unwrap();
        }
        let (now, next) = ("another good password", "the next good password");
        accounts
            .change_password("admin", now, next, elsewhere)
            .await
            .unwrap();
        accounts.set_first_password(&old, next).await.unwrap();
        accounts.take_links(&saved.to_string());
        let third = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
        for key in [link, invite] {
            let used = accounts.use_sign_in_link(&key, third);
            assert_eq!(used, Err(SignInError::Wrong));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn old_accounts_file_stays_readable_and_supports_passkeys() {
        let dir = std::env::temp_dir().join(format!("hallow-old-accounts-{}", unix_now_ns()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("accounts.json");
        let pw_hash = hash_password("old existing password").unwrap();
        let cookie = "legacy-session-cookie-secret";
        let cookie_hash = sha256_hex(cookie);
        let far_future = unix_now_ns() + DAY_NS;
        // Exact pre-passkey / pre-links JSON layout.
        let legacy = json!({
            "users": {
                "admin": {
                    "role": "admin",
                    "groups": ["*"],
                    "password": pw_hash,
                    "company_id": "",
                    "disabled": false,
                    "must_change": false,
                    "created_ns": 1000,
                    "last_seen_ns": 2000
                }
            },
            "keys": {},
            "sessions": {
                cookie_hash: {
                    "who": { "user": "admin" },
                    "until_ns": far_future
                }
            },
            "used": {},
            "open_machines": false
        });
        fs::write(&path, legacy.to_string()).unwrap();

        let accounts = Accounts::open(Some(path)).unwrap();
        assert!(accounts.has_people());
        assert!(!accounts.has_passkeys());
        let info = accounts.session_info(cookie).unwrap();
        assert!(!info.via_link);
        assert!(info.method.is_empty());
        assert!(
            accounts
                .check_password("admin", "old existing password", HERE)
                .await
                .is_ok()
        );
        let (handle, existing) = accounts.ensure_user_handle("admin").unwrap();
        assert_eq!(handle.len(), 32);
        assert!(existing.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn passkeys_enforce_ten_per_user_uniqueness_counter_and_session_end() {
        let accounts = Accounts::open(None).unwrap();
        let first_pw = accounts.set_admin(None).unwrap().unwrap();
        let (ana, _, _) = accounts
            .add_user(new_user("ana", Role::Viewer, &["*"]))
            .await
            .unwrap();
        let (handle, _) = accounts.ensure_user_handle("admin").unwrap();
        assert_eq!(handle.len(), 32);

        // First passkey completes must_change and invalidates the generated first password.
        let mut ids = Vec::new();
        for i in 0..MAX_PASSKEYS_PER_USER {
            let pk = accounts
                .add_passkey(
                    "admin",
                    VerifiedRegistration {
                        name: format!("Key {i}"),
                        credential_id: format!("cred-{i}"),
                        alg: -8,
                        public_key: base64url_encode(&[1u8; 32]),
                        sign_count: 1,
                    },
                )
                .unwrap();
            ids.push(pk.id);
        }
        assert!(accounts.has_passkeys());
        assert!(!accounts.person("admin").unwrap().1);
        assert!(!accounts.has_password("admin"));
        assert_eq!(
            accounts.check_password("admin", &first_pw, HERE).await,
            Err(SignInError::Wrong)
        );
        // 11th passkey is refused.
        assert!(
            accounts
                .add_passkey(
                    "admin",
                    VerifiedRegistration {
                        name: "Eleventh".to_owned(),
                        credential_id: "cred-10".to_owned(),
                        alg: -8,
                        public_key: base64url_encode(&[2u8; 32]),
                        sign_count: 0,
                    },
                )
                .is_err()
        );
        // Duplicate credential ID on another user is refused.
        accounts.ensure_user_handle(&ana).unwrap();
        assert!(
            accounts
                .add_passkey(
                    &ana,
                    VerifiedRegistration {
                        name: "Dup".to_owned(),
                        credential_id: "cred-0".to_owned(),
                        alg: -8,
                        public_key: base64url_encode(&[1u8; 32]),
                        sign_count: 0,
                    },
                )
                .is_err()
        );
        // Lookup, counter increment, backwards refusal, removal, and sign out everywhere.
        let (owner, found_handle, _) = accounts.find_passkey("cred-0").unwrap();
        assert_eq!((owner.as_str(), found_handle), ("admin", handle));
        accounts.record_passkey_use("admin", "cred-0", 2).unwrap();
        assert!(accounts.record_passkey_use("admin", "cred-0", 2).is_err());
        assert!(accounts.record_passkey_use("admin", "cred-0", 1).is_err());
        assert_eq!(accounts.remove_passkey("admin", &ids[0]).unwrap(), "Key 0");
        assert!(accounts.remove_passkey("admin", &ids[0]).is_err());

        let s1 = accounts
            .start_session_with(Who::User("admin".to_owned()), 12, "passkey", false)
            .unwrap();
        let s2 = accounts
            .start_session_with(Who::User("admin".to_owned()), 12, "passkey", false)
            .unwrap();
        accounts.end_all_sessions("admin").unwrap();
        assert!(accounts.session(&s1).is_none());
        assert!(accounts.session(&s2).is_none());
    }
}

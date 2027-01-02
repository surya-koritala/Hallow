//! Destinations that keep logs: files in a bucket or a folder, a table in Postgres, and Redis.

use super::answers::NotTaken;
use super::http_sinks::resolve_log_template;
use super::router::next_batch_uid;
use super::shape::has_time;
use super::wire_sinks::{WireIo, WireSent, addresses, connect_wire_tcp, name_for_log};
use super::{DestinationConfig, DestinationKind, ExtractedLog, compress_outbound};
use crate::cloud_auth::{AwsAuthEndpoints, AwsCredentials, assume_role};
use crate::cold::{StoreAccess, hour_folder, open_object_store};
use crate::config::ColdTapConfig;
use crate::sources::{resolve_secret, unix_now_ns};
use crate::tls::{HallowHttpClient, build_http_client, connect_tcp, full_error};
use bytes::Bytes;
use object_store::aws::AwsCredential;
use object_store::path::{Path as ObjPath, PathPart};
use object_store::{
    Certificate, ClientOptions, CredentialProvider, ObjectStore, ObjectStoreExt as _,
};
use std::borrow::Cow;
use std::fmt::{self, Write as _};
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::ops::Range;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio_postgres::config::{Host, SslMode};
use tokio_postgres::tls::MakeTlsConnect;
use tokio_postgres::types::Type;
use tokio_postgres::{Client, Statement};
use tokio_postgres_rustls::MakeRustlsConnect;

/// The connections of one destination. They stay open between batches.
#[derive(Default)]
pub(crate) struct Stores {
    files: Mutex<Option<Files>>,
    postgres: Mutex<Vec<Table>>,
    redis: Mutex<Vec<Redis>>,
}

impl Stores {
    /// Send logs that all go to one folder, table or key.
    pub(crate) async fn send(
        &self,
        cfg: &DestinationConfig,
        batch: u64,
        logs: &[ExtractedLog],
    ) -> WireSent {
        match cfg.kind {
            DestinationKind::ObjectStorage => {
                all_or_none(logs, self.write_file(cfg, batch, logs).await)
            }
            DestinationKind::Redis => all_or_none(logs, self.push(cfg, logs).await),
            _ => self.insert(cfg, logs).await,
        }
    }
}

fn all_or_none(logs: &[ExtractedLog], result: Result<usize, String>) -> WireSent {
    match result {
        Ok(bytes) => WireSent {
            events: logs.len(),
            bytes,
            ..WireSent::default()
        },
        Err(reason) => WireSent {
            not_taken: NotTaken::all(logs.len(), &reason),
            ..WireSent::default()
        },
    }
}

fn time_limit(cfg: &DestinationConfig) -> Duration {
    Duration::from_millis(cfg.timeout_ms.clamp(200, 60_000))
}

async fn in_time<T>(
    limit: Duration,
    what: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    let timed_out = |_| format!("no answer within {} ms", limit.as_millis());
    tokio::time::timeout(limit, what).await.map_err(timed_out)?
}

// ============================================================================
// 1. Files
// ============================================================================

/// An open bucket or folder.
#[derive(Clone)]
struct Files {
    /// The account it was opened with.
    account: [Option<String>; 2],
    store: Arc<dyn ObjectStore>,
    folder: ObjPath,
}

/// `s3://bucket/logs/${service}` as what is the same for all logs, and the rest.
fn fixed_part(address: &str) -> (&str, &str) {
    let address = address.trim().trim_end_matches('/');
    let Some(at) = address.find(['$', '{']) else {
        return (address, "");
    };
    let end = address[..at].rfind('/').map_or(0, |slash| slash + 1);
    address.split_at(end)
}

/// The address of the proxy of a destination, if its settings name one.
fn proxy(cfg: &DestinationConfig) -> Option<&str> {
    let proxy = Some(cfg.tls.proxy_url.trim());
    proxy.filter(|proxy| !proxy.is_empty() && !proxy.eq_ignore_ascii_case("none"))
}

/// How to connect to a bucket, when the settings say more than the usual.
fn bucket_client(cfg: &DestinationConfig) -> Result<Option<ClientOptions>, String> {
    let (proxy, authority) = (proxy(cfg), cfg.tls.ca_path.trim());
    if proxy.is_none() && authority.is_empty() {
        return Ok(None);
    }
    let mut client = ClientOptions::new();
    if let Some(proxy) = proxy {
        let scheme = if proxy.contains("://") { "" } else { "http://" };
        client = client.with_proxy_url(format!("{scheme}{proxy}"));
    }
    if !authority.is_empty() {
        let pem = std::fs::read(authority).map_err(|e| format!("{authority}: {e}"))?;
        let all = Certificate::from_pem_bundle(&pem).map_err(|e| format!("{authority}: {e}"))?;
        client = all
            .into_iter()
            .fold(client, ClientOptions::with_root_certificate);
    }
    Ok(Some(client))
}

/// The keys of the role that writes into a bucket.
struct RoleKeys {
    client: HallowHttpClient,
    endpoints: AwsAuthEndpoints,
    /// Who assumes it, if it is not this machine.
    base: Option<AwsCredentials>,
    region: String,
    role: String,
}

impl fmt::Debug for RoleKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.role)
    }
}

type Given<'a> =
    Pin<Box<dyn Future<Output = object_store::Result<Arc<AwsCredential>>> + Send + 'a>>;

impl CredentialProvider for RoleKeys {
    type Credential = AwsCredential;

    fn get_credential<'a, 'b>(&'a self) -> Given<'b>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let (base, region) = (self.base.clone(), &self.region);
            let keys = assume_role(&self.client, &self.endpoints, base, region, &self.role).await;
            let keys = keys.map_err(|reason| object_store::Error::Generic {
                store: "S3",
                source: reason.into(),
            })?;
            Ok(Arc::new(AwsCredential {
                key_id: keys.access_key_id,
                secret_key: keys.secret_access_key,
                token: keys.session_token,
            }))
        })
    }
}

impl Stores {
    fn files(&self, cfg: &DestinationConfig) -> Result<Files, String> {
        let account = [
            Some(cfg.username.trim().to_owned()).filter(|name| !name.is_empty()),
            resolve_secret(&cfg.password_env, &cfg.password),
        ];
        let mut open = self.files.lock().map_err(|e| e.to_string())?;
        if let Some(files) = open.as_ref().filter(|files| files.account == account) {
            return Ok(files.clone());
        }
        let place = ColdTapConfig {
            destination: fixed_part(&cfg.endpoint).0.to_owned(),
            region: cfg.region.clone(),
            endpoint: cfg.storage_endpoint.clone(),
            allow_http: cfg.storage_endpoint.trim().starts_with("http://"),
            ..ColdTapConfig::default()
        };
        let keys = account[0].as_deref().zip(account[1].as_deref());
        let mut access = StoreAccess {
            account: keys,
            client: bucket_client(cfg)?,
            ..StoreAccess::default()
        };
        if !cfg.aws_role_arn.trim().is_empty() {
            access.role = Some(Arc::new(RoleKeys {
                client: build_http_client(&cfg.tls, false).map_err(|e| e.to_string())?,
                endpoints: AwsAuthEndpoints::default(),
                base: keys.map(|(key, secret)| AwsCredentials {
                    access_key_id: key.to_owned(),
                    secret_access_key: secret.to_owned(),
                    session_token: None,
                    region: None,
                    expires_at_epoch_secs: None,
                }),
                region: cfg.region.clone(),
                role: cfg.aws_role_arn.clone(),
            }));
        }
        let (store, folder) = open_object_store(&place, access).map_err(|e| e.to_string())?;
        let files = Files {
            account,
            store,
            folder: ObjPath::from(folder),
        };
        Ok(open.insert(files).clone())
    }

    /// Write one file with a line for each log.
    async fn write_file(
        &self,
        cfg: &DestinationConfig,
        batch: u64,
        logs: &[ExtractedLog],
    ) -> Result<usize, String> {
        let files = self.files(cfg)?;
        let mut text = Vec::with_capacity(logs.iter().map(|log| log.body.len() + 1).sum());
        for log in logs {
            text.extend_from_slice(log.body.as_bytes());
            text.push(b'\n');
        }
        let (body, encoding) = compress_outbound(cfg.effective_compression(), Bytes::from(text));
        // (batches from old WAL files have no number of their own)
        let batch = if batch == 0 { next_batch_uid() } else { batch };
        let path = file_path(cfg, files.folder, batch, &logs[0], encoding);
        let size = body.len();
        // (a large file takes longer than a request)
        let limit = time_limit(cfg).max(Duration::from_secs(30));
        let wrote = async {
            let wrote = files.store.put(&path, body.into()).await;
            wrote.map_err(|e| e.to_string())
        };
        in_time(limit, wrote).await?;
        Ok(size)
    }
}

/// `logs/shop/year=2026/month=12/day=29/hour=05/9f86d081884c7d65.json.gz`. When a batch is sent again
/// within the hour, it takes the place of the first try.
fn file_path(
    cfg: &DestinationConfig,
    folder: ObjPath,
    batch: u64,
    first: &ExtractedLog,
    encoding: Option<&str>,
) -> ObjPath {
    let mut path = folder;
    // (a name in a log has no way out of the folder: a slash or dots in it are encoded)
    for part in fixed_part(&cfg.endpoint).1.split('/') {
        if !part.is_empty() {
            path = path.join(PathPart::from(resolve_log_template(part, first, "unknown")));
        }
    }
    // (the settings may have a folder for each day or hour already)
    if !has_time(&cfg.endpoint) {
        for part in hour_folder(unix_now_ns()).split('/') {
            path = path.join(PathPart::from(part));
        }
    }
    let kind = if cfg.sends_json() { "json" } else { "log" };
    let mut name = format!("{batch:016x}");
    if !fixed_part(&cfg.endpoint).1.is_empty() {
        // (some disks take Shop and shop for the same folder, where one would replace the other)
        let mut hasher = DefaultHasher::new();
        resolve_log_template(&cfg.endpoint, first, "").hash(&mut hasher);
        let _ = write!(name, "-{:08x}", hasher.finish() >> 32);
    }
    let _ = write!(name, ".{kind}");
    match encoding {
        Some("gzip") => name.push_str(".gz"),
        Some("zstd") => name.push_str(".zst"),
        _ => {}
    }
    path.join(PathPart::from(name))
}

// ============================================================================
// 2. Postgres
// ============================================================================

/// What a table can have a column for. Others keep their default.
const COLUMNS: [&str; 7] = [
    "timestamp",
    "timestamp_ns",
    "service",
    "severity",
    "severity_number",
    "body",
    "attributes",
];
/// So many refused statements in a row mean that it is not about single logs.
const MAX_REFUSALS: usize = 32;

/// A connection that is ready to insert into one table.
struct Table {
    name: String,
    client: Client,
    insert: Statement,
}

/// `logs.events` as `"logs"."events"`.
fn quoted(name: &str) -> String {
    let parts = name.split('.').map(|part| part.trim().replace('"', "\"\""));
    let parts: Vec<String> = parts.map(|part| format!("\"{part}\"")).collect();
    parts.join(".")
}

/// JSON without the character with the number 0, which Postgres does not keep in any text.
fn without_nul(json: &str) -> Cow<'_, str> {
    const NUL: &str = "\\u0000";
    if !json.contains(NUL) {
        return Cow::Borrowed(json);
    }
    let mut out = String::with_capacity(json.len());
    let mut rest = json;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        // (a backslash is always followed by an ASCII character)
        let (shown, len) = match rest.get(at..at + NUL.len()) {
            Some(NUL) => ("\u{fffd}", NUL.len()),
            _ => (rest.get(at..at + 2).unwrap_or_default(), 2),
        };
        out.push_str(shown);
        rest = rest.get(at + len..).unwrap_or_default();
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// The error with what the server said about it.
fn why(e: &tokio_postgres::Error) -> String {
    e.as_db_error().map_or_else(
        || full_error(e),
        |db| format!("{} ({})", db.message(), db.code().code()),
    )
}

/// Whether the server does not like the logs themselves: a value that does not fit, a rule of the
/// table, or a limit.
fn refuses_logs(e: &tokio_postgres::Error) -> bool {
    let class = e.code().and_then(|code| code.code().get(..2));
    matches!(class, Some("22" | "23" | "54"))
}

/// Connect to the database, through the proxy of the destination if it has one.
async fn connect(
    cfg: &DestinationConfig,
    to: &tokio_postgres::Config,
    mut tls: MakeRustlsConnect,
) -> Result<Client, String> {
    if proxy(cfg).is_none() {
        let (client, connection) = to.connect(tls).await.map_err(|e| why(&e))?;
        tokio::spawn(connection);
        return Ok(client);
    }
    let mut failed = "a proxy needs the name of the server".to_owned();
    for (n, host) in to.get_hosts().iter().enumerate() {
        let Host::Tcp(host) = host else { continue };
        let ports = to.get_ports();
        let port = *ports.get(n).or(ports.first()).unwrap_or(&5432);
        let brackets = if host.contains(':') {
            ("[", "]")
        } else {
            ("", "")
        };
        let address = format!("{}{host}{}:{port}", brackets.0, brackets.1);
        let stream = match connect_tcp(&cfg.tls, &address).await {
            Ok(stream) => stream,
            Err(e) => {
                failed = e.to_string();
                continue;
            }
        };
        let tls = MakeTlsConnect::<TcpStream>::make_tls_connect(&mut tls, host);
        let tls = tls.map_err(|e| e.to_string())?;
        match to.connect_raw(stream, tls).await {
            Ok((client, connection)) => {
                tokio::spawn(connection);
                return Ok(client);
            }
            Err(e) => failed = why(&e),
        }
    }
    Err(failed)
}

impl Table {
    async fn open(cfg: &DestinationConfig, name: String) -> Result<Self, String> {
        let address = cfg.endpoint.trim();
        let mut to: tokio_postgres::Config = address.parse().map_err(|e| format!("{e}"))?;
        if !cfg.username.trim().is_empty() {
            to.user(cfg.username.trim());
        }
        if let Some(password) = resolve_secret(&cfg.password_env, &cfg.password) {
            to.password(password);
        }
        if cfg.tls_enabled {
            to.ssl_mode(SslMode::Require);
        }
        to.application_name("hallow");
        let tls = crate::tls::build_client_config(&cfg.tls).map_err(|e| e.to_string())?;
        let client = connect(cfg, &to, MakeRustlsConnect::new(tls)).await?;

        let table = quoted(&name);
        let columns = client
            .query(
                "SELECT attname::text FROM pg_attribute \
                 WHERE attrelid = $1::text::regclass AND attnum > 0 AND NOT attisdropped",
                &[&table],
            )
            .await
            .map_err(|e| why(&e))?;
        let has = |name: &str| columns.iter().any(|row| row.get::<_, &str>(0) == name);
        let ours: Vec<String> = COLUMNS
            .into_iter()
            .filter(|name| has(name))
            .map(quoted)
            .collect();
        if ours.is_empty() {
            return Err(format!(
                "the table {name} has none of the columns {}",
                COLUMNS.join(", ")
            ));
        }
        let ours = ours.join(", ");
        let insert = format!(
            "INSERT INTO {table} ({ours}) \
             SELECT {ours} FROM jsonb_populate_recordset(NULL::{table}, $1::text::jsonb)"
        );
        let insert = client.prepare_typed(&insert, &[Type::TEXT]).await;
        Ok(Self {
            name,
            insert: insert.map_err(|e| why(&e))?,
            client,
        })
    }
}

impl Stores {
    /// Put logs into a table. One that the table refuses does not keep the others out.
    async fn insert(&self, cfg: &DestinationConfig, logs: &[ExtractedLog]) -> WireSent {
        let limit = time_limit(cfg);
        let name = name_for_log(&cfg.table, "hallow_logs", &logs[0]);
        let idle = self.postgres.lock().ok().and_then(|mut idle| {
            idle.retain(|table| !table.client.is_closed());
            let at = idle.iter().position(|table| table.name == name)?;
            Some(idle.swap_remove(at))
        });
        let table = match idle {
            Some(table) => Ok(table),
            None => in_time(limit, Table::open(cfg, name)).await,
        };
        let table = match table {
            Ok(table) => table,
            Err(reason) => return all_or_none(logs, Err(reason)),
        };

        let mut sent = WireSent::default();
        let everything: Range<usize> = 0..logs.len();
        let mut left = vec![everything];
        let mut refusals = 0;
        while let Some(at) = left.pop() {
            let rows: Vec<&str> = logs[at.clone()]
                .iter()
                .map(|log| log.body.as_str())
                .collect();
            let rows = format!("[{}]", without_nul(&rows.join(",")));
            let insert = async { table.client.execute(&table.insert, &[&rows]).await };
            match tokio::time::timeout(limit, insert).await {
                Ok(Ok(_)) => {
                    sent.events += at.len();
                    sent.bytes += rows.len();
                }
                Ok(Err(e)) if refuses_logs(&e) => {
                    refusals += 1;
                    sent.not_taken.reason = why(&e);
                    if at.len() == 1 || (sent.events == 0 && refusals > MAX_REFUSALS) {
                        sent.not_taken.refused.extend(at);
                    } else {
                        let half = at.start + at.len() / 2;
                        left.extend([half..at.end, at.start..half]);
                    }
                }
                failed => {
                    sent.not_taken.reason = match failed {
                        Ok(Err(e)) => why(&e),
                        _ => format!("no answer within {} ms", limit.as_millis()),
                    };
                    sent.not_taken
                        .again
                        .extend(at.chain(left.drain(..).rev().flatten()));
                    // (the next try begins with a new connection)
                    return sent;
                }
            }
        }
        if let Ok(mut idle) = self.postgres.lock() {
            idle.push(table);
        }
        sent
    }
}

// ============================================================================
// 3. Redis
// ============================================================================

struct Redis {
    io: BufReader<Box<dyn WireIo>>,
    /// The last commands have no answer at all.
    is_gone: bool,
}

/// Where a Redis is, from `redis://host:6379/1`, `rediss://host` or `host:6379`.
struct RedisPlace {
    addr: String,
    db: String,
    tls: bool,
}

impl RedisPlace {
    fn parse(address: &str) -> Result<Self, String> {
        let (tls, rest) = match address.trim().split_once("://") {
            None => (false, address.trim()),
            Some(("redis", rest)) => (false, rest),
            Some(("rediss", rest)) => (true, rest),
            Some((scheme, _)) => return Err(format!("'{scheme}://' is no address of a Redis")),
        };
        if rest.contains('@') {
            return Err("put the user and password into username and password_env".to_owned());
        }
        let (addr, db) = rest.split_once('/').unwrap_or((rest, ""));
        if !db.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("'{db}' is no number of a database"));
        }
        // (`[::1]` is an address without a port)
        let has_port = addr.contains(':') && !addr.ends_with(']');
        let port = if has_port { "" } else { ":6379" };
        Ok(Self {
            addr: format!("{addr}{port}"),
            db: db.to_owned(),
            tls,
        })
    }
}

fn command(out: &mut Vec<u8>, parts: &[&[u8]]) {
    out.extend_from_slice(format!("*{}\r\n", parts.len()).as_bytes());
    for part in parts {
        out.extend_from_slice(format!("${}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part);
        out.extend_from_slice(b"\r\n");
    }
}

impl Redis {
    async fn open(cfg: &DestinationConfig, place: &RedisPlace) -> Result<Self, String> {
        let mut cfg = cfg.clone();
        cfg.tls_enabled |= place.tls;
        let io = connect_wire_tcp(&cfg, &place.addr).await;
        let mut redis = Self {
            io: BufReader::new(io.map_err(|e| format!("{}: {e}", place.addr))?),
            is_gone: false,
        };
        let (mut hello, mut answers) = (Vec::new(), 0);
        if let Some(password) = resolve_secret(&cfg.password_env, &cfg.password) {
            let user = cfg.username.trim();
            let parts: [&[u8]; 3] = [b"AUTH", user.as_bytes(), password.as_bytes()];
            if user.is_empty() {
                command(&mut hello, &[parts[0], parts[2]]);
            } else {
                command(&mut hello, &parts);
            }
            answers += 1;
        }
        if !place.db.is_empty() {
            command(&mut hello, &[b"SELECT", place.db.as_bytes()]);
            answers += 1;
        }
        redis.ask(&hello, answers).await?;
        Ok(redis)
    }

    /// Send commands and read their answers. The first error counts.
    async fn ask(&mut self, commands: &[u8], answers: usize) -> Result<(), String> {
        let failed = |e: std::io::Error| e.to_string();
        self.is_gone = true;
        self.io.write_all(commands).await.map_err(failed)?;
        self.io.flush().await.map_err(failed)?;
        let mut result = Ok(());
        for _ in 0..answers {
            let mut line = String::new();
            if self.io.read_line(&mut line).await.map_err(failed)? == 0 {
                return Err("Redis closed the connection".to_owned());
            }
            self.is_gone = false;
            let line = line.trim_end();
            if let Some(error) = line.strip_prefix('-') {
                result = result.and_then(|()| Err(error.to_owned()));
            } else if let Some(size) = line.strip_prefix('$').and_then(|size| size.parse().ok()) {
                let mut text = Vec::new();
                let size: u64 = size;
                let mut rest = (&mut self.io).take(size + 2);
                rest.read_to_end(&mut text).await.map_err(failed)?;
            }
        }
        result
    }
}

/// The machine of a cluster that has the key, if this is an error that says so.
fn moved_to(error: &str) -> Option<String> {
    let to = error.strip_prefix("MOVED ")?.split(' ').nth(1)?;
    Some(to.to_owned())
}

/// How logs get into a Redis: at the end of a list, to who listens now, or into a stream.
fn redis_commands(cfg: &DestinationConfig, logs: &[ExtractedLog]) -> (Vec<u8>, usize) {
    let key = name_for_log(&cfg.topic, "hallow-events", &logs[0]);
    let mut out = Vec::new();
    let texts = logs.iter().map(|log| log.body.as_bytes());
    match cfg.redis_type.trim() {
        "channel" => {
            texts.for_each(|text| command(&mut out, &[b"PUBLISH", key.as_bytes(), text]));
            (out, logs.len())
        }
        "stream" => {
            texts
                .for_each(|text| command(&mut out, &[b"XADD", key.as_bytes(), b"*", b"log", text]));
            (out, logs.len())
        }
        _ => {
            let mut parts: Vec<&[u8]> = vec![b"RPUSH", key.as_bytes()];
            parts.extend(texts);
            command(&mut out, &parts);
            (out, 1)
        }
    }
}

impl Stores {
    async fn push(&self, cfg: &DestinationConfig, logs: &[ExtractedLog]) -> Result<usize, String> {
        let limit = time_limit(cfg);
        let (commands, answers) = redis_commands(cfg, logs);
        let mut places = addresses(cfg);
        let mut failed = "missing address of a Redis".to_owned();
        let mut moved = false;
        if let Some(mut redis) = self.redis.lock().ok().and_then(|mut idle| idle.pop()) {
            let asked = tokio::time::timeout(limit, redis.ask(&commands, answers)).await;
            match asked {
                Ok(Ok(())) => {
                    self.keep(redis);
                    return Ok(commands.len());
                }
                // It had closed the connection since, so it knows nothing of this.
                Ok(Err(_)) if redis.is_gone => {}
                Ok(Err(reason)) if reason.starts_with("MOVED ") => {
                    places.clear();
                    failed = reason;
                }
                // Another try at once could make the same logs come twice.
                Ok(Err(reason)) => return Err(reason),
                Err(_) => return Err(format!("no answer within {} ms", limit.as_millis())),
            }
        }
        if let Some(to) = moved_to(&failed) {
            moved = true;
            places.insert(0, to);
        }
        while !places.is_empty() {
            let mut place = RedisPlace::parse(&places.remove(0))?;
            place.tls |= cfg.endpoint.trim().starts_with("rediss://");
            let done = async {
                let mut redis = Redis::open(cfg, &place).await?;
                redis.ask(&commands, answers).await?;
                Ok(redis)
            };
            match in_time(limit, done).await {
                Ok(redis) => {
                    self.keep(redis);
                    return Ok(commands.len());
                }
                Err(reason) => failed = reason,
            }
            // (in a cluster, each key has its machine)
            if let Some(to) = moved_to(&failed).filter(|_| !moved) {
                moved = true;
                places.insert(0, to);
            }
        }
        Err(failed)
    }

    fn keep(&self, redis: Redis) {
        if let Ok(mut idle) = self.redis.lock() {
            idle.push(redis);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]
    use super::*;
    use tokio::net::TcpListener;

    fn log(service: &str, body: &str) -> ExtractedLog {
        ExtractedLog {
            timestamp_ns: 1_798_520_400_000_000_000,
            service_name: service.to_owned(),
            severity_text: "ERROR".to_owned(),
            severity_number: 17,
            body: body.to_owned(),
            ..ExtractedLog::default()
        }
    }

    fn files_in(folder: &std::path::Path) -> Vec<(String, Vec<u8>)> {
        let mut found = Vec::new();
        let mut open = vec![folder.to_owned()];
        while let Some(next) = open.pop() {
            for entry in std::fs::read_dir(next).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    open.push(path);
                } else {
                    let name = path.strip_prefix(folder).unwrap().to_string_lossy();
                    found.push((name.replace('\\', "/"), std::fs::read(&path).unwrap()));
                }
            }
        }
        found.sort();
        found
    }

    #[tokio::test]
    async fn a_batch_is_one_file_in_the_folder_of_its_hour() {
        let name = format!(
            "hallow-stores-{}-{:x}",
            std::process::id(),
            next_batch_uid()
        );
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = DestinationConfig {
            kind: DestinationKind::ObjectStorage,
            endpoint: format!("file://{}/logs/of-${{service}}", dir.display()),
            ..DestinationConfig::default()
        };
        let stores = Stores::default();
        let logs = [log("shop", "{\"n\":1}"), log("shop", "{\"n\":2}")];
        // (the second time, the answer to the first got lost)
        for _ in 0..2 {
            let sent = stores.send(&cfg, 7, &logs).await;
            assert_eq!((sent.events, sent.not_taken.count()), (2, 0));
        }
        let found = files_in(&dir);
        assert_eq!(found.len(), 1, "{found:?}");
        let hour = hour_folder(unix_now_ns());
        assert!(
            found[0]
                .0
                .starts_with(&format!("logs/of-shop/{hour}/0000000000000007-"))
                && found[0].0.rsplit('.').next() == Some("json"),
            "{found:?}"
        );
        assert_eq!(found[0].1, b"{\"n\":1}\n{\"n\":2}\n");

        // a name cannot leave the folder, and what differs only in its case has another file
        cfg.compression = "gzip".to_owned();
        cfg.format = "text".to_owned();
        for name in ["../../etc", "SHOP"] {
            stores.send(&cfg, 7, &[log(name, "x")]).await;
        }
        let names: Vec<String> = files_in(&dir).into_iter().map(|(name, _)| name).collect();
        assert_eq!(names.len(), 3, "{names:?}");
        assert!(names.iter().all(|name| name.starts_with("logs/of-")));
        assert_eq!(
            names
                .iter()
                .filter(|name| name.ends_with(".log.gz"))
                .count(),
            2
        );
        let ends: std::collections::HashSet<_> = names
            .iter()
            .map(|name| name.rsplit_once('/').unwrap().1)
            .collect();
        assert_eq!(ends.len(), 3, "{names:?}");

        // batches without a number do not replace each other
        for _ in 0..2 {
            stores.send(&cfg, 0, &[log("old", "x")]).await;
        }
        assert_eq!(files_in(&dir).len(), 5);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn names_and_values_are_written_as_the_stores_want_them() {
        assert_eq!(fixed_part("s3://b/logs/"), ("s3://b/logs", ""));
        assert_eq!(
            fixed_part("s3://b/x/a-${service}/y"),
            ("s3://b/x/", "a-${service}/y")
        );
        assert_eq!(quoted("app.my \"logs\""), "\"app\".\"my \"\"logs\"\"\"");
        // (what is a backslash and u0000 in the log itself stays)
        let json = r#"{"a":"x\u0000y","b":"\\u0000","c":"\n"}"#;
        assert_eq!(
            without_nul(json),
            "{\"a\":\"x\u{fffd}y\",\"b\":\"\\\\u0000\",\"c\":\"\\n\"}"
        );
        assert!(matches!(without_nul("{}"), Cow::Borrowed("{}")));

        let of = |address: &str| {
            RedisPlace::parse(address).map(|place| (place.addr, place.db, place.tls))
        };
        assert_eq!(
            of("redis://h/2"),
            Ok(("h:6379".to_owned(), "2".to_owned(), false))
        );
        assert_eq!(
            of("rediss://h:7000"),
            Ok(("h:7000".to_owned(), String::new(), true))
        );
        assert_eq!(of("h"), Ok(("h:6379".to_owned(), String::new(), false)));
        let here = "[::1]:6379".to_owned();
        assert_eq!(
            of("redis://[::1]/0"),
            Ok((here.clone(), "0".to_owned(), false))
        );
        assert_eq!(of("[::1]:6379"), Ok((here, String::new(), false)));
        for wrong in ["redis://u:p@h", "redis://h/x", "http://h"] {
            assert!(of(wrong).is_err(), "{wrong}");
        }
    }

    /// A Redis that answers each command with the next of `answers` and says what it got.
    #[tokio::test]
    async fn a_role_writes_into_a_bucket_through_a_proxy() {
        use crate::cloud_auth::tests::{fake_sts, spawn_mock_http, test_http_client};
        use http_body_util::Full;
        let (endpoints, asked) = fake_sts(9).await;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        let (proxy, _) = spawn_mock_http(move |request| {
            let header = |name: &str| {
                let value = request.headers().get(name);
                value.map_or("", |value| value.to_str().unwrap()).to_owned()
            };
            let session = header("x-amz-security-token");
            let key = header("authorization").contains("Credential=KEY-");
            let line = format!("{} {} {session} {key}", request.method(), request.uri());
            seen.lock().unwrap().push(line);
            async move {
                let answer = http::Response::builder().header("etag", "\"1\"");
                answer.body(Full::new(Bytes::new())).unwrap()
            }
        })
        .await;

        let mut cfg = DestinationConfig::default();
        assert!(bucket_client(&cfg).unwrap().is_none());
        cfg.tls.proxy_url = "none".to_owned();
        assert!(bucket_client(&cfg).unwrap().is_none());
        // (without a scheme, as the other destinations take it)
        proxy
            .trim_start_matches("http://")
            .clone_into(&mut cfg.tls.proxy_url);
        let role = RoleKeys {
            client: test_http_client(),
            endpoints,
            base: Some(AwsCredentials {
                access_key_id: "BASE".to_owned(),
                secret_access_key: "s".to_owned(),
                session_token: None,
                region: None,
                expires_at_epoch_secs: None,
            }),
            region: String::new(),
            role: "arn:aws:iam::1:role/writes".to_owned(),
        };
        assert_eq!(format!("{role:?}"), role.role);
        let access = StoreAccess {
            role: Some(Arc::new(role)),
            client: bucket_client(&cfg).unwrap(),
            ..StoreAccess::default()
        };
        let place = ColdTapConfig {
            destination: "s3://our-logs/web".to_owned(),
            region: "eu-west-1".to_owned(),
            endpoint: "http://buckets.example".to_owned(),
            allow_http: true,
            ..ColdTapConfig::default()
        };
        let (store, folder) = open_object_store(&place, access).unwrap();
        let path = ObjPath::from(folder).join("one");
        store.put(&path, "text".into()).await.unwrap();
        let wrote = "PUT http://buckets.example/our-logs/web/one role-session true";
        assert_eq!(*requests.lock().unwrap(), [wrote]);
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);

        cfg.tls.ca_path = "/nowhere/ca.pem".to_owned();
        assert!(
            bucket_client(&cfg)
                .unwrap_err()
                .starts_with("/nowhere/ca.pem")
        );
    }

    async fn fake_redis(answers: &'static [&'static str]) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let got: Arc<Mutex<Vec<String>>> = Arc::default();
        let seen = Arc::clone(&got);
        tokio::spawn(async move {
            let mut answers = answers.iter();
            while let Ok((stream, _)) = listener.accept().await {
                let mut io = BufReader::new(stream);
                let mut line = String::new();
                while io.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let parts: usize = line[1..].trim().parse().unwrap();
                    let mut command = Vec::new();
                    for _ in 0..parts {
                        line.clear();
                        io.read_line(&mut line).await.unwrap();
                        let mut text = vec![0; line[1..].trim().parse::<usize>().unwrap() + 2];
                        io.read_exact(&mut text).await.unwrap();
                        text.truncate(text.len() - 2);
                        command.push(String::from_utf8(text).unwrap());
                    }
                    seen.lock().unwrap().push(command.join(" "));
                    let Some(answer) = answers.next() else { return };
                    io.write_all(answer.as_bytes()).await.unwrap();
                    line.clear();
                }
            }
        });
        (addr, got)
    }

    #[tokio::test]
    async fn redis_gets_logs_into_a_list_a_channel_or_a_stream() {
        let logs = [log("shop", "one"), log("shop", "two")];
        for (redis_type, answers, commands) in [
            (
                "",
                &["+OK\r\n", "+OK\r\n", ":2\r\n", ":4\r\n"][..],
                vec!["RPUSH logs-shop one two"],
            ),
            (
                "channel",
                &["+OK\r\n", "+OK\r\n", ":0\r\n", ":0\r\n", ":0\r\n", ":0\r\n"],
                vec!["PUBLISH logs-shop one", "PUBLISH logs-shop two"],
            ),
            (
                "stream",
                &[
                    "+OK\r\n",
                    "+OK\r\n",
                    "$3\r\n1-0\r\n",
                    "$3\r\n2-0\r\n",
                    "$3\r\n3-0\r\n",
                    "$3\r\n4-0\r\n",
                ],
                vec!["XADD logs-shop * log one", "XADD logs-shop * log two"],
            ),
        ] {
            let (addr, got) = fake_redis(answers).await;
            let cfg = DestinationConfig {
                kind: DestinationKind::Redis,
                endpoint: format!("redis://{addr}/3"),
                username: "hallow".to_owned(),
                password: "secret".to_owned(),
                topic: "logs-${service}".to_owned(),
                redis_type: redis_type.to_owned(),
                ..DestinationConfig::default()
            };
            let stores = Stores::default();
            // (the second batch goes over the same connection)
            for _ in 0..2 {
                let sent = stores.send(&cfg, 1, &logs).await;
                assert_eq!((sent.events, sent.not_taken.reason.as_str()), (2, ""));
            }
            let mut expected = vec!["AUTH hallow secret", "SELECT 3"];
            expected.extend(&commands);
            expected.extend(&commands);
            assert_eq!(*got.lock().unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn logs_that_redis_did_not_take_are_sent_again() {
        let cfg = |addr: &str| DestinationConfig {
            kind: DestinationKind::Redis,
            endpoint: addr.to_owned(),
            timeout_ms: 300,
            ..DestinationConfig::default()
        };
        let logs = [log("shop", "one")];
        // the machine of the cluster that has the key
        let (owner, got) = fake_redis(&[":1\r\n"]).await;
        let moved: &'static str = Box::leak(format!("-MOVED 12 {owner}\r\n").into_boxed_str());
        let (first, _) = fake_redis(Box::leak(vec![moved].into_boxed_slice())).await;
        let sent = Stores::default().send(&cfg(&first), 1, &logs).await;
        assert_eq!((sent.events, sent.not_taken.count()), (1, 0));
        assert_eq!(*got.lock().unwrap(), ["RPUSH hallow-events one"]);

        // it is full, or gone, or says nothing
        let (full, _) = fake_redis(&["-OOM command not allowed\r\n"]).await;
        let (silent, _) = fake_redis(&[]).await;
        for (addr, reason) in [
            (full, "OOM"),
            (silent, "closed"),
            ("127.0.0.1:1".to_owned(), ":1:"),
        ] {
            let sent = Stores::default().send(&cfg(&addr), 1, &logs).await;
            assert_eq!((sent.events, &sent.not_taken.again[..]), (0, &[0][..]));
            assert!(
                sent.not_taken.reason.contains(reason),
                "{}",
                sent.not_taken.reason
            );
        }
    }

    #[tokio::test]
    async fn redis_gets_logs_once_over_a_connection_that_was_kept() {
        let cfg = |addr: &str| DestinationConfig {
            kind: DestinationKind::Redis,
            endpoint: addr.to_owned(),
            timeout_ms: 300,
            ..DestinationConfig::default()
        };
        let logs = [log("shop", "one")];
        // It takes the second batch and says nothing, or that something is wrong with it.
        for (second, reason) in [("", "no answer"), ("-OOM no memory\r\n", "OOM")] {
            let answers: Vec<&'static str> = vec![":1\r\n", second, ":1\r\n"];
            let (addr, got) = fake_redis(Box::leak(answers.into_boxed_slice())).await;
            let stores = Stores::default();
            assert_eq!(stores.send(&cfg(&addr), 1, &logs).await.events, 1);
            let sent = stores.send(&cfg(&addr), 1, &logs).await;
            assert_eq!(sent.events, 0);
            let why = &sent.not_taken.reason;
            assert!(why.contains(reason), "{why}");
            assert_eq!(got.lock().unwrap().len(), 2);
        }
        // This one closed the connection in the meantime, so a new one is opened.
        let (first, _) = fake_redis(&[":1\r\n"]).await;
        let stores = Stores::default();
        assert_eq!(stores.send(&cfg(&first), 1, &logs).await.events, 1);
        let (second, got) = fake_redis(&[":1\r\n"]).await;
        assert_eq!(stores.send(&cfg(&second), 1, &logs).await.events, 1);
        assert_eq!(got.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn postgres_that_is_away_gets_the_logs_later() {
        let cfg = DestinationConfig {
            kind: DestinationKind::Postgres,
            endpoint: "postgres://hallow@127.0.0.1:1/logs".to_owned(),
            ..DestinationConfig::default()
        };
        let sent = Stores::default().send(&cfg, 1, &[log("shop", "{}")]).await;
        assert_eq!((sent.events, &sent.not_taken.again[..]), (0, &[0][..]));
        assert!(!sent.not_taken.reason.is_empty());
    }

    /// Runs where `HALLOW_TEST_POSTGRES` has the address of a real server, as in CI.
    #[tokio::test]
    async fn postgres_takes_all_logs_but_those_that_break_its_rules() {
        let Ok(endpoint) = std::env::var("HALLOW_TEST_POSTGRES") else {
            return;
        };
        let (client, connection) = tokio_postgres::connect(&endpoint, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(connection);
        client
            .batch_execute(
                "CREATE SCHEMA IF NOT EXISTS \"Hallow test\"; \
                 DROP TABLE IF EXISTS \"Hallow test\".logs; \
                 CREATE TABLE \"Hallow test\".logs (id bigserial PRIMARY KEY, \
                 timestamp timestamptz, service text, severity_number int, \
                 body text CHECK (body <> 'not me'), attributes jsonb)",
            )
            .await
            .unwrap();
        let cfg = DestinationConfig {
            kind: DestinationKind::Postgres,
            endpoint,
            table: "Hallow test.logs".to_owned(),
            ..DestinationConfig::default()
        };
        let row = |body: &str| {
            let mut log = log("shop", body);
            log.fields = b",\"attributes\":{\"user\":\"a\\\"b\",\"n\":1.5}".to_vec();
            log.body = log.to_json();
            log
        };
        let mut logs: Vec<_> = (0..500).map(|i| row(&format!("log {i}"))).collect();
        logs[17] = row("not me");
        logs[333] = row("a \0 b");
        let stores = Stores::default();
        let sent = stores.send(&cfg, 1, &logs).await;
        assert_eq!((sent.events, &sent.not_taken.refused[..]), (499, &[17][..]));
        assert!(sent.not_taken.again.is_empty());
        assert!(
            sent.not_taken.reason.contains("23514"),
            "{}",
            sent.not_taken.reason
        );

        let seen = client
            .query_one(
                "SELECT count(*), count(DISTINCT body), min(timestamp)::text, min(service), \
                 min(severity_number), min(attributes->>'user'), \
                 max(body) FILTER (WHERE body LIKE 'a%') FROM \"Hallow test\".logs",
                &[],
            )
            .await
            .unwrap();
        assert_eq!((seen.get::<_, i64>(0), seen.get::<_, i64>(1)), (499, 499));
        assert!(seen.get::<_, &str>(2).starts_with("2026-12-29 05:00:00"));
        assert_eq!(
            (seen.get::<_, &str>(3), seen.get::<_, i32>(4)),
            ("shop", 17)
        );
        assert_eq!(seen.get::<_, &str>(5), "a\"b");
        assert_eq!(seen.get::<_, &str>(6), "a \u{fffd} b");

        // a table that is not there yet, or has nothing to put a log into
        for (table, reason) in [
            ("nowhere", "42P01"),
            ("pg_catalog.pg_am", "none of the columns"),
        ] {
            let cfg = DestinationConfig {
                table: table.to_owned(),
                ..cfg.clone()
            };
            let sent = stores.send(&cfg, 1, &logs[..2]).await;
            assert_eq!((sent.events, sent.not_taken.again.len()), (0, 2));
            assert!(
                sent.not_taken.reason.contains(reason),
                "{}",
                sent.not_taken.reason
            );
        }
    }
}

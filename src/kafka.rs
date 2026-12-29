//! The Kafka protocol as the source and the destination use it: brokers, partition leaders and
//! consumer groups.

use crate::config::ClientTlsConfig;
use crate::kafka_auth::{KafkaSaslConfig, authenticate_kafka_sasl_with_config};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_ANSWER_BYTES: usize = 100 * 1024 * 1024;

const PRODUCE: Api = Api(0, 3);
/// Brokers take zstd only in this version. (Those before Kafka 2.1 know neither.)
const PRODUCE_ZSTD: Api = Api(0, 7);
const FETCH: Api = Api(1, 4);
/// Brokers may refuse to give out zstd in an older version.
const FETCH_ZSTD: Api = Api(1, 10);
const LIST_OFFSETS: Api = Api(2, 1);
const METADATA: Api = Api(3, 1);
const OFFSET_COMMIT: Api = Api(8, 2);
const OFFSET_FETCH: Api = Api(9, 1);
const FIND_COORDINATOR: Api = Api(10, 0);
const JOIN_GROUP: Api = Api(11, 2);
const HEARTBEAT: Api = Api(12, 0);
const LEAVE_GROUP: Api = Api(13, 0);
const SYNC_GROUP: Api = Api(14, 0);

/// Asks for the oldest record of a partition.
pub(crate) const EARLIEST: i64 = -2;
/// Asks for the end of a partition.
pub(crate) const LATEST: i64 = -1;

/// A group gives the partitions of a member away when it hears nothing from it for this long.
const SESSION_TIMEOUT_MS: u32 = 30_000;
pub(crate) const HEARTBEAT_EVERY: Duration = Duration::from_secs(3);
/// How long the members have to join again when one comes or goes.
const REBALANCE_TIMEOUT_MS: u32 = 60_000;

/// The number and the version of a request.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Api(i16, i16);

/// The number a broker answers with when it does not do what it was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Code(pub(crate) i16);

impl Code {
    pub(crate) const OFFSET_OUT_OF_RANGE: Self = Self(1);
    const UNKNOWN_TOPIC: Self = Self(3);
    pub(crate) const NO_LEADER: Self = Self(5);
    const NO_COORDINATOR: Self = Self(15);
    const NOT_COORDINATOR: Self = Self(16);
    const ILLEGAL_GENERATION: Self = Self(22);
    const UNKNOWN_MEMBER: Self = Self(25);
    const REBALANCE: Self = Self(27);
    pub(crate) const GROUP_NOT_ALLOWED: Self = Self(30);
    pub(crate) const COMPRESSION: Self = Self(76);

    fn check(code: i16) -> Result<(), Self> {
        if code == 0 { Ok(()) } else { Err(Self(code)) }
    }

    /// The broker will not take these records, no matter how often they are sent.
    pub(crate) const fn refuses_records(self) -> bool {
        // (corrupt, message too large, batch too large, invalid timestamp, invalid record)
        matches!(self.0, 2 | 10 | 18 | 32 | 87)
    }

    /// Another broker leads the partition, or none does right now.
    const fn is_about_leader(self) -> bool {
        matches!(self.0, 3 | 5 | 6)
    }

    /// Someone may not do something.
    pub(crate) const fn is_not_allowed(self) -> bool {
        matches!(self.0, 29..=31 | 53 | 58)
    }

    /// The group is being divided again.
    pub(crate) fn must_join_again(self) -> bool {
        [
            Self::REBALANCE,
            Self::ILLEGAL_GENERATION,
            Self::UNKNOWN_MEMBER,
        ]
        .contains(&self)
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            1 => "offset out of range",
            2 => "corrupt message",
            3 => "unknown topic or partition",
            5 => "leader not available",
            6 => "not the leader of the partition",
            7 => "request timed out",
            10 => "message too large",
            14 => "coordinator is loading",
            15 => "coordinator not available",
            16 => "not the coordinator",
            18 => "record batch too large",
            19 | 20 => "not enough in-sync replicas",
            22 => "illegal generation",
            23 => "other members of the group use another protocol",
            25 => "unknown member",
            27 => "group is rebalancing",
            29 => "not allowed for this topic",
            30 => "not allowed for this group",
            31 => "not allowed for this cluster",
            32 => "invalid timestamp",
            56 => "storage error",
            76 => "compression not supported",
            87 => "invalid record",
            _ => return write!(f, "kafka error {}", self.0),
        };
        write!(f, "{name} (kafka error {})", self.0)
    }
}

/// Why a request did not work.
#[derive(Debug)]
pub(crate) enum Failure {
    Io(io::Error),
    Code(Code),
}

impl Failure {
    /// A broker did not accept who we are, or what we want to do.
    pub(crate) fn is_not_allowed(&self) -> bool {
        match self {
            Self::Io(e) => e.kind() == io::ErrorKind::PermissionDenied,
            Self::Code(code) => code.is_not_allowed(),
        }
    }
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<Code> for Failure {
    fn from(code: Code) -> Self {
        Self::Code(code)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => e.fmt(f),
            Self::Code(code) => code.fmt(f),
        }
    }
}

pub(crate) fn unreadable() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "unreadable kafka answer")
}

fn timed_out(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("kafka {what}: no answer in time"),
    )
}

/// The body of a request.
#[derive(Debug, Default)]
pub(crate) struct Fields(pub(crate) Vec<u8>);

impl Fields {
    pub(crate) fn i8(&mut self, v: i8) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub(crate) fn i16(&mut self, v: i16) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub(crate) fn i32(&mut self, v: i32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub(crate) fn i64(&mut self, v: i64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// The number of entries of a list, or of bytes, that follow.
    pub(crate) fn count(&mut self, n: usize) -> &mut Self {
        self.i32(i32::try_from(n).unwrap_or(i32::MAX))
    }

    pub(crate) fn str(&mut self, s: &str) -> &mut Self {
        self.i16(i16::try_from(s.len()).unwrap_or(i16::MAX));
        self.0.extend_from_slice(s.as_bytes());
        self
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.count(b.len());
        self.0.extend_from_slice(b);
        self
    }
}

/// What is left to read of an answer.
#[derive(Debug, Clone, Copy)]
struct Answer<'a>(&'a [u8]);

impl<'a> Answer<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn i8(&mut self) -> Option<i8> {
        self.array().map(i8::from_be_bytes)
    }

    fn i16(&mut self) -> Option<i16> {
        self.array().map(i16::from_be_bytes)
    }

    fn i32(&mut self) -> Option<i32> {
        self.array().map(i32::from_be_bytes)
    }

    fn i64(&mut self) -> Option<i64> {
        self.array().map(i64::from_be_bytes)
    }

    fn str(&mut self) -> Option<&'a str> {
        let len = usize::try_from(self.i16()?).unwrap_or(0);
        std::str::from_utf8(self.take(len)?).ok()
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.i32()?).unwrap_or(0);
        self.take(len)
    }

    /// Read a list. (A wrong length ends at the end of the answer.)
    fn list<T>(&mut self, mut entry: impl FnMut(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let mut out = Vec::new();
        for _ in 0..self.i32()? {
            out.push(entry(self)?);
        }
        Some(out)
    }

    /// Read what an answer says about the partitions of each topic.
    fn partitions<T>(
        &mut self,
        mut entry: impl FnMut(&mut Self) -> Option<(i32, T)>,
    ) -> Option<Vec<(Partition, T)>> {
        let topics = self.list(|a| {
            let topic: Arc<str> = a.str()?.into();
            a.list(|a| {
                let (id, about) = entry(a)?;
                Some((Partition(Arc::clone(&topic), id), about))
            })
        })?;
        Some(topics.into_iter().flatten().collect())
    }
}

/// A partition of a topic.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Partition(pub Arc<str>, pub i32);

/// Write partitions the way requests list them, with what `about` adds to each.
fn push_partitions<'a, T: 'a>(
    body: &mut Fields,
    partitions: &[(&'a Partition, T)],
    about: impl Fn(&mut Fields, &T),
) {
    let same_topic = |a: &(&Partition, T), b: &(&Partition, T)| a.0.0 == b.0.0;
    body.count(partitions.chunk_by(same_topic).count());
    for topic in partitions.chunk_by(same_topic) {
        body.str(&topic[0].0.0).count(topic.len());
        for (partition, more) in topic {
            body.i32(partition.1);
            about(body, more);
        }
    }
}

/// A topic as the brokers describe it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topic {
    pub name: String,
    pub error: i16,
    /// The partitions with the address of their leader, if they have one now.
    pub partitions: Vec<(i32, Option<String>)>,
}

impl Topic {
    pub(crate) fn check(&self) -> Result<(), Code> {
        Code::check(self.error)
    }

    /// There is no such topic.
    pub(crate) fn is_missing(&self) -> bool {
        Code(self.error) == Code::UNKNOWN_TOPIC
    }
}

/// Read an answer to a Metadata v1 request: the addresses of the brokers, and the topics.
pub fn parse_metadata(answer: &[u8]) -> Option<(Vec<String>, Vec<Topic>)> {
    let mut a = Answer(answer);
    let brokers = a.list(|a| {
        let (id, host, port) = (a.i32()?, a.str()?, a.i32()?);
        let _rack = a.str()?;
        Some((id, address(host, port)))
    })?;
    let _controller = a.i32()?;
    let topics = a.list(|a| {
        let error = a.i16()?;
        let name = a.str()?.to_owned();
        let _is_internal = a.i8()?;
        let partitions = a.list(|a| {
            let _error = a.i16()?;
            let (id, leader) = (a.i32()?, a.i32()?);
            let _replicas = a.list(Answer::i32)?;
            let _in_sync = a.list(Answer::i32)?;
            let leader = brokers.iter().find(|(broker, _)| *broker == leader);
            Some((id, leader.map(|(_, address)| address.clone())))
        })?;
        Some(Topic {
            name,
            error,
            partitions,
        })
    })?;
    Some((
        brokers.into_iter().map(|(_, address)| address).collect(),
        topics,
    ))
}

fn address(host: &str, port: i32) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Read an answer to a `ListOffsets` v1 request: the error and the offset of each partition.
pub fn parse_offsets(answer: &[u8]) -> Option<Vec<(Partition, (i16, i64))>> {
    Answer(answer).partitions(|a| {
        let (id, error) = (a.i32()?, a.i16()?);
        let _timestamp = a.i64()?;
        Some((id, (error, a.i64()?)))
    })
}

/// The error and the record batches of a partition.
pub type Fetched<'a> = (i16, &'a [u8]);

/// Read an answer to a Fetch request, of v10 if it asked for `zstd` and else of v4.
pub fn parse_fetched(answer: &[u8], zstd: bool) -> Option<Vec<(Partition, Fetched<'_>)>> {
    let mut a = Answer(answer);
    let _throttle_ms = a.i32()?;
    if zstd {
        let (_error, _session) = (a.i16()?, a.i32()?);
    }
    a.partitions(|a| {
        let (id, error) = (a.i32()?, a.i16()?);
        let (_high_watermark, _last_stable) = (a.i64()?, a.i64()?);
        if zstd {
            let _first_offset = a.i64()?;
        }
        let _aborted = a.list(|a| Some((a.i64()?, a.i64()?)))?;
        Some((id, (error, a.bytes()?)))
    })
}

/// Whether an answer to a Fetch request has an error or anything to read.
pub(crate) fn has_records(answer: &[u8], zstd: bool) -> bool {
    parse_fetched(answer, zstd).is_none_or(|partitions| {
        let mut answers = partitions.iter().map(|(_, answer)| answer);
        answers.any(|(error, records)| *error != 0 || !records.is_empty())
    })
}

/// How to reach the brokers of a cluster, and who we are.
#[derive(Clone)]
pub(crate) struct Access {
    pub(crate) brokers: Vec<String>,
    pub(crate) client_id: String,
    pub(crate) tls: Option<ClientTlsConfig>,
    pub(crate) sasl: Option<KafkaSaslConfig>,
    /// How long a connection, or an answer, may take.
    pub(crate) timeout: Duration,
}

trait KafkaIo: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> KafkaIo for T {}

/// A connection to a broker.
pub(crate) struct Link {
    stream: Box<dyn KafkaIo>,
    client_id: String,
    last_id: i32,
}

impl Access {
    /// Connect to `broker` and sign in.
    pub(crate) async fn open(&self, broker: &str) -> io::Result<Link> {
        tokio::time::timeout(self.timeout, self.connect(broker))
            .await
            .unwrap_or_else(|_| Err(timed_out("connect")))
            .map_err(|e| io::Error::new(e.kind(), format!("{broker}: {e}")))
    }

    async fn connect(&self, broker: &str) -> io::Result<Link> {
        let invalid = |e: String| io::Error::new(io::ErrorKind::InvalidInput, e);
        let tcp = TcpStream::connect(broker).await?;
        let _ = tcp.set_nodelay(true);
        let mut stream: Box<dyn KafkaIo> = if let Some(tls) = &self.tls {
            let tls = crate::tls::build_client_config(tls).map_err(|e| invalid(e.to_string()))?;
            let host = broker.rsplit_once(':').map_or(broker, |(host, _)| host);
            let host = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
            let name =
                rustls_pki_types::ServerName::try_from(host).map_err(|e| invalid(e.to_string()))?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
            Box::new(connector.connect(name, tcp).await?)
        } else {
            Box::new(tcp)
        };
        let mut last_id = 0;
        if let Some(sasl) = &self.sasl {
            let sasl = KafkaSaslConfig {
                broker_host: broker.to_owned(),
                ..sasl.clone()
            };
            authenticate_kafka_sasl_with_config(
                stream.as_mut(),
                &self.client_id,
                &sasl,
                &mut last_id,
            )
            .await
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("kafka sasl auth: {e}"),
                )
            })?;
        }
        Ok(Link {
            stream,
            client_id: self.client_id.clone(),
            last_id,
        })
    }
}

impl Link {
    /// Send a request and read its answer.
    pub(crate) async fn call(&mut self, api: Api, body: &[u8]) -> io::Result<Vec<u8>> {
        self.last_id = self.last_id.wrapping_add(1);
        let mut frame = Fields(Vec::with_capacity(14 + self.client_id.len() + body.len()));
        frame
            .count(10 + self.client_id.len() + body.len())
            .i16(api.0)
            .i16(api.1)
            .i32(self.last_id)
            .str(&self.client_id);
        frame.0.extend_from_slice(body);
        self.stream.write_all(&frame.0).await?;
        self.stream.flush().await?;

        let mut head = [0u8; 8];
        self.stream.read_exact(&mut head).await?;
        let (size, id) = head.split_at(4);
        let mut head = (Answer(size), Answer(id));
        let size = usize::try_from(head.0.i32().unwrap_or(-1)).map_err(|_| unreadable())?;
        if head.1.i32() != Some(self.last_id) || !(4..=MAX_ANSWER_BYTES).contains(&size) {
            return Err(unreadable());
        }
        let mut answer = vec![0u8; size - 4];
        self.stream.read_exact(&mut answer).await?;
        Ok(answer)
    }
}

/// A client of a cluster, with a connection to each broker it needs.
pub(crate) struct Client {
    pub(crate) access: Access,
    links: HashMap<String, Link>,
    /// The brokers that the cluster named last.
    named: Vec<String>,
    /// The address of the only broker.
    ///
    /// It is reached at the configured address. The one it gives itself is often wrong behind
    /// containers, port forwards and load balancers.
    only: Option<String>,
}

impl Client {
    pub(crate) fn new(access: Access) -> Self {
        Self {
            access,
            links: HashMap::new(),
            named: Vec::new(),
            only: None,
        }
    }

    pub(crate) async fn call(
        &mut self,
        broker: &str,
        api: Api,
        body: &Fields,
    ) -> io::Result<Vec<u8>> {
        self.call_within(self.access.timeout, broker, api, body)
            .await
    }

    /// Send a request to `broker`. Brokers close connections that were idle for a while, so one that
    /// was open already gets a second chance.
    async fn call_within(
        &mut self,
        wait: Duration,
        broker: &str,
        api: Api,
        body: &Fields,
    ) -> io::Result<Vec<u8>> {
        // (taken out, so that a request that is given up does not leave its answer to the next one)
        let mut idle = self.links.remove(broker);
        loop {
            let was_open = idle.is_some();
            let mut link = match idle.take() {
                Some(link) => link,
                None => self.access.open(broker).await?,
            };
            match tokio::time::timeout(wait, link.call(api, &body.0)).await {
                Ok(Ok(answer)) => {
                    self.links.insert(broker.to_owned(), link);
                    return Ok(answer);
                }
                Ok(Err(_)) if was_open => {}
                Ok(Err(e)) => return Err(io::Error::new(e.kind(), format!("{broker}: {e}"))),
                Err(_) => return Err(timed_out(broker)),
            }
        }
    }

    /// Ask the first broker that answers about `topics`.
    pub(crate) async fn topics<'a>(
        &mut self,
        topics: impl ExactSizeIterator<Item = &'a str>,
    ) -> io::Result<Vec<Topic>> {
        let mut body = Fields::default();
        body.count(topics.len());
        for topic in topics {
            body.str(topic);
        }
        let mut brokers = self.access.brokers.clone();
        brokers.extend(std::mem::take(&mut self.named));
        let mut failed =
            io::Error::new(io::ErrorKind::InvalidInput, "missing kafka broker address");
        for broker in brokers {
            match self.call(&broker, METADATA, &body).await {
                Ok(answer) => {
                    let (named, mut topics) = parse_metadata(&answer).ok_or_else(unreadable)?;
                    self.only = (named.len() == 1).then_some(broker);
                    if let Some(only) = &self.only {
                        let leaders = topics.iter_mut().flat_map(|topic| &mut topic.partitions);
                        for leader in leaders.filter_map(|(_, leader)| leader.as_mut()) {
                            leader.clone_from(only);
                        }
                    }
                    self.links.retain(|broker, _| {
                        named.contains(broker) || self.access.brokers.contains(broker)
                    });
                    self.named = named;
                    return Ok(topics);
                }
                Err(e) => failed = e,
            }
        }
        Err(failed)
    }

    /// The offset at one end of a partition.
    pub(crate) async fn end_of(
        &mut self,
        leader: &str,
        partition: &Partition,
        end: i64,
    ) -> Result<i64, Failure> {
        let mut body = Fields::default();
        body.i32(-1); // (not a replica)
        push_partitions(&mut body, &[(partition, end)], |body, end| {
            body.i64(*end);
        });
        let answer = self.call(leader, LIST_OFFSETS, &body).await?;
        let offsets = parse_offsets(&answer).ok_or_else(unreadable)?;
        let (_, (error, offset)) = offsets.first().ok_or_else(unreadable)?;
        Code::check(*error)?;
        Ok((*offset).max(0))
    }
}

/// A Fetch request for `partitions`, each from its offset.
pub(crate) fn fetch_request(
    partitions: &[(&Partition, i64)],
    wait: Duration,
    max_bytes: i32,
    max_partition_bytes: i32,
    zstd: bool,
) -> (Api, Fields) {
    let mut body = Fields::default();
    body.i32(-1) // (not a replica)
        .i32(i32::try_from(wait.as_millis()).unwrap_or(i32::MAX))
        .i32(1) // (answer as soon as there is anything)
        .i32(max_bytes)
        .i8(0); // (read uncommitted)
    if !zstd {
        push_partitions(&mut body, partitions, |body, from| {
            body.i64(*from).i32(max_partition_bytes);
        });
        return (FETCH, body);
    }
    body.i32(0).i32(-1); // (no session)
    push_partitions(&mut body, partitions, |body, from| {
        // (any leader, not a replica)
        body.i32(-1).i64(*from).i64(-1).i32(max_partition_bytes);
    });
    body.count(0); // (nothing to forget)
    (FETCH_ZSTD, body)
}

/// Sends record batches to the leaders of the partitions of a topic, in turn.
pub(crate) struct Producer {
    client: Client,
    topics: HashMap<String, Leaders>,
    turn: usize,
}

struct Leaders {
    since: Instant,
    partitions: Vec<(i32, String)>,
}

/// Leaders are looked up again after this time, to find new partitions.
pub(crate) const REFRESH_EVERY: Duration = Duration::from_mins(5);
const MAX_KNOWN_TOPICS: usize = 1024;

impl Producer {
    /// `turn` says which partition is the first.
    pub(crate) fn new(access: Access, turn: usize) -> Self {
        Self {
            client: Client::new(access),
            topics: HashMap::new(),
            turn,
        }
    }

    async fn find_leaders(&mut self, topic: &str) -> Result<(), Failure> {
        let known = self.topics.get(topic);
        if known.is_some_and(|leaders| leaders.since.elapsed() < REFRESH_EVERY) {
            return Ok(());
        }
        let mut error = Code::NO_LEADER;
        // (a topic that the brokers create for this first request takes a moment)
        for wait_ms in [0, 100, 300, 900] {
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
            let topics = self.client.topics([topic].into_iter()).await?;
            let Some(about) = topics.into_iter().find(|about| about.name == topic) else {
                return Err(unreadable().into());
            };
            let with_leader = |(id, leader): (i32, Option<String>)| Some((id, leader?));
            let partitions: Vec<_> = about
                .partitions
                .into_iter()
                .filter_map(with_leader)
                .collect();
            if !partitions.is_empty() {
                if self.topics.len() >= MAX_KNOWN_TOPICS {
                    self.topics.clear();
                }
                let since = Instant::now();
                let leaders = Leaders { since, partitions };
                self.topics.insert(topic.to_owned(), leaders);
                return Ok(());
            }
            if about.error != 0 {
                error = Code(about.error);
            }
            if ![Code::UNKNOWN_TOPIC, Code::NO_LEADER].contains(&error) {
                break;
            }
        }
        Err(error.into())
    }

    /// Send a record batch, and wait until all replicas that keep up have it.
    pub(crate) async fn send(&mut self, topic: &str, batch: &[u8]) -> Result<(), Failure> {
        self.turn = self.turn.wrapping_add(1);
        match self.send_to_leader(topic, batch).await {
            // (nothing was stored, and the brokers know who leads now)
            Err(Failure::Code(code)) if code.is_about_leader() => {
                self.send_to_leader(topic, batch).await
            }
            result => result,
        }
    }

    async fn send_to_leader(&mut self, topic: &str, batch: &[u8]) -> Result<(), Failure> {
        self.find_leaders(topic).await?;
        let Some(leaders) = self.topics.get(topic) else {
            return Err(Code::NO_LEADER.into());
        };
        let (partition, leader) = &leaders.partitions[self.turn % leaders.partitions.len()];
        let wait = self.client.access.timeout.as_millis();
        let mut body = Fields(Vec::with_capacity(64 + topic.len() + batch.len()));
        body.i16(-1) // (no transaction)
            .i16(-1) // (all replicas in sync)
            .i32(i32::try_from(wait).unwrap_or(i32::MAX));
        body.count(1).str(topic).count(1).i32(*partition);
        body.bytes(batch);
        let leader = leader.clone();
        let api = if is_zstd(batch) {
            PRODUCE_ZSTD
        } else {
            PRODUCE
        };
        let result = match self.client.call(&leader, api, &body).await {
            Ok(answer) => produced(&answer),
            Err(e) => Err(e.into()),
        };
        let refused = matches!(&result, Err(Failure::Code(code)) if code.refuses_records());
        if result.is_err() && !refused {
            self.topics.remove(topic);
        }
        result
    }
}

/// The codec of a record batch is in the last bits of its attributes.
fn is_zstd(batch: &[u8]) -> bool {
    batch.get(22).is_some_and(|attributes| attributes & 7 == 4)
}

/// Read an answer to a Produce request for one partition.
fn produced(answer: &[u8]) -> Result<(), Failure> {
    let mut a = Answer(answer);
    let mut error = || {
        let (_topics, _name, _partitions, _id) = (a.i32()?, a.str()?, a.i32()?, a.i32()?);
        a.i16()
    };
    Ok(Code::check(error().ok_or_else(unreadable)?)?)
}

/// Our place in a consumer group.
#[derive(Debug, Clone, Default)]
pub(crate) struct Seat {
    pub(crate) group: String,
    member: String,
    generation: i32,
    coordinator: Option<String>,
    /// When the coordinator heard from us last.
    heard: Option<Instant>,
    /// The partitions we are to read.
    pub(crate) partitions: Vec<Partition>,
}

impl Seat {
    pub(crate) fn new(group: &str) -> Self {
        Self {
            group: group.to_owned(),
            ..Self::default()
        }
    }

    /// The partitions were given to other members by now.
    pub(crate) fn is_lost(&self) -> bool {
        let session = Duration::from_millis(SESSION_TIMEOUT_MS.into());
        self.heard.is_none_or(|heard| heard.elapsed() >= session)
    }

    /// Note what an answer of the coordinator means for the next request.
    fn heed(&mut self, code: Code) -> Failure {
        if [Code::NO_COORDINATOR, Code::NOT_COORDINATOR].contains(&code) {
            self.coordinator = None;
        }
        if code == Code::UNKNOWN_MEMBER {
            self.member.clear();
        }
        code.into()
    }
}

/// The strategies to divide partitions that are offered to the group. (All members have to know the
/// one that is chosen, so these are names that other clients use. The first member divides.)
const STRATEGIES: [&str; 2] = ["roundrobin", "range"];

impl Client {
    async fn ask_coordinator(
        &mut self,
        seat: &mut Seat,
        wait: Duration,
        api: Api,
        body: &Fields,
    ) -> Result<Vec<u8>, Failure> {
        let coordinator = match &seat.coordinator {
            Some(coordinator) => coordinator.clone(),
            None => self.find_coordinator(&seat.group).await?,
        };
        let answer = self.call_within(wait, &coordinator, api, body).await;
        seat.coordinator = answer.is_ok().then_some(coordinator);
        Ok(answer?)
    }

    async fn find_coordinator(&mut self, group: &str) -> Result<String, Failure> {
        let mut body = Fields::default();
        body.str(group);
        let mut brokers = self.access.brokers.clone();
        brokers.extend(self.named.iter().cloned());
        let mut failed = Code::NO_COORDINATOR.into();
        for broker in brokers {
            let answer = match self.call(&broker, FIND_COORDINATOR, &body).await {
                Ok(answer) => answer,
                Err(e) => {
                    failed = e.into();
                    continue;
                }
            };
            let mut a = Answer(&answer);
            let read = (a.i16(), a.i32(), a.str(), a.i32());
            let (Some(error), Some(_id), Some(host), Some(port)) = read else {
                return Err(unreadable().into());
            };
            Code::check(error)?;
            let only = self.only.clone();
            return Ok(only.unwrap_or_else(|| address(host, port)));
        }
        Err(failed)
    }

    /// Take a seat in the group, with a share of the partitions of `topics`.
    pub(crate) async fn join(&mut self, seat: &mut Seat, topics: &[String]) -> Result<(), Failure> {
        loop {
            match self.try_join(seat, topics).await {
                // (someone else came or went)
                Err(Failure::Code(code)) if code.must_join_again() => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                joined => return joined,
            }
        }
    }

    async fn try_join(&mut self, seat: &mut Seat, topics: &[String]) -> Result<(), Failure> {
        let mut subscription = Fields::default();
        subscription.i16(0).count(topics.len());
        for topic in topics {
            subscription.str(topic);
        }
        subscription.i32(-1); // (no user data)
        let mut body = Fields::default();
        body.str(&seat.group)
            .i32(SESSION_TIMEOUT_MS.cast_signed())
            .i32(REBALANCE_TIMEOUT_MS.cast_signed())
            .str(&seat.member)
            .str("consumer")
            .count(STRATEGIES.len());
        for strategy in STRATEGIES {
            body.str(strategy).bytes(&subscription.0);
        }
        // (the answer comes when all members are there)
        let wait = Duration::from_millis(REBALANCE_TIMEOUT_MS.into()) + self.access.timeout;
        let answer = self.ask_coordinator(seat, wait, JOIN_GROUP, &body).await?;
        let mut a = Answer(&answer);
        let (_throttle_ms, error) = (a.i32(), a.i16().ok_or_else(unreadable)?);
        Code::check(error).map_err(|code| seat.heed(code))?;
        let read = |mut a: Answer<'_>| {
            let generation = a.i32()?;
            let _strategy = a.str()?;
            let leader = a.str()?.to_owned();
            let member = a.str()?.to_owned();
            let members = a.list(|a| Some((a.str()?.to_owned(), subscribed(a.bytes()?)?)))?;
            Some((generation, leader, member, members))
        };
        let (generation, leader, member, members) = read(a).ok_or_else(unreadable)?;
        let leads = leader == member;
        (seat.generation, seat.member) = (generation, member);

        let mut body = Fields::default();
        body.str(&seat.group).i32(seat.generation).str(&seat.member);
        if leads {
            let mut wanted: Vec<&str> = members
                .iter()
                .flat_map(|(_, topics)| topics.iter().map(String::as_str))
                .collect();
            wanted.sort_unstable();
            wanted.dedup();
            let about = self.topics(wanted.into_iter()).await?;
            let shares = divide(&members, &about);
            body.count(shares.len());
            for (member, share) in shares {
                let share: Vec<_> = share.iter().map(|partition| (partition, ())).collect();
                let mut assignment = Fields::default();
                assignment.i16(0);
                push_partitions(&mut assignment, &share, |_, ()| {});
                assignment.i32(-1); // (no user data)
                body.str(member).bytes(&assignment.0);
            }
        } else {
            body.count(0);
        }
        let answer = self.ask_coordinator(seat, wait, SYNC_GROUP, &body).await?;
        let mut a = Answer(&answer);
        let error = a.i16().ok_or_else(unreadable)?;
        Code::check(error).map_err(|code| seat.heed(code))?;
        let share = a.bytes().ok_or_else(unreadable)?;
        seat.partitions = assigned(share).ok_or_else(unreadable)?;
        seat.heard = Some(Instant::now());
        Ok(())
    }

    /// Say that we are still here.
    pub(crate) async fn heartbeat(&mut self, seat: &mut Seat) -> Result<(), Failure> {
        let mut body = Fields::default();
        body.str(&seat.group).i32(seat.generation).str(&seat.member);
        let wait = self.access.timeout;
        let answer = self.ask_coordinator(seat, wait, HEARTBEAT, &body).await?;
        let error = Answer(&answer).i16().ok_or_else(unreadable)?;
        Code::check(error).map_err(|code| seat.heed(code))?;
        seat.heard = Some(Instant::now());
        Ok(())
    }

    /// Give the partitions to the other members at once.
    pub(crate) async fn leave(&mut self, seat: &mut Seat) -> Result<(), Failure> {
        let mut body = Fields::default();
        body.str(&seat.group).str(&seat.member);
        let wait = self.access.timeout;
        self.ask_coordinator(seat, wait, LEAVE_GROUP, &body).await?;
        seat.member.clear();
        Ok(())
    }

    /// Store up to where the group has read.
    pub(crate) async fn commit(
        &mut self,
        seat: &mut Seat,
        offsets: &[(&Partition, i64)],
    ) -> Result<(), Failure> {
        let mut body = Fields::default();
        body.str(&seat.group)
            .i32(seat.generation)
            .str(&seat.member)
            .i64(-1); // (keep them as long as the broker does by default)
        push_partitions(&mut body, offsets, |body, offset| {
            body.i64(*offset).str("");
        });
        let wait = self.access.timeout;
        let answer = self
            .ask_coordinator(seat, wait, OFFSET_COMMIT, &body)
            .await?;
        let partitions = Answer(&answer).partitions(|a| Some((a.i32()?, a.i16()?)));
        for (_, error) in partitions.ok_or_else(unreadable)? {
            Code::check(error).map_err(|code| seat.heed(code))?;
        }
        Ok(())
    }

    /// Up to where the group has read, for those of `partitions` that it has read before.
    pub(crate) async fn committed(
        &mut self,
        seat: &mut Seat,
        partitions: &[Partition],
    ) -> Result<BTreeMap<Partition, i64>, Failure> {
        let asked: Vec<_> = partitions.iter().map(|partition| (partition, ())).collect();
        let mut body = Fields::default();
        body.str(&seat.group);
        push_partitions(&mut body, &asked, |_, ()| {});
        let wait = self.access.timeout;
        let answer = self
            .ask_coordinator(seat, wait, OFFSET_FETCH, &body)
            .await?;
        let read = Answer(&answer).partitions(|a| {
            let (id, offset) = (a.i32()?, a.i64()?);
            let _metadata = a.str()?;
            Some((id, (a.i16()?, offset)))
        });
        let mut committed = BTreeMap::new();
        for (partition, (error, offset)) in read.ok_or_else(unreadable)? {
            Code::check(error).map_err(|code| seat.heed(code))?;
            if offset >= 0 {
                committed.insert(partition, offset);
            }
        }
        Ok(committed)
    }
}

/// The topics a member of the group wants to read.
fn subscribed(subscription: &[u8]) -> Option<Vec<String>> {
    let mut a = Answer(subscription);
    let _version = a.i16()?;
    a.list(|a| a.str().map(str::to_owned))
}

/// The partitions of an assignment. (One without any may be empty.)
fn assigned(assignment: &[u8]) -> Option<Vec<Partition>> {
    let mut a = Answer(assignment);
    if assignment.is_empty() {
        return Some(Vec::new());
    }
    let _version = a.i16()?;
    let partitions = a.partitions(|a| Some((a.i32()?, ())))?;
    Some(
        partitions
            .into_iter()
            .map(|(partition, ())| partition)
            .collect(),
    )
}

/// Give each partition to a member that wants its topic, in turn.
fn divide<'a>(
    members: &'a [(String, Vec<String>)],
    topics: &[Topic],
) -> BTreeMap<&'a str, Vec<Partition>> {
    let mut shares: BTreeMap<&str, Vec<Partition>> = members
        .iter()
        .map(|(member, _)| (member.as_str(), Vec::new()))
        .collect();
    for topic in topics {
        let name: Arc<str> = topic.name.as_str().into();
        let mut ids: Vec<i32> = topic.partitions.iter().map(|(id, _)| *id).collect();
        ids.sort_unstable();
        let readers = || {
            members
                .iter()
                .filter(|(_, wants)| wants.contains(&topic.name))
        };
        for id in ids {
            // (the one with the fewest so far)
            let next = readers().min_by_key(|(member, _)| (shares[member.as_str()].len(), member));
            let Some(share) = next.and_then(|(member, _)| shares.get_mut(member.as_str())) else {
                break;
            };
            share.push(Partition(Arc::clone(&name), id));
        }
    }
    shares
}

#[cfg(test)]
pub(crate) mod tests;

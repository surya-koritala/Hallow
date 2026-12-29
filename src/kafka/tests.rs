//! A small Kafka cluster in this process, and what the source and the destination do with it.

use super::*;
use crate::destinations::wire_sinks::{KafkaSender, encode_kafka_record_batch_v2};
use crate::destinations::{DestinationConfig, DestinationKind, ExtractedLog, extract_otlp_logs};
use crate::sources::streaming::{KafkaSourceConfig, KafkaSourceHandle, spawn_kafka_source};
use crate::sources::{OtlpLogBatchEncoder, SourceMetrics, SourceSink};
use bytes::Bytes;
use std::collections::{BTreeSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const TOPIC: &str = "logs";

#[derive(Default)]
struct Stored {
    leader: usize,
    /// The first offset that was not deleted.
    start: i64,
    end: i64,
    /// Record batches, with their first offset and the one after their last.
    batches: Vec<(i64, i64, Vec<u8>)>,
}

impl Stored {
    fn append(&mut self, mut batch: Vec<u8>) {
        let mut last_delta = Answer(&batch[23..]);
        let next = self.end + i64::from(last_delta.i32().unwrap()) + 1;
        batch[..8].copy_from_slice(&self.end.to_be_bytes());
        self.batches.push((self.end, next, batch));
        self.end = next;
    }

    fn logs(&self) -> usize {
        usize::try_from(self.end - self.start).unwrap()
    }
}

#[derive(Default)]
struct Members {
    generation: i32,
    /// What each member subscribed to.
    here: BTreeMap<String, Vec<u8>>,
    joined: BTreeSet<String>,
    must_join: bool,
    assignments: Option<BTreeMap<String, Vec<u8>>>,
    named: usize,
}

#[derive(Default)]
struct State {
    partitions: Vec<Stored>,
    committed: BTreeMap<i32, i64>,
    members: Members,
    /// The error of the next answer to a Produce or Fetch request.
    errors: VecDeque<i16>,
    max_batch_bytes: usize,
    /// The topic is stored with zstd.
    is_zstd: bool,
    connections: usize,
    fetched_from: BTreeSet<usize>,
}

struct Cluster {
    brokers: Vec<String>,
    state: Arc<Mutex<State>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Cluster {
    /// Partition `n` is led by broker `n`.
    async fn start(brokers: usize, partitions: usize) -> Self {
        let mut listeners = Vec::new();
        for _ in 0..brokers {
            listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
        }
        let addresses: Vec<String> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().to_string())
            .collect();
        let state = Arc::new(Mutex::new(State {
            partitions: (0..partitions)
                .map(|n| Stored {
                    leader: n % brokers,
                    ..Stored::default()
                })
                .collect(),
            max_batch_bytes: usize::MAX,
            ..State::default()
        }));
        let serve = |(me, listener): (usize, TcpListener)| {
            let (state, addresses) = (Arc::clone(&state), addresses.clone());
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let (state, addresses) = (Arc::clone(&state), addresses.clone());
                    state.lock().unwrap().connections += 1;
                    tokio::spawn(async move {
                        while let Ok(len) = stream.read_i32().await {
                            let mut request = vec![0; usize::try_from(len).unwrap()];
                            stream.read_exact(&mut request).await.unwrap();
                            let mut a = Answer(&request);
                            let api = Api(a.i16().unwrap(), a.i16().unwrap());
                            let id = a.i32().unwrap();
                            a.str().unwrap();
                            let body = answer(&state, &addresses, me, api, a).await.0;
                            let mut frame = Fields::default();
                            frame.count(4 + body.len()).i32(id);
                            frame.0.extend(body);
                            if stream.write_all(&frame.0).await.is_err() {
                                return;
                            }
                        }
                    });
                }
            })
        };
        let tasks = listeners.into_iter().enumerate().map(serve).collect();
        Self {
            brokers: addresses,
            state,
            tasks,
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Store logs with the texts `{partition}-{n}` in one batch.
    fn append(&self, partition: usize, numbers: std::ops::Range<usize>) {
        let logs: Vec<_> = numbers
            .map(|n| ExtractedLog {
                body: format!("{partition}-{n}"),
                ..ExtractedLog::default()
            })
            .collect();
        let batch = encode_kafka_record_batch_v2(&logs, "gzip");
        self.state().partitions[partition].append(batch);
    }
}

#[allow(clippy::too_many_lines)]
async fn answer(
    state: &Mutex<State>,
    addresses: &[String],
    me: usize,
    Api(api, version): Api,
    mut a: Answer<'_>,
) -> Fields {
    let mut out = Fields::default();
    let push_address = |out: &mut Fields, id: usize| {
        let (host, port) = addresses[id].split_once(':').unwrap();
        out.i32(i32::try_from(id).unwrap()).str(host);
        out.i32(port.parse().unwrap());
    };
    match api {
        3 => {
            let state = state.lock().unwrap();
            out.count(addresses.len());
            for id in 0..addresses.len() {
                push_address(&mut out, id);
                out.i16(-1);
            }
            out.i32(0);
            let topics = a.list(Answer::str).unwrap();
            out.count(topics.len());
            for topic in topics {
                let known = topic == TOPIC;
                out.i16(if known { 0 } else { 3 }).str(topic).i8(0);
                let partitions = if known { &state.partitions[..] } else { &[] };
                out.count(partitions.len());
                for (id, partition) in partitions.iter().enumerate() {
                    out.i16(0).i32(i32::try_from(id).unwrap());
                    out.i32(i32::try_from(partition.leader).unwrap());
                    out.count(0).count(0);
                }
            }
        }
        0 => {
            let (_transaction, acks, _wait) = (a.i16(), a.i16().unwrap(), a.i32());
            assert_eq!(acks, -1);
            let sent = a.partitions(|a| Some((a.i32()?, a.bytes()?))).unwrap();
            let mut state = state.lock().unwrap();
            let max_batch_bytes = state.max_batch_bytes;
            let mut error = state.errors.pop_front().unwrap_or(0);
            let (Partition(topic, id), batch) = &sent[0];
            let partition = &mut state.partitions[usize::try_from(*id).unwrap()];
            if error == 0 {
                error = match () {
                    () if partition.leader != me => 6,
                    () if is_zstd(batch) && version < 7 => 76,
                    () if batch.len() > max_batch_bytes => 10,
                    () => 0,
                };
            }
            if error == 0 {
                partition.append(batch.to_vec());
            }
            out.count(1).str(topic).count(1).i32(*id).i16(error);
            out.i64(0).i64(-1);
            if version >= 5 {
                out.i64(0);
            }
            out.i32(0);
        }
        1 => {
            let _replica = a.i32();
            let wait = Duration::from_millis(a.i32().unwrap().unsigned_abs().into());
            let (_min, _max, _isolation) = (a.i32(), a.i32(), a.i8());
            if version >= 7 {
                assert_eq!((a.i32(), a.i32()), (Some(0), Some(-1)));
            }
            let asked = a.partitions(|a| {
                let id = a.i32()?;
                if version >= 9 {
                    assert_eq!(a.i32()?, -1);
                }
                let from = a.i64()?;
                if version >= 5 {
                    assert_eq!(a.i64()?, -1);
                }
                Some((id, (from, a.i32()?)))
            });
            let asked = asked.unwrap();
            assert_eq!(a.0.len(), if version >= 7 { 4 } else { 0 });
            let forced = state.lock().unwrap().errors.pop_front();
            let read = || {
                let mut state = state.lock().unwrap();
                state.fetched_from.insert(me);
                let read = |(Partition(_, id), (from, _)): &(Partition, (i64, i32))| {
                    let partition = &state.partitions[usize::try_from(*id).unwrap()];
                    let error = match forced {
                        Some(error) => error,
                        None if partition.leader != me => 6,
                        None if state.is_zstd && version < 10 => 76,
                        None if *from < partition.start || *from > partition.end => 1,
                        None => 0,
                    };
                    let rest = partition.batches.iter().filter(|batch| batch.1 > *from);
                    let records = rest.take(2).flat_map(|batch| &batch.2).copied().collect();
                    (error, if error == 0 { records } else { Vec::new() })
                };
                asked.iter().map(read).collect::<Vec<_>>()
            };
            let mut found = read();
            if found
                .iter()
                .all(|(error, read)| *error == 0 && read.is_empty())
            {
                tokio::time::sleep(wait).await;
                found = read();
            }
            out.i32(0);
            if version >= 7 {
                out.i16(0).i32(0);
            }
            out.count(found.len());
            for ((Partition(topic, id), _), (error, records)) in asked.iter().zip(found) {
                out.str(topic).count(1).i32(*id).i16(error);
                out.i64(0).i64(0);
                if version >= 5 {
                    out.i64(0);
                }
                out.count(0).bytes(&records);
            }
        }
        2 => {
            let _replica = a.i32();
            let asked = a.partitions(|a| Some((a.i32()?, a.i64()?))).unwrap();
            let state = state.lock().unwrap();
            let (Partition(topic, id), end) = &asked[0];
            let partition = &state.partitions[usize::try_from(*id).unwrap()];
            out.count(1).str(topic).count(1).i32(*id);
            out.i16(if partition.leader == me { 0 } else { 6 }).i64(-1);
            out.i64(if *end == EARLIEST {
                partition.start
            } else {
                partition.end
            });
        }
        // (the last broker coordinates all groups)
        10 => push_address(out.i16(0), addresses.len() - 1),
        _ if me != addresses.len() - 1 => {
            out.i16(16);
        }
        11 => join(state, a, &mut out).await,
        14 => sync(state, a, &mut out).await,
        12 | 13 => {
            a.str();
            let mut state = state.lock().unwrap();
            let members = &mut state.members;
            let generation = if api == 12 {
                a.i32().unwrap()
            } else {
                members.generation
            };
            let member = a.str().unwrap();
            if api == 13 {
                members.must_join = members.here.remove(member).is_some();
            }
            out.i16(match () {
                () if api == 13 => 0,
                () if !members.here.contains_key(member) => 25,
                () if members.must_join => 27,
                () if generation != members.generation => 22,
                () => 0,
            });
        }
        8 => {
            a.str();
            let (generation, member, _retention) = (a.i32().unwrap(), a.str().unwrap(), a.i64());
            let offsets = a
                .partitions(|a| Some((a.i32()?, (a.i64()?, a.str()?))))
                .unwrap();
            let mut state = state.lock().unwrap();
            let known = state.members.here.contains_key(member);
            let ours = known && state.members.generation == generation;
            out.count(1).str(TOPIC).count(offsets.len());
            for (Partition(_, id), (offset, _)) in offsets {
                out.i32(id).i16(if ours { 0 } else { 22 });
                if ours {
                    state.committed.insert(id, offset);
                }
            }
        }
        9 => {
            a.str();
            let asked = a.partitions(|a| Some((a.i32()?, ()))).unwrap();
            let state = state.lock().unwrap();
            out.count(1).str(TOPIC).count(asked.len());
            for (Partition(_, id), ()) in asked {
                out.i32(id)
                    .i64(state.committed.get(&id).copied().unwrap_or(-1));
                out.str("").i16(0);
            }
        }
        17 => {
            out.i16(0).count(1).str("PLAIN");
        }
        36 => {
            let ok = a.bytes().unwrap() == b"\0user\0secret";
            out.i16(if ok { 0 } else { 58 }).i16(-1).count(0);
        }
        _ => panic!("unknown request {api}"),
    }
    out
}

/// Answer when all members have joined.
async fn join(state: &Mutex<State>, mut a: Answer<'_>, out: &mut Fields) {
    let (_group, _session, _rebalance) = (a.str(), a.i32(), a.i32());
    let (member, _type) = (a.str().unwrap(), a.str());
    let strategies = a.list(|a| Some((a.str()?, a.bytes()?.to_vec()))).unwrap();
    let (strategy, subscription) = strategies[0].clone();
    let (member, before) = {
        let members = &mut state.lock().unwrap().members;
        members.named += 1;
        let member = match member {
            "" => format!("member-{}", members.named),
            member => member.to_owned(),
        };
        members.here.insert(member.clone(), subscription);
        members.joined.insert(member.clone());
        members.must_join = true;
        (member, members.generation)
    };
    for tries in 0.. {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let members = &mut state.lock().unwrap().members;
        if members.generation > before {
            break;
        }
        if members
            .here
            .keys()
            .all(|member| members.joined.contains(member))
            && tries > 5
        {
            members.generation += 1;
            members.joined.clear();
            members.must_join = false;
            members.assignments = None;
            break;
        }
    }
    let members = &state.lock().unwrap().members;
    let leader = members.here.keys().next().unwrap();
    out.i32(0).i16(0).i32(members.generation).str(strategy);
    out.str(leader).str(&member);
    if *leader == member {
        out.count(members.here.len());
        for (member, subscription) in &members.here {
            out.str(member).bytes(subscription);
        }
    } else {
        out.count(0);
    }
}

async fn sync(state: &Mutex<State>, mut a: Answer<'_>, out: &mut Fields) {
    let (_group, _generation, member) = (a.str(), a.i32(), a.str().unwrap());
    let given = a
        .list(|a| Some((a.str()?.to_owned(), a.bytes()?.to_vec())))
        .unwrap();
    if !given.is_empty() {
        state.lock().unwrap().members.assignments = Some(given.into_iter().collect());
    }
    loop {
        let assignments = state.lock().unwrap().members.assignments.clone();
        if let Some(assignments) = assignments {
            out.i16(0).bytes(&assignments[member]);
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[derive(Default)]
struct Sink {
    logs: Mutex<Vec<String>>,
    is_full: AtomicBool,
}

impl SourceSink for Sink {
    fn send_logs(&self, logs: Bytes) -> bool {
        if self.is_full.load(Ordering::Relaxed) {
            return false;
        }
        let logs = extract_otlp_logs(&logs).into_iter().map(|log| log.body);
        self.logs.lock().unwrap().extend(logs);
        true
    }
    fn send_metrics(&self, _: Bytes) -> bool {
        true
    }
}

impl Sink {
    /// Wait until there are `count` logs, and a little longer for those that are too many.
    async fn sorted(&self, count: usize) -> Vec<String> {
        for _ in 0..1000 {
            if self.logs.lock().unwrap().len() >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut logs = self.logs.lock().unwrap().clone();
        logs.sort_unstable();
        logs
    }
}

struct Source {
    sink: Arc<Sink>,
    metrics: Arc<SourceMetrics>,
    stop: watch::Sender<bool>,
    handle: KafkaSourceHandle,
}

impl Source {
    fn start(brokers: &[String], more: impl FnOnce(&mut KafkaSourceConfig)) -> Self {
        let mut cfg = KafkaSourceConfig {
            enabled: true,
            brokers: brokers.to_vec(),
            topics: vec![TOPIC.to_owned()],
            poll_interval_ms: 20,
            ..KafkaSourceConfig::default()
        };
        more(&mut cfg);
        let sink = Arc::new(Sink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (stop, stopped) = watch::channel(false);
        let to = Arc::clone(&sink) as Arc<dyn SourceSink>;
        let handle = spawn_kafka_source(&cfg, to, Arc::clone(&metrics), stopped).unwrap();
        Self {
            sink,
            metrics,
            stop,
            handle,
        }
    }

    async fn stop(self) {
        self.stop.send(true).unwrap();
        self.handle.join().await;
    }
}

fn numbered(partition: usize, numbers: std::ops::Range<usize>) -> Vec<String> {
    numbers.map(|n| format!("{partition}-{n}")).collect()
}

fn sorted(parts: impl IntoIterator<Item = Vec<String>>) -> Vec<String> {
    let mut all = parts.into_iter().flatten().collect::<Vec<_>>();
    all.sort_unstable();
    all
}

/// An address where nobody listens.
async fn nobody() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().to_string()
}

async fn eventually(what: &str, is_so: impl Fn() -> bool) {
    for _ in 0..1000 {
        if is_so() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("not in time: {what}");
}

#[tokio::test]
async fn each_partition_is_read_from_its_leader_and_from_where_the_group_was() {
    let cluster = Cluster::start(3, 3).await;
    for partition in 0..3 {
        cluster.append(partition, 0..10);
    }
    // (in the middle of a batch)
    cluster.state().committed.insert(1, 4);
    let mut brokers = vec![nobody().await];
    brokers.extend_from_slice(&cluster.brokers[..1]);
    let source = Source::start(&brokers, |cfg| "earliest".clone_into(&mut cfg.start_offset));
    let expected = sorted([numbered(0, 0..10), numbered(1, 4..10), numbered(2, 0..10)]);
    assert_eq!(source.sink.sorted(26).await, expected);
    assert_eq!(cluster.state().fetched_from, BTreeSet::from([0, 1, 2]));

    // Another broker takes a partition over.
    cluster.state().partitions[0].leader = 2;
    cluster.append(0, 10..15);
    let expected = sorted([expected, numbered(0, 10..15)]);
    assert_eq!(source.sink.sorted(31).await, expected);
    source.stop().await;
    let ends = BTreeMap::from([(0, 15), (1, 10), (2, 10)]);
    assert_eq!(cluster.state().committed, ends);
    assert!(cluster.state().members.here.is_empty(), "it left the group");

    // What comes while no one reads is read later, also with "latest".
    cluster.append(1, 10..13);
    let source = Source::start(&brokers, |_| {});
    assert_eq!(source.sink.sorted(3).await, numbered(1, 10..13));
    source.stop().await;
}

#[tokio::test]
async fn two_sources_of_a_group_share_the_partitions() {
    let cluster = Cluster::start(2, 4).await;
    let start = || Source::start(&cluster.brokers, |_| {});
    let (first, second) = (start(), start());
    let shared = || {
        let state = cluster.state();
        let both = state.members.here.len() == 2 && !state.members.must_join;
        both && state.committed.len() == 4
    };
    eventually("both are in the group", shared).await;
    // (one that joined first has to notice the other)
    tokio::time::sleep(HEARTBEAT_EVERY + Duration::from_millis(500)).await;
    for partition in 0..4 {
        cluster.append(partition, 0..5);
    }
    eventually("all are read", || {
        let read = |source: &Source| source.sink.logs.lock().unwrap().len();
        read(&first) + read(&second) >= 20
    })
    .await;
    let (mut read, more) = (first.sink.sorted(10).await, second.sink.sorted(10).await);
    assert_eq!((read.len(), more.len()), (10, 10));
    read.extend(more);
    let all = (0..4).map(|partition| numbered(partition, 0..5));
    assert_eq!(sorted([read]), sorted(all));

    // The other one reads on alone.
    second.stop().await;
    for partition in 0..4 {
        cluster.append(partition, 5..6);
    }
    let read = first.sink.sorted(14).await;
    assert_eq!(read.iter().filter(|log| log.ends_with("-5")).count(), 4);
    first.stop().await;
}

#[tokio::test]
async fn a_partition_does_not_stop_at_deleted_or_unreadable_records() {
    let cluster = Cluster::start(1, 2).await;
    for from in [0, 5] {
        cluster.append(0, from..from + 5);
    }
    cluster.append(1, 0..1);
    {
        let mut state = cluster.state();
        // The broker deleted the first batch before we had read it.
        state.partitions[0].start = 5;
        state.partitions[0].batches.remove(0);
        state.committed.insert(0, 2);
        // The end of a transaction, and a batch with a codec that does not exist.
        for attributes in [0x20, 0x07] {
            let mut batch = state.partitions[1].batches[0].2.clone();
            batch[22] = attributes;
            state.partitions[1].append(batch);
        }
    }
    cluster.append(1, 1..2);
    let source = Source::start(&cluster.brokers, |cfg| {
        "earliest".clone_into(&mut cfg.start_offset);
        "user".clone_into(&mut cfg.sasl_username);
        "secret".clone_into(&mut cfg.sasl_password);
    });
    let expected = sorted([numbered(0, 5..10), numbered(1, 0..2)]);
    assert_eq!(source.sink.sorted(7).await, expected);
    let unreadable = &source.metrics.rejected_bad_payload;
    assert_eq!(unreadable.load(Ordering::Relaxed), 1);
    source.stop().await;
    let committed = BTreeMap::from([(0, 10), (1, 4)]);
    assert_eq!(cluster.state().committed, committed);
}

#[tokio::test]
async fn logs_wait_for_room_and_new_partitions_are_read_from_their_start() {
    let cluster = Cluster::start(1, 1).await;
    // (without a group)
    let source = Source::start(&cluster.brokers, |cfg| cfg.consumer_group.clear());
    eventually("it reads", || !cluster.state().fetched_from.is_empty()).await;
    source.sink.is_full.store(true, Ordering::Relaxed);
    cluster.append(0, 0..5);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(source.sink.sorted(0).await, Vec::<String>::new());
    source.sink.is_full.store(false, Ordering::Relaxed);
    assert_eq!(source.sink.sorted(5).await, numbered(0, 0..5));

    cluster.state().partitions.push(Stored::default());
    cluster.append(1, 0..5);
    // (an error makes it look at the topic again)
    cluster.state().errors.push_back(6);
    let expected = sorted([numbered(0, 0..5), numbered(1, 0..5)]);
    assert_eq!(source.sink.sorted(10).await, expected);
    source.stop().await;
    assert!(cluster.state().committed.is_empty());
}

fn batch(bodies: &[&str]) -> Bytes {
    let mut enc = OtlpLogBatchEncoder::new("test");
    for body in bodies {
        enc.push_record(b"checkout", 1, 9, b"INFO", body.as_bytes(), &[]);
    }
    enc.finish().unwrap().0
}

#[tokio::test]
async fn batches_go_to_all_partitions_over_connections_that_stay_open() {
    let cluster = Cluster::start(3, 3).await;
    let cfg = DestinationConfig {
        kind: DestinationKind::Kafka,
        brokers: vec![nobody().await, cluster.brokers[0].clone()],
        topic: TOPIC.to_owned(),
        ..DestinationConfig::default()
    };
    let sender = KafkaSender::default();
    for _ in 0..30 {
        let sent = sender.send(&cfg, &batch(&["a", "b"])).await;
        assert_eq!((sent.events, sent.not_taken.count()), (2, 0));
    }
    let stored = |cluster: &Cluster| -> Vec<usize> {
        let state = cluster.state();
        state.partitions.iter().map(Stored::logs).collect()
    };
    assert_eq!(stored(&cluster), [20, 20, 20]);
    assert_eq!(cluster.state().connections, 3);

    // Another broker leads all partitions now.
    for partition in &mut cluster.state().partitions {
        partition.leader = 1;
    }
    for _ in 0..3 {
        let sent = sender.send(&cfg, &batch(&["c"])).await;
        assert_eq!((sent.events, sent.not_taken.count()), (1, 0));
    }
    assert_eq!(stored(&cluster), [21, 21, 21]);

    // A topic that does not exist is an error, not a success.
    let cfg = DestinationConfig {
        topic: "other".to_owned(),
        ..cfg
    };
    let sent = sender.send(&cfg, &batch(&["d"])).await;
    assert_eq!((sent.events, sent.not_taken.again.len()), (0, 1));
    assert!(sent.not_taken.reason.contains("unknown topic"));
}

/// Brokers refuse zstd in the versions that all other codecs use.
#[tokio::test]
async fn zstd_is_sent_and_read_in_versions_that_know_it() {
    let cluster = Cluster::start(2, 2).await;
    cluster.state().is_zstd = true;
    for compression in ["none", "gzip", "zstd"] {
        let cfg = DestinationConfig {
            kind: DestinationKind::Kafka,
            brokers: cluster.brokers.clone(),
            topic: TOPIC.to_owned(),
            compression: compression.to_owned(),
            ..DestinationConfig::default()
        };
        let sender = KafkaSender::default();
        for _ in 0..2 {
            let sent = sender.send(&cfg, &batch(&["a", "b"])).await;
            assert_eq!((sent.events, sent.not_taken.reason.as_str()), (2, ""));
        }
    }
    let source = Source::start(&cluster.brokers, |cfg| {
        cfg.start_offset = "earliest".to_owned();
    });
    assert_eq!(source.sink.sorted(12).await.len(), 12);
    source.stop().await;
}

#[tokio::test]
async fn one_log_that_is_too_large_does_not_keep_the_others_back() {
    let cluster = Cluster::start(1, 1).await;
    cluster.state().max_batch_bytes = 1000;
    let cfg = DestinationConfig {
        kind: DestinationKind::Kafka,
        endpoint: cluster.brokers[0].clone(),
        topic: TOPIC.to_owned(),
        compression: "none".to_owned(),
        ..DestinationConfig::default()
    };
    let large = "x".repeat(2000);
    let mut bodies = vec!["small"; 20];
    bodies[13] = &large;
    let sent = KafkaSender::default().send(&cfg, &batch(&bodies)).await;
    assert_eq!(sent.events, 19);
    assert_eq!(sent.not_taken.refused, [13]);
    assert!(sent.not_taken.again.is_empty());
    assert_eq!(cluster.state().partitions[0].logs(), 19);
}

#[test]
fn answers_with_wrong_lengths_end_at_once() {
    assert_eq!(parse_metadata(&i32::MAX.to_be_bytes()), None);
    let mut fetched = Fields::default();
    fetched.i32(0).count(1).str("t").count(1).i32(0).i16(0);
    fetched.i64(0).i64(0).i32(i32::MAX);
    assert_eq!(parse_fetched(&fetched.0, false), None);
    assert_eq!(parse_fetched(&fetched.0, true), None);
    assert_eq!(parse_offsets(&[0, 0]), None);
}

#[test]
fn partitions_are_divided_among_those_who_want_them() {
    let topic = |name: &str, count| Topic {
        name: name.to_owned(),
        error: 0,
        partitions: (0..count).map(|id| (id, None)).collect(),
    };
    let member = |name: &str, topics: &[&str]| {
        let topics = topics.iter().map(|topic| (*topic).to_owned()).collect();
        (name.to_owned(), topics)
    };
    let members = [
        member("a", &["x"]),
        member("b", &["x", "y"]),
        member("c", &["y"]),
    ];
    let shares = divide(&members, &[topic("x", 3), topic("y", 4), topic("z", 1)]);
    let sizes: Vec<_> = shares.values().map(Vec::len).collect();
    assert_eq!(sizes, [2, 3, 2]);
    assert!(shares["a"].iter().all(|partition| &*partition.0 == "x"));
    assert!(shares["c"].iter().all(|partition| &*partition.0 == "y"));
}

/// The answer of a cluster with one broker, which leads the one partition of the topic asked for.
pub(crate) fn only_partition(request: &[u8]) -> Vec<u8> {
    let topics = Answer(request).list(Answer::str).unwrap();
    let mut out = Fields::default();
    out.count(1)
        .i32(0)
        .str("advertised.invalid")
        .i32(9092)
        .i16(-1);
    out.i32(0).count(1).i16(0).str(topics[0]).i8(0);
    out.count(1).i16(0).i32(0).i32(0).count(0).count(0);
    out.0
}

# Changelog

All notable changes to **Hallow** are documented in this file.

## [Unreleased]
### Changed (License)
- **The router is open source (`LICENSE`):** Everything outside `src/enterprise` is now under the Apache License 2.0, with no revenue limit.
- **The leader has its own license (`src/enterprise/LICENSE`):** It is free for companies with yearly revenue of US $100M or less. Larger companies have a 90-day free trial and then need a commercial license. See `LICENSING.md`.
- **Build without the leader:** `cargo build --release --no-default-features --features hw-accel` contains only Apache 2.0 code. Published programs and images contain both.
- **For people who use Hallow as a Rust library:** `control::{auth, fleet, saml, ha, gitops, opamp}` moved to `enterprise`. The secrets resolver is now `control::secrets`, and the worker agent `control::worker`.

## [0.28.4] - 2026-12-28
### Fixed (Kafka and NATS Lost or Missed Logs)
> **Action required if you read from Kafka or write to it:** `[sources.kafka]` now joins its `consumer_group` and saves its position there, so the user needs the right to read that group. Without it, Hallow reads all partitions itself and starts at `start_offset` after a restart, as before. The Kafka destination now writes to all partitions in turn. It wrote only to partition 0.

- **Kafka source reads every partition from the right broker (`src/sources/streaming.rs`):** It asked only the first broker in the list, so partitions with another leader were not read, and nothing was read when that broker was down.
- **A restart continues where it stopped:** Positions are saved in the consumer group after the logs were handed over. Several Hallows with the same group share the partitions, and when one stops, the others take over.
- **Logs wait when the queue is full.** They were dropped.
- **lz4 batches are read.** They were skipped.
- **zstd works with Kafka:** Brokers refused logs that Hallow compressed with zstd, and did not give out logs of topics that are stored with zstd. Both need newer versions of the requests, which Hallow now uses.
- **Kafka destination uses all brokers (`src/kafka.rs`):** It finds the leader of each partition, follows it when it changes, and waits until all in-sync copies have the logs. When one log is too large for the topic, only that log is refused and not its whole batch.
- **NATS destination waits until the server has the logs (`src/destinations/wire_sinks.rs`):** Errors that the server reports later, such as a missing permission, are now seen. All servers in the list are tried, TLS and user names work, and logs above the server's `max_payload` are refused one by one.
- **NATS source notices a dead connection** and connects again, also to servers that ask for TLS.

### Fixed (Other Lost or Repeated Logs)
- **Only the logs that were not taken are sent again (`src/destinations/router.rs`):** When Elasticsearch, OpenSearch, Kinesis, CloudWatch Logs, BigQuery or an OTLP collector takes a part of a batch, the rest is sent again or set aside. Refused logs were lost without a word.
- **Failover routes keep traces and metrics:** They went to targets that do not take them and were lost.
- **One batch that is always refused no longer holds up the others.**
- **Windows events, journald and Kubernetes events wait when the queue is full (`src/sources/evtx.rs`, `src/sources/edge.rs`):** They were dropped, and the saved journald position moved on.
- **Windows events continue after a restart:** Set `checkpoint_path` under `[sources.evtx]`. The Windows installer does this for new installations. Events are also read after a log was cleared.
- **Kubernetes events are not sent twice after a restart:** Set `checkpoint_path` under `[sources.k8s_events]`.
- **A connection that went silent is replaced (`src/tls.rs`):** When a load balancer or firewall forgot an HTTP/2 connection, every request on it timed out, for up to 15 minutes. It is now checked after 20 seconds without an answer.

### Fixed (Patterns in Rules)
- **Patterns with `.`, `[^ ]` or `\S` work (`src/pipeline.rs`, `src/pii.rs`):** Rules, `regex_extract`, your own `[pii]` patterns and the search in live logs refused them with "error parsing pattern 0".
- **Rules find text with letters such as `é` or `ñ`.** They never matched it.
- **A route with the output `null` drops its logs.** The console said so, but they were still sent when no destination asked for an output by name.
- **The rules editor keeps the cursor while you type.** It lost it after every letter. It also shows the right rule set of a route after you change a step.

### Security
> **Action required if you set an admin token and a script reads `/api/` without it:** Send the token as `Authorization: Bearer …`. `/healthz`, `/readyz` and `/metrics` stay open.

> **Action required if you use `[pii]`:** Up to `v0.28.3`, card numbers that a program sent as a number, and e-mail addresses with `%40` in them, went to your destinations as they came. Check what those stored.

- **Card numbers that are numbers are masked (`src/pii.rs`):** In OpenTelemetry fields, and in JSON after a `parse_json` step, masking only looked at texts. Your own rules look at numbers too.
- **E-mail addresses in web addresses are masked,** such as `/users?mail=alice%40example.com`.
- **Reading the settings and live logs needs the admin token (`src/server.rs`):** With `admin_auth_token` set, changes were refused without it, but `GET /api/v1/config`, `/api/v1/capture` and the other pages of the API answered anyone who could reach the admin port. A leader has no token for its machines, so it cannot show the live logs of a machine that has one.
- **Addresses are shown without their secrets (`src/tls.rs`):** Passwords, keys and webhook tokens in the address of a destination were visible in the console, its API and some log lines.
- **Container image on Debian 13 (`Dockerfile`).** It was Debian 12.

### Changed (Error Messages)
- **The reason for a refused batch has the server's message.** It was only the HTTP status.
- **Docs:** Corrected claims such as "zero C dependencies" and "100% lossless", and replaced old burst numbers with the current ones.

### Fixed (Long Syslog Messages Were Cut)
- **Messages up to 1 MB arrive whole (`src/sources/syslog.rs`):** The default of `max_line_bytes` was 64 KB, and a longer message arrived in pieces. It is now 1 MB. A message that is longer than the limit is cut at a word, and `hallow_source_messages_cut_total{source="syslog"}` counts it. If you set `max_line_bytes` yourself, nothing changes.
- **Large batches are not refused (`src/destinations/router.rs`):** A batch larger than `max_queue_bytes` was dropped. It now goes through when the queue is empty.

### Changed (Speed and Memory)
- **Crash-safe disk queue about 200 times faster (`src/wal.rs`):** With `wal_mode = "always"` and `wal_sync_mode = "fsync"`, every batch waited for its own flush to the disk. Batches that come in at the same time now share one. A sender still gets its answer only after its data is on the disk. If the disk reports an error, the sender gets an error and sends again.
- **Faster container image (`Dockerfile`):** The image was built with musl, which copies memory slowly. It now uses glibc and is 62 MB instead of 36 MB. On 160-byte logs, the binary with glibc ran 17% faster than the one from the old image, and on 3 KB logs 3% faster.
- **Less memory with many connections:** 10,000 open syslog connections now take about 320 MB instead of 2.7 GB.
- **Batches of all connections share 64 MB (`src/sources/mod.rs`):** Each connection collected up to 512 KB, no matter how many there were. With a memory limit the share is smaller.
- **Freed memory goes back to the system at once with a memory limit of 2 GB or less (`src/main.rs`):** With large logs on hundreds of connections, a container with a limit of 512 MB could get killed when a destination came back after an outage. This costs about 2% of the top speed with large logs. To turn it off, set `MIMALLOC_PURGE_DELAY=1000`.
- **Smaller network buffers with a memory limit of 2 GB or less (`src/sources/mod.rs`):** Linux counts them as memory of the container, which could get it killed while a destination was down.

## [0.28.3] - 2026-12-28
### Fixed (Wrong Year on Syslog Messages From January 1)
- **Dates without a year get the right one (`src/tape.rs`):** Classic syslog dates such as `Jan  2 10:00:00` have no year. Every version up to `v0.28.2` puts them in 2026, so from January 1, 2027 these logs would be dated a year back. The year now comes from the clock: it is the last one in which the date is not in the future. This also applies to `parse_syslog` and `auto_timestamp` in pipelines.

### Fixed (Linux Downloads Did Not Start on Many Systems)
- **The Linux files run on glibc 2.28 and later (`.github/workflows/release.yml`):** The `.tar.gz`, `.deb` and `.rpm` files needed glibc 2.39 and did not start on Ubuntu 22.04, Debian 12, RHEL 9 or Amazon Linux 2023. They now also run on RHEL 8, Debian 11 and Ubuntu 20.04. Each release starts them on five systems before it is published. The container image was not affected.
- **The installer says so if Hallow cannot start (`scripts/install.sh`).**

## [0.28.2] - 2026-12-28
### Fixed (Logs Lost During an Outage)
> **Action required if one destination must never hold up the others:** Set `on_backpressure = "drop"` on it, or give it a disk queue (`wal_mode`).

- **Nothing is dropped while a destination is down (`src/destinations/router.rs`):** Without a disk queue, a batch was dropped after `max_retries`, also with the default `on_backpressure = "block"`. Batches now wait in memory, up to `max_queue_bytes`. Then senders are slowed down until the destination is back. This also applies when it answers 401, 403 or 404, so a wrong token now holds up senders. A crash or restart still loses what waits in memory. `"drop"` and `dlq_uri` work as before.
- **Failover routes skip a destination that is down:** A route with `pool_mode = "failover"` kept sending to its first target while that was down. It now uses the next one until the first is back.

## [0.28.1] - 2026-12-28
### Security (Personal Data in Traces and Metrics)
> **Action required if you use `[pii]` and send traces or metrics:** Up to `v0.28.0`, `[pii] enabled = true` masked logs and everything in the archive, but traces and metrics went to your destinations as they came. Check what your destinations stored.

- **Traces and metrics are masked before they are sent (`src/server.rs`):** Span names, attributes, events and status messages, and metric labels, are masked for every destination and for the span metrics that Hallow makes. Fields in `[pii] skip_fields` are still sent as they are. Metrics that differ only in a value that is masked arrive with the same labels. If you need them apart, use `default_action = "sha256_hash"`.
- **Metrics made from logs are masked (`src/pipeline.rs`):** `aggregate_metric` and `window_aggregate` grouped by the value as it came if no `redact_pii` step was before them. They now group by the masked value.

### Changed (License)
- **Higher free limit (`LICENSE`):** Hallow is now free, including in production, for companies with yearly revenue of US $100M or less. The limit was US $10M. The new limit also applies to `v0.28.0`.
- **Free trial for larger companies (`LICENSE`):** Companies above US $100M can use Hallow free for 90 days, including in production, before they need a commercial license. This also applies to `v0.28.0`.

## [0.28.0] - 2026-12-28
### Changed (License)
- **New license terms (`LICENSE`):** Hallow now uses a modified Apache License 2.0. It stays free, including in production, for companies with yearly revenue of US $10M or less. Companies above that need a commercial license. Versions already published under Apache 2.0 (`v0.27.0` and earlier) stay under Apache 2.0.

### Changed (Log Folding Is Off by Default)
> **Action required if you use log folding:** Set `enabled = true` under `[logs]`. Folding was on by default, also without a `[logs]` section.

- **Every log is sent unless you turn folding on (`src/config.rs`):** Folding sends the first of similar logs and then how many there were. The logs that are folded away can differ in ids, numbers and causes, so this is now your choice.

### Security (Logs in Pipelines Without `redact_pii`)
> **Action required if you use `[pii]` with `[pipelines]`:** Up to `v0.27.0`, a log that a route took was masked only if a `redact_pii` step ran on it. Without that step it was sent as it came, also with `[pii] enabled = true`. Check what your destinations stored.

- **Every log is masked when `[pii]` is on (`src/pipeline.rs`):** A log that no step has masked is masked after its last step. `redact_pii` is now only needed to mask earlier, for example before a step that copies the text. Fields in `[pii] skip_fields` are still sent as they are. It is no longer possible to send some routes unmasked while `[pii]` is on.

### Changed (Web Console)
- **New design (`ui/`):** Every page is restyled, with light and dark themes and a phone layout. Wording is plainer, connections show each company's own logo (sources in `ui/src/logos/SOURCES.md`), and the fonts are built in, so the console makes no request to an outside server.
- **New Overview page:** Received and sent totals, what was removed, a live chart, destinations and machines.
- **Corrected savings numbers (`src/control/packs.rs`, `src/server.rs`):** "Removed before sending" now counts received minus sent events; the old number also counted folded lines and dropped traces and read too high. Pack savings now equal what each pack does to its own sample logs, and a test fails if they drift. The old pack figures were not measured.

### Performance (Archive Search)
- **Search for a word (`word` in the API and in queries, `src/word_index.rs`):** Every new log archive file has a small index of the words, trace IDs and service names in it, about 4% of the file. A search for a word, an ID or a trace reads only the few places that can have it. Older files are still searched in full.
- **Faster listing and reading from S3, GCS and Azure (`src/search.rs`):** A small archive is listed with one request, folders of a large one are listed at the same time, and connections stay open between searches. A search makes up to 128 requests at the same time (`search.max_concurrent_requests`) and keeps to `search.memory_budget`. With `search.cache_dir`, parts of the files stay on the local disk for the next search.
- **Local archives** are searched on threads of their own, without waiting for the server's other work.

### Fixed (Archive Search)
- **Folders that cannot be listed are reported:** A search returned fewer results without a word when a folder could not be read.
- **Gzip files with several parts** are searched to their end. Only the first part was read before.

### Security & Durability (Release Note for `v0.27.0` and Earlier Cold Archives)
> **Action Required for Existing Cold Archive Users:** Cold Parquet archives written by Hallow `v0.27.0` and earlier may contain **unmasked PII/raw data** even when `[pii] enabled = true` was configured, because `cold_tap` previously enqueued raw payloads before `[pii]` redaction ran. Operators who enabled `[cold_tap]` with `[pii]` on `v0.27.0` or earlier should **review or delete previously written Parquet archive files**.

### Security (Steps After `unwind`)
> **Action required if you use `unwind`:** In `v0.13.0` to `v0.27.0`, steps placed after an `unwind` step, and the routes after it, ran only on the first list item. The other items were sent without them, so fields meant to be removed and personal data meant to be masked could reach your destinations. Check what those destinations stored.

- **Every item gets the remaining steps (`src/pipeline.rs`):** Each event made by `unwind` now runs the rest of its route and the routes after it, and is kept or dropped by itself. Stateful steps such as `window_aggregate` and `correlate` now count every item. One log can become at most 4,097 logs and about 64 MB, also with several `unwind` steps. What is over the size is dropped, never sent without its steps, counted and logged (`unwind_too_large`).

### Fixed (`cold_tap` Archive Masking, Backpressure & Upload Durability — Refs #35)
- **Archive PII Masking by Default (`src/cold.rs`, `src/pii.rs`, `src/server.rs`, `src/config.rs`):** Cold archival now masks PII across logs, traces, and metrics (including `raw_otlp_*` columns) across every ingest path by default (`cold_tap.archive_raw = false`), tracking live `POST /-/reload` PII updates. Explicit opt-in `cold_tap.archive_raw = true` logs a `cold_tap_archive_raw_enabled` startup warning.
- **Backpressure, Event-Level Drop Accounting & No Double-Archiving (`src/cold.rs`, `src/server.rs`):** Added `cold_tap.on_backpressure = "block" | "drop"` (default `"block"`). `"block"` uses atomic two-phase hot+cold reservation across traces, logs, and metrics so saturated cold queues push back (`429`/`RESOURCE_EXHAUSTED`) and hot-rejected retries (including metrics) are never archived twice, while clamping single-payload byte cost to `max_queue_bytes` so an oversized valid payload is never rejected forever. `"drop"` logs rate-limited `cold_tap_events_dropped` errors and counts exact lost events in `hallow_cold_tap_dropped_events_total`.
- **Remote Upload Failure Durability (`src/cold.rs`, `src/config.rs`):** Added bounded local disk spooling (`cold_tap.spool_dir` / `cold_tap.spool_max_bytes`) that fails startup cleanly if `spool_dir` cannot be created/written, persists failed S3/GCS/Azure Parquet uploads, counts and logs unreadable spool files (`hallow_cold_tap_spool_read_errors_total` + `hallow_cold_tap_dropped_events_total`), and replays automatically on tick and restart. Documented that `"block"` mode without `spool_dir` means an S3/GCS/Azure outage pushes back on **all ingestion** until object storage recovers.

### Fixed (Masking Speed on Crafted Logs)
- **No more very slow masking (`src/pii.rs`):** A long log that repeated text such as `123-45-6789.` or `.eyJ` thousands of times could keep a CPU core busy for seconds. Each masking rule now remembers its own next match, so the time grows only with the length of the log. What gets masked is the same as before.

### Fixed (Plain-Text Logs in Pipelines)
- **Plain-text logs no longer become `{}` (`src/pipeline.rs`):** `parse_json` followed by `serialize_json` (or `parse_kv` and `serialize_kv`) replaced a log that was not JSON with an empty record. The text is now kept when no step could read any fields from it. It is not kept when it is broken JSON or XML, or when a later step removes or rewrites a field it may contain; those logs go out as before.

### Changed (Which Logs Are Folded Together)
- **Ids inside words (`src/logs.rs`):** Logs that differ only in a number or hex id inside a word, such as `/users/17` and `/users/18`, `req-7efd633da7` or `HTTP/1.1`, are now one kind. Near the start of a log each of them was a kind of its own, so such logs were not folded at all.
- **JSON logs (`src/logs.rs`):** JSON logs with a message field (`msg`, `message`, `event`, `error`, `err`, `log`, `text`, `@m` or `@mt`) are one kind when the message, the level, the outcome (`status`, `status_code`, `code`, `outcome`, `result`, `action`) and the names of the fields are the same. The other values do not matter, except `true` and `false`. Before, logs with different messages could be folded into one when the message was not among the first three fields.
- **New `hallow.template_id` values:** The ids of the kinds are different from those of older versions.

### Fixed (Folding of Long Logs)
- **The "repeated N times" record of a long log is valid again (`src/logs.rs`):** With log folding on, the sample kept for that record was cut at 2,048 bytes in the middle of its data, so destinations could refuse or misread the batch it was in. Now a long sample keeps the fields that fit and a shortened text.

### Fixed (Benchmark Reporting Corrections)
- **Clarified `v0.15.0` Mixed-Pipeline Shootout Metrics (`benchmarks/results/v0.15-aws-mixed-shootout.md`, `README.md`, `docs-site/`):** Relabeled `2.53M ev/s` (and `3.2×` vs Vector / `13.3×` vs Cribl) as **ingest speed on a 1M-event burst (~160 B avg input)** rather than sustained end-to-end throughput (`T1` was recorded before sink delivery confirmation, and Hallow's run lasted `395 ms`). Removed calculated output rates (`5.06M`, `4.95M`, `1.57M`, `371k ev/s`) that were never timed. Documented that `max_queue_bytes` was `32 MiB` per destination in Workload A (`8 MiB` was Workload B), that `src/bench.rs` did not decode `RowBinary` rows, that Hallow sent `RowBinary` while Vector/Cribl sent JSON, and that Cribl only masked `_raw`. Corrected `$/TB` to use actual measured input bytes (`162.28 MB` = `162.28 B/event` instead of `175.3 MB` outgoing HEC JSON): **`$0.20/TB`** Hallow, **`$0.63/TB`** Vector, **`$2.67/TB`** Cribl (all labeled ingest-based pending new sustained delivered benchmarks).
- **Clarified `v0.19.0` Ceiling B Test Receiver (`benchmarks/results/v0.19-scale-and-chaos-proof.md`, `docs-site/`):** Documented that the `2.23M ev/s` Ceiling B run sent ClickHouse `RowBinary` wire format to a multi-threaded C HTTP/1.1 test server (`fast_http_sink`) rather than a real ClickHouse database instance, and removed "zero mocks" from Section 1 (real ClickHouse `25.1` database verification remains in Section 3).
- **Added Sizing Calculator Warning (`docs-site/src/pages/SizingCalculatorPage.tsx`):** Added an explicit warning that current vCPU and ingest-based `$/TB` sizing estimates derive from the `v0.15.0` 1M-event ingest burst (~160 B events) and will be updated to sustained `delivered_eps` after the new multi-size benchmark suite runs.

### Fixed (Logs from Files and Kubernetes)
- **Rotated and deleted files are read to their end (`src/sources/tail.rs`):** When a log file was rotated or deleted, lines that had not been read yet were lost, also when that happened while Hallow was stopped. A renamed file could be sent twice.
- **A full queue no longer drops logs from files:** The reader now waits until there is room, and the logs stay in the file until then.
- **Very long lines:** A line of more than 1 MB stopped its file for good. It is now sent in parts.
- **Reload:** After a change to `[sources.files]`, some logs could be sent twice, and without a `checkpoint_path` all files were read again. The new settings now go on where the old ones stopped.

### Fixed (Masking in JSON Logs)
- **Values right after a JSON escape are masked (`src/pii.rs`):** In a JSON log, a card number, key or other value directly after `\n`, `\t` or an escape such as `\u003c` was not masked. An e-mail address there was masked together with the letter of the escape, which left JSON that cannot be read.
- **Names and numbers inside lists and maps (`src/pii.rs`):** In OTLP resource attributes, only the text values inside a list or map were masked. Names and numbers there are now masked too.
- **Severity text and scope of OpenTelemetry logs (`src/pii.rs`, `src/server.rs`):** The severity text, and the name, version and attributes of the scope, were not masked in logs. They are now.

### Fixed (Speed With the Default `[hot_export]`)
- **An endpoint where nothing runs no longer slows all logs down (`src/exporter.rs`):** `[hot_export]` is on by default and sends to `http://127.0.0.1:4319`. With nothing there, every log waited for its retries, also logs for your destinations. Now logs that also go to a destination do not wait for the default endpoint until something has answered there once, and a warning (`hot_export_no_answer`) says so. If you change any setting under `[hot_export]`, it works as before.

### Fixed (Archive)
- **Metrics with many points (`src/cold.rs`):** Each row of an archived metric had the whole metric with all its points, so one large message could fill the memory and stop Hallow. `raw_otlp_metric` now has the metric with the point of its row. A name, unit and description of more than 512 bytes together are only in the first row.
- **Shutdown while uploads fail:** Without `spool_dir` and with `on_backpressure = "block"`, Hallow could hang at shutdown when the storage did not answer.

### Fixed (Search on Several Machines)
- **Right averages, minimums and maximums (`src/search.rs`):** A search that is split between machines joined their numbers by the rows each one found, also those without the number. With `avg(duration_ms)` over logs and traces, the logs pulled the average up or down, and `min` and `max` could say 0. Each machine now also says how many rows had the number (`value_counts` for `stats`, `value_count` for `timechart`, only if not all had it). For the right numbers, every machine needs this version.

### Fixed (Fields of a Log)
- **Splunk, ClickHouse and webhooks now get all fields of a log:** Only time, severity, service and text were sent. The host, file, pod, trace ids, all other fields, and the count of folded logs (`hallow.dedup.count`) were lost without a warning.
  - `splunk_hec`: in `fields`, and the host also in `host`.
  - `webhook`: in a new JSON member, `attributes`.
  - `clickhouse`: in a `Map(String, String)` column. Add it to your table and set `attributes_field` to its name. Until then nothing changes, and a warning (`dest_fields_not_sent`) is logged at startup.
  - `attributes_field` changes the name for `webhook` and `clickhouse`. `attributes_field = ""` turns the fields off.
- **Fields sent to Splunk HEC input are kept:** The `fields` of an event were ignored.
- **Masking covers resource fields:** Fields that belong to the sender and not to one log (OTLP resource attributes, such as `host.name`) were not masked.
- **Splitting a large batch keeps all fields:** When a batch was too large for a destination and was cut in two, the logs lost their fields.

### Fixed (Compressed Input)
- **Gzip input with several parts:** Only the first part of a gzip body or file was read when it had several, and the rest was lost without an error. All parts are now read.

### Performance
- **About 8 times faster than `v0.27.0` on the direct log path (below):** On 2 cores of an AWS `c7a.4xlarge`, with syslog in, e-mail masking on and a webhook out, this version delivers 7.7M logs/s at 160 bytes (`v0.27.0`: 929k), 2.8M at 1 KB (360k) and 1.1M at 3 KB (140k). It uses 34 to 36 MB of memory (`v0.27.0`: 142 to 320 MB) and also sends every field of a log, which `v0.27.0` did not. Middle of 3 runs, log folding off in both.
- **Fewer, larger inserts with `wal_mode = "always"`:** Batches that always go to disk first are now collected there up to `batch_max_rows`, `batch_max_bytes` or `batch_max_wait_ms`. They were sent every 150 ms before.
- **Faster event ids for Splunk (`src/destinations/http_sinks.rs`):** `hallow_event_id` is now the id of the batch, the place in it and a check of the time, not a SHA-256 of each log. Retries and replays still give a log the same id, and what a log says cannot make two ids equal. A batch that an older version wrote to disk and this one sends gets new ids.
- **Faster logs from files and Kubernetes (`src/sources/tail.rs`):** Files now use the direct log path too, with several threads for one large file.
- **Direct log path (`src/direct_path.rs`, `src/byte_marks.rs`, `[logs] direct_path`):** Logs from syslog, OTLP and Splunk HEC are now read, masked and written in one pass when every active feature supports it. The output is byte for byte the same as before. It is on by default and used when pipelines have no `suppress`, `aggregate_metric`, `window_aggregate` or `correlate` step, and logs go to `[cold_tap]`, to `[hot_export]` or to `webhook`, `splunk_hec`, `otlp_http` or `clickhouse` (`json_each_row` or `row_binary`) destinations. Set `direct_path = false` to turn it off.
- **OTLP output of the direct path:** Logs that came as OTLP keep everything they came with, also when they are masked: numbers, lists and maps stay what they are, and a missing time or severity stays missing. A route with `match_service` now decides for each log. On the standard path the first log of a batch decides for all of them.
- **Faster archive (`src/cold.rs`):** Archive files are now made on all cores, and several are uploaded at the same time. Before, one thread did all of it and slowed down every log.
- **Small batches are sent together:** Batches of the direct path that are smaller than 64 KB, and all batches for ClickHouse, are joined up to `batch_max_rows`, `batch_max_bytes` and `batch_max_wait_ms`, also when the disk buffer empties.
- **A small `max_queue_bytes` no longer slows sending:** An open batch could fill the whole queue and then waited for `batch_max_wait_ms`. It now uses at most half of the queue.
- **Batches kept on disk by the direct path** are stored already encoded, without the address of the destination. Older versions cannot read them, so let the disk buffer empty and replay the dead letter store before going back to an older version. Do the same before you change the `kind` of a destination.
- **Faster masking (`src/pii.rs`):** All built-in detectors now look for candidates in one pass, and card numbers and e-mail addresses are checked before the regex runs. This speeds up every path, not only the direct one.
- **Faster on many cores (`src/pii.rs`, `src/pipeline.rs`):** Masking and pipelines added to shared counters for every log, so the cores waited for each other. They now count per batch.
- **Faster Splunk HEC input (`src/sources/mod.rs`):** Each event is read once instead of three times on the direct path, and text without escapes is not copied.
- **Less memory (`Cargo.toml`):** The memory allocator no longer asks Linux for huge pages. Set `MIMALLOC_ALLOW_THP=1` to get them back.
- **Faster JSON output (`src/destinations/mod.rs`, `src/destinations/http_sinks.rs`):** Ordinary text is copied in blocks instead of one character at a time when writing JSON. Output bytes are unchanged.

### Fixed (Benchmark Logs)
- **Long test logs are now normal text (`src/bench.rs`):** `hallow-benchgen` filled long logs up with one run of the same letter. Real logs do not look like that, and it makes some regex engines many times slower, so it was unfair to other tools at 512 bytes and more.

## [0.27.0] - 2026-12-26
### Added
- **Pure-Rust Kubernetes CRD Operator (`src/control/operator.rs`, `hallow operator`, `deploy/helm/hallow/crds/hallow-crds.yaml`, `templates/operator.yaml`):** Zero-new-crate controller reconciling declarative `hallow.io/v1alpha1` Custom Resources (`HallowPipeline`, `HallowSource`, `HallowDestination`) per worker group via deterministic `toml::Table` deep-merge (`Source → Pipeline → Destination` ordered by `spec.priority`), full `HallowConfig::from_toml_str` validation, idempotent SHA-256 Leader bundle promotion, isolated `Invalid`/`Disabled` group handling, and Kubernetes `/status` subresource merge-patching (`phase`, `observedGeneration`, `bundleVersion`, `bundleSha256`, `Ready` condition). Verified live on `rancher/k3s:v1.32.3-k3s1` with least-privilege ServiceAccount JWT + CA TLS (`731 ms` v1 rollout, `1,251 ms` v2 CRD mutation + live worker hot-reload).
- **Scheduled Cold-Lake Pipe Query Alerting (`src/control/cold_alerts.rs`, `src/control/fleet.rs`, `src/server.rs`):** Persistent scheduled cold-lake alert engine (`GET/POST/DELETE /api/v1/search/alerts`, `POST /api/v1/search/alerts/evaluate`, atomic `cold_alerts.json` persistence, token redaction & preservation on edit, Active-Leader-only 5s HA scheduler, cooldown suppression, live Webhook/Slack/PagerDuty Events v2 dispatch, and Prometheus `hallow_cold_alerts_*` metrics). Verified live against `rustfs/rustfs:latest` S3 Parquet (`556 ms` automatic Webhook firing with Bearer auth, manual Slack dispatch, persistence across Leader restart).
- **Embedded Web Console Scheduled Alerts UI (`ui/src/views/SearchView.tsx`):** Added **Query Explorer** | **Scheduled Alerts** accessible tab bar, 1-click **Create Alert** prefill from any Pipe Query, Webhook/Slack/PagerDuty rule editor with secret masking, live **Evaluate Now** action + status badges (`FIRING`/`OK`/`ERROR`/`PENDING`), and responsive card layout (`0` console errors, `0` overflow at `390×844`).
- **Live Verification Suite (`scripts/live_m28_operator_and_cold_alerts_e2e.sh`, `benchmarks/results/v0.27-k8s-operator-and-cold-alerts-proof.md`):** Automated real `rancher/k3s` + `rustfs/rustfs` end-to-end suite with zero mocks and zero leftover containers.

## [0.26.0] - 2026-12-25
### Added
- **Pure-Rust Kafka SASL `OAUTHBEARER` (RFC 7628) & `AWS_MSK_IAM` (`src/kafka_auth.rs`, `98.22%` cov):** Added RFC 7628 `OAUTHBEARER` (static bearer token or cached OAuth2 `client_credentials` token fetcher with 30-second early refresh skew + §3.2.2 error challenge `\x01` handling) and official AWS MSK IAM (`AWS_MSK_IAM`, protocol `2020_10_22`, pure-Rust `ring` SigV4 presigned `kafka-cluster:Connect` JSON payload wired to Hallow's `AwsCredentialProvider` Env → IRSA → ECS → IMDSv2 → STS `AssumeRole` chain) across BOTH `[sources.kafka]` and `kind = "kafka"` / `"redpanda"`, with full JSON Schema parity (`tests/schema_parity.rs`).
- **Live Zero-Downtime Rolling Upgrade Proof (`scripts/live_rolling_upgrade_e2e.sh`, `benchmarks/results/v0.26-auth-upgrade-and-windows-proof.md`):** Automated live upgrade from official SHA-256-verified `v0.25.0` → `v0.26.0` across 2 RustFS S3 HA Leaders + 2 Edge Workers under continuous sequenced load: **`4,000 / 4,000` (`100.0%`)** unique sequenced events delivered (**`0` drops**, **`0` PII leaks**), **`153 ms`** HA leader handoff (`epoch 1 → 2`, signed bundle `v1` preserved), and **`39 ms` / `26 ms`** graceful `SIGTERM` worker drains.
- **Cross-Platform Real Windows Live Binary E2E & Service Installer (`tests/windows_live_e2e.rs`, `deploy/windows/install-service.ps1`, `.github/workflows/ci.yml`):** Added live binary E2E test (spawning compiled `hallow` on GitHub Actions `windows-latest` CI, verifying `validate`, `doctor`, live binary `.evtx` tailing, HTTP NDJSON PII masking, and live `POST /api/v1/test`) plus native PowerShell `sc.exe` Windows Service installation/recovery script.
- **Embedded Web Console Hardening (`ui/`, `src/control/fleet.rs`, `src/server.rs`):**
  - Accessible collapsible mobile/narrow-viewport `<dialog>` navigation drawer (`< 900px`, scroll-snap + `IntersectionObserver` + `aria-current="page"`, verified `0` overflowing elements at `390×844` and `620×850`).
  - Persistent **Saved Lake Queries** (`GET/POST/DELETE /api/v1/search/saved` with atomic `saved_queries.json` persistence on Leader and graceful `localStorage` fallback) + **RFC 4180 CSV & JSON export** directly in Lake Search.
  - Added `OAUTHBEARER` & `AWS_MSK_IAM` conditional configuration fields to Kafka Source & Destination modals in Connections.

## [0.25.0] - 2026-12-25
### Added
- **Full Embedded Web Console Parity & Live `POST /api/v1/test` API (`ui/`, `src/pipeline_test.rs`, `src/server.rs`, `src/control/fleet.rs`):**
  - **Lake Search:** Pipe Query Language bar with starter presets, **Distributed Fan-Out** toggle (`Distributed · N workers`), accessible Interactive SVG Timechart (Stacked/Grouped, Light/Dark 8-series palette, hover & keyboard tooltips), and sticky-header Stats Aggregation Table.
  - **Fleet → OpAMP Collectors:** Dedicated accessible sub-tab polling `GET /api/v1/opamp/agents` every 5s with `instance_uid`, `service_name`/`host_name`/`os/arch`, live health/staleness indicators, `APPLIED`/`APPLYING`/`FAILED` remote config badges, capability tags, and copy-ready OTel Collector YAML setup snippet.
  - **Workbench → Pipeline Tests (`hallow test`):** Split-pane in-browser declarative `[[tests]]` suite runner backed by new `POST /api/v1/test` (and `POST /-/test`) endpoints on both Leader and Standalone nodes, displaying pass/fail cards, assertion diagnostics, matched destinations, and PII-highlighted output payloads.
  - **Connections Catalog (`31` Sources / `30` Destinations):** Added full configuration cards, `deny_unknown_fields`-exact TOML generation, and verified official vendor SVG marks for `prometheus_scrape`, `files` (CRI/Docker + `tail_workers`), `host_metrics`, `journald`, `k8s_events`, `cloudwatch_logs` (source & sink), `unix_socket`, `otlp_grpc`, `opensearch` (SigV4), `gcp_logging`, `azure_monitor`, ClickHouse `arrow_stream`, Kafka/Redpanda `SCRAM-SHA-256`/`512`, and `tls.proxy_url`.
- **High-Rate UDP `io_uring` & Multi-Worker Tokio Hardware Tuning (`src/io_uring_transport.rs`, `97.78%` cov):** Added stack-local 64-datagram `UdpMetricBatch` atomic coalescing, multi-worker `SO_REUSEPORT` + 64-datagram non-blocking `try_recv` burst draining on Tokio UDP, a `32 MiB → 16 → 8 → 4 MiB` `SO_RCVBUF` fallback ladder, and raised burst bounds (`MAX_UDP_INFLIGHT = 512`, `MAX_FIXED_BUFFERS = 2048`). Live AWS `2× c7g.2xlarge` (kernel `6.18.65`) shootout vs `v0.20.0`: `syslog_udp` `io_uring` reached **`1,107,880 ev/s`** (`+30.1%`, `-11.60 pp` drops, `-24.0%` p99, `-18.5%` sys CPU; **`1.77×`** faster / `-23.81 pp` fewer drops than Tokio), Tokio `netflow_udp` jumped **`+70.4%`** (`560,027 ev/s`), and `io_uring` `syslog_tcp` hit **`6,049,607 ev/s`** (`-57.0%` kernel sys CPU).
- **Live Real Kubernetes Cluster Helm & HA Chaos E2E Suite (`scripts/live_k8s_helm_e2e.sh`, `benchmarks/results/v0.25-k8s-and-udp-proof.md`):** Boots a real containerized `rancher/k3s:v1.32.3-k3s1` cluster with official `helm v3.17.3`, real RustFS S3 HA lease store, edge DaemonSet + 2-replica HA Leader StatefulSet + gateway Deployment, verifying live kubelet CRI pod log tailing + K8s API enrichment + `0` PII leaks (`16/16` masked), `prometheus.io/scrape` pod discovery (`7` hits, `18` scrapes), K8s cluster events via RBAC (`37/37`), and forced `kubectl delete pod --force --grace-period=0` HA Leader failover (**`1,924.3 ms`** promotion, **`2,028.3 ms`** 2/2 worker reconnect, self-healed standby).

### Fixed
- **Helm HA Leader StatefulSet Headless Service DNS (`deploy/helm/hallow/templates/leader-service.yaml`, `leader-statefulset.yaml`):** Added a companion headless Service (`clusterIP: None`, `publishNotReadyAddresses: true`) so Kubernetes CoreDNS resolves per-pod `<pod>.<leader>-headless` A records for standby `307 Temporary Redirect` targets.
- **Helm Edge DaemonSet `[arena]` & `[hot_export]` Toggles (`deploy/helm/hallow/templates/configmap.yaml`, `values.yaml`):** Added backwards-compatible `config.arena.enabled` and `config.hotExport.enabled` flags (default `true`) eliminating `hot_export_failed` warnings in edge DaemonSet deployments.
- **OTLP `LogRecord.attributes` Preservation Across `[pipelines]` & `[pii]` (`src/server.rs`):** Added zero-alloc `load_otlp_log_attrs_into_tape` inside `process_log_shard_batch` so incoming OTLP `LogRecord` attributes (`k8s.pod.name`, `k8s.namespace.name`, `k8s.event.reason`, `systemd.unit`, and typed SDK attributes) are loaded onto `EventTape`, queryable in `Hallow-QL`, PII-redacted, and preserved intact on egress.

## [0.24.0] - 2026-12-25
### Added
- **`Hallow-QL` v2 — 105 Pure-Rust Compiled Builtins & Short-Circuit Conditionals (`src/expr.rs`, `98.76%` cov):** Added short-circuiting ternary `cond ? a : b`, `if(cond, a, b)`, variadic `in(x, ...)`, eager compile-time regex validation for `regex_match`/`regex_extract`/`regex_replace`, and grew the builtin library to **105** pure-Rust functions covering strings (`slugify`, `mask_email`, `redact_digits`, `escape_html`, `pad_*`, `truncate`, `join`, ...), nested JSON/KV (`json_has`/`len`/`keys`/`type`, `kv_get`), URL/IP/CIDR/User-Agent (`url_*`, `cidr_match` IPv4/IPv6, `ua_browser`/`ua_os`/`ua_is_bot`), crypto/encoding (`sha512`, `hex_*`, `fnv1a_64`), math (`clamp`, `pow`, `sqrt`, `log10`, `mod`, `sign`), and RFC3339/epoch dates (`parse_rfc3339_ms`, `format_epoch_iso`, `date_trunc`, `epoch_*`).
- **Vector VRL & Cribl Stream JS Auto-Translation (`src/migrate.rs`, `96.70%` cov):** Automatically translates common Vector VRL statements (`downcase`, `upcase`, `trim`, `sha2`, `replace`, `ip_cidr_contains!`, `parse_json!`, `del`, `if/else`, `??`) and Cribl Stream JS expressions (`C.Text.*`, `C.Crypto.*`, `C.Encode.*`, `C.Net.cidrMatch`, chained `.toLowerCase()`/`.includes()`/`.startsWith()`/`.endsWith()`, `===`/`!==`, ternary `? :`) directly into compile-verified `Hallow-QL` v2 pipeline steps.
- **Pipe Query Language & Distributed Leader-to-Workers Cold Lake Search (`src/search.rs`, `src/control/fleet.rs`, `hallow search --query`):** Added quote-aware Pipe Query Language (`| stats count(), sum(), avg(), min(), max(), p50(), p95(), p99() by ... | timechart span=... | sort | limit`) with bounded deterministic reservoir sampling (`4,096` samples/group), plus Leader-to-Workers distributed Parquet file shard fan-out (`distributed: true`) with automatic local shard failover on worker error (verified live across 1 Leader + 2 Edge Workers against real RustFS S3: `distributed=true`, `workers_queried=2`, `40/40` rows).
- **AWS CloudWatch Logs (Source & Sink), GCP Cloud Logging, Azure Monitor & Unix Domain Socket (`src/sources/cloud_logs.rs`, `src/destinations/http_sinks.rs`):** Added `[sources.cloudwatch_logs]` (`FilterLogEvents` `SigV4` + Cloud IAM chain + `nextToken` pagination + atomic checkpoint), `kind = "cloudwatch_logs"` (`PutLogEvents` ascending ms sort + `SigV4`), `kind = "gcp_logging"` (`entries:write` + automatic GCP Metadata Bearer token), `kind = "azure_monitor"` (DCR Logs Ingestion + automatic Azure IMDS Bearer token), and cross-platform `[sources.unix_socket]` (`SOCK_STREAM` & `SOCK_DGRAM`). Verified live against real AWS CloudWatch Logs (`us-east-2`: `15/15` `PutLogEvents` → `15/15` `FilterLogEvents`, `0` PII leaks, `0` leftovers) and live `AF_UNIX` sockets (`benchmarks/results/v0.24-hallowql-v2-dist-search-cloud-logs-proof.md`).

## [0.23.0] - 2026-12-25
### Added
- **Ultra-Low-RAM Edge Profile (`hallow run --profile edge`, `[arena] enabled = false`):** Skips fixed trace-arena slab allocation and dedicated OS trace shard threads (passing any raw OTLP traces straight through), caps Tokio runtime workers to 2, allocates minimal standby tables in `CardinalityFirewall` and lazy `DrainLogFolder` slabs, and cuts steady DaemonSet RSS by **`4×`** (`149 MiB` → **`26.7–37.1 MiB`** under full CRI+PII storm, `14.0 MiB` steady idle).
- **Zero-Alloc Borrowed CRI Fast Path & Zero-Sleep Streaming File Tailer (`src/sources/edge.rs`, `src/sources/streaming.rs`):** Added `CriPartialAssembler::push_line_ref` (zero heap allocations for complete `F` CRI lines + inline branchless RFC3339 timestamp prefix cache), reusable 512 KiB read buffers, SIMD `memchr_iter` newline scanning, immediate zero-sleep catchup draining with batched checkpoints, per-`batch_max_lines` streaming OTLP dispatch, and concurrent multi-file `tail_workers` (`0..=16`).
- **Pure-Rust Cached Cloud IAM Credential Chain (`src/cloud_auth.rs`, `97.17%` cov):** Zero-C-dep async credential chain wired across AWS sinks/sources/secrets: AWS Env → EKS IRSA (`AWS_WEB_IDENTITY_TOKEN_FILE` + STS `AssumeRoleWithWebIdentity`) → ECS Task Role (`AWS_CONTAINER_CREDENTIALS_*`) → EC2 IMDSv2 (`PUT /latest/api/token`) → optional STS `SigV4` `AssumeRole`, plus cached GCP Metadata (`Metadata-Flavor: Google`) and Azure Managed Identity IMDS (`Metadata: true`) OAuth2 tokens.
- **Native Kafka SASL `SCRAM-SHA-256` & `SCRAM-SHA-512` (`src/kafka_auth.rs`, `98.85%` cov):** RFC 5802 / RFC 7677 SCRAM client (`ring` PBKDF2/HMAC/CSPRNG, constant-time `ServerSignature` verification, RFC 7677 vector verified) integrated into BOTH `[sources.kafka]` and `kind = "kafka"` (`sasl_mechanism = "PLAIN" | "SCRAM-SHA-256" | "SCRAM-SHA-512"`), verified live end-to-end against real Redpanda `v24.3.7` with `enable_sasl=true` (`SCRAM-SHA-256` produce + `SCRAM-SHA-512` consume, `30/30` records, `0` PII leaks).
- **Corporate HTTP / HTTPS Forward Proxy (`src/tls.rs`, `97.99%` cov):** Automatic `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` resolution plus explicit `tls.proxy_url` (`"none"` to bypass), supporting `Proxy-Authorization: Basic`, RFC 9110 absolute-URI HTTP forwarding, and `HTTP CONNECT` end-to-end TLS/mTLS tunneling (HTTP/1.1 & HTTP/2).
- **Live AWS EC2 4-Agent Edge Re-Shootout (`benchmarks/aws/run_v023_edge_ram_shootout.sh`, `benchmarks/results/v0.23-edge-profile-and-enterprise-auth.md`):** On `2× c7g.2xlarge` (AL2023 Graviton3): at tight `MemoryMax=128M` CRI+PII, **Vector `v0.64.0` OOM-killed** while Hallow `--profile edge` hit **`761,937 ev/s`** (`0.280 s` CPU, `35.0 MiB` VmRSS, `29.4 MiB` cgroup peak — beating Fluent Bit `v3.2.10` on speed `12.6×`, CPU `13.3×`, VmRSS, AND cgroup peak!). At `MemoryMax=512M`, Hallow hit **`907,624 ev/s`** (`26.7 MiB` cgroup peak) — **`15.10×` faster** than Fluent Bit, **`10.52×` faster / `8.54×` less RAM** than Vector, and **`14.45×` faster / `5.96×` less RAM** than OTel Collector. On Prom 2k + `/proc` host metrics (`MemoryMax=128M`), Hallow used **`0.028 s` CPU** (`24.6 MiB` cgroup peak) — **`11.85×` less CPU / `3.02×` less RAM** than Vector and **`10.61×` less CPU / `6.05×` less RAM** than OTel Collector.

## [0.22.0] - 2026-12-25
### Added
- **Routable `kind = "otlp_grpc"`, Dedicated `kind = "opensearch"` (AWS SigV4) & ClickHouse `format = "arrow_stream"` (`src/destinations/`):**
  - `DestinationKind::OtlpGrpc`: pure-Rust HTTP/2 (`h2c` + TLS ALPN `h2`) gRPC destination with 5-byte length-prefixed framing, optional gzip (`grpc-encoding: gzip`), `grpc-status` header/trailer retry classification, supporting traces, logs, and metrics (verified live against Jaeger `2.4.0`: `12/12` traces).
  - `DestinationKind::Opensearch`: dedicated `_bulk` NDJSON destination with dynamic index interpolation and pure-Rust AWS SigV4 signing supporting both AWS OpenSearch Service (`es`) and OpenSearch Serverless (`aoss`) plus STS session tokens (verified live against OpenSearch `2.18.0`: `40/40` docs, `0` PII leaks).
  - ClickHouse `format = "arrow_stream"`: Apache Arrow IPC Stream (`arrow-ipc` `StreamWriter`) encoding into `INSERT INTO <table> FORMAT ArrowStream` matching Hallow's 5-column canonical schema (verified live against ClickHouse `25.1`: `40/40` SQL rows, `0` PII leaks).
- **Tri-Signal Cold Lake Metrics Zstd Parquet (`src/cold.rs`, `src/search.rs`, `ui/src/views/SearchView.tsx`):** Added `MetricArrowBatcher` (`metrics/year=YYYY/month=MM/day=DD/hour=HH/*.parquet`) archiving 100% of raw OTLP metrics (Gauge, Sum, Histogram, ExponentialHistogram, Summary) alongside traces and logs, plus `hallow search --signal metrics --group-by metric`, `POST /api/v1/search` metrics support, and `hallow_cold_tap_metrics_written_total` Prometheus metrics (verified live on RustFS S3: `25/25` rows).
- **OpenTelemetry OpAMP HTTP Server Bridge (`src/control/opamp.rs`, `src/control/fleet.rs`):** Pure-Rust `#![forbid(unsafe_code)]` wire-verified `opamp.proto` server mounted at `POST /v1/opamp` on `hallow leader` with SHA-256 `RemoteConfig` pushes, idempotent `APPLIED` tracking, bounded agent registry, `GET /api/v1/opamp/agents`, and `hallow_opamp_*` Prometheus metrics (`99.67%` line coverage).
- **Live AWS EC2 4-Agent Edge Shootout (`benchmarks/aws/run_v022_edge_shootout.sh`, `benchmarks/results/v0.22-edge-shootout-and-trisignal-proof.md`):** Head-to-head on `2× c7g.2xlarge` (AL2023 kernel `6.18.65`, `MemoryMax=512M`/`256M`): on `250k`-line CRI pod logs + email/card PII redaction (`0` leaks, `0` OOMs), Hallow `v0.22.0` achieved **540,735 ev/s** (`0.323 s` CPU) — **`9.12×` faster / `11.58×` less CPU** than Fluent Bit `v3.2.10`, **`8.67×` faster / `12.66×` less CPU** than OTel Collector `v0.167.0`, and **`6.14×` faster / `24.97×` less CPU / `2.08×` less RAM** than Vector `v0.64.0`. On 2,000-series Prometheus pull + `/proc` host metrics (`MemoryMax=256M`), Hallow used **`0.045 s` CPU** (`76.4 MiB` RSS) — **`7.11×` less CPU** than Vector and **`6.81×` less CPU / `2.78×` less RAM** than OTel Collector (while Fluent Bit `v3.2.10` crashed with `SIGSEGV`).

## [0.21.0] - 2026-12-25
### Added
- **Cold Lake Search-in-Place (`src/search.rs`, `hallow search`, `POST /api/v1/search`, Embedded Web Console Lake Search view):** Pure-Rust `#![forbid(unsafe_code)]` search engine querying Zstd Parquet and `.ndjson`/`.gz`/`.zst` cold archives directly on `file://`, `s3://`, `gs://`, and `az://` with Hive UTC partition pruning (`from_ns`/`to_ns`), service globs, case-insensitive `trace_id` prefixes, `min_severity`, linear-time `body_regex`, deterministic `offset`/`limit` pagination, bounded streaming `group_by` aggregations (`service`, `severity`, `hour`, `span_name`, `status`), Prometheus `hallow_search_*_total` metrics, and an interactive **Lake Search** view in the embedded SolidJS console.
- **Declarative Pipeline Unit Testing CLI (`src/pipeline_test.rs`, `hallow test`):** Parity with `vector test` — runs TOML `[[tests]]` suites through Hallow's real compiled `PiiFirewall`, `LookupRegistry`, `PipelineEngine`, and destination route matcher, asserting dropped status, service, severity bounds, body regex/substrings, extracted fields, absent fields, PII redaction counts, route output tags, and matched destination targets (non-zero exit on failure for CI pipelines).
- **Cribl Stream YAML Config Migration (`src/migrate.rs`, `hallow migrate --from cribl`):** Translates Cribl Stream `pipeline.yml` and combined bundles (`inputs`, `pipelines` with `serde`/`parser`/`drop`/`mask`/`eval`/`regex_extract`/`rename`/`sampling`/`suppress`/`auto_timestamp`, `routes`, and `outputs` including `pqEnabled` -> persistent WAL) directly into strictly validated `hallow.toml`.
- **Compiled OTLP Metric Pipeline Transforms & Downsampling (`src/metric_transforms.rs`, `[metric_transforms]`):** Zero-alloc passthrough when untouched, plus ordered `drop_metric`, `keep_metric`, `rename_metric` (capture substitution), `relabel_add`, `relabel_drop`, `relabel_replace`, and bounded-memory tumbling-window `downsample` (`avg`/`min`/`max`/`sum`/`last`) across all 5 OTLP Metric types with live hot-reload and `hallow_metric_transforms_*_total` Prometheus metrics (`98.13%` line coverage).
- **Live Multi-Container M22 E2E Proof (`scripts/live_m22_search_test_metrics_e2e.sh`, `benchmarks/results/v0.21-search-test-cribl-metrics-proof.md`):** Verified live against real RustFS S3 (Zstd Parquet search CLI + HTTP API `150/150` logs & `15/15` traces), real Cribl Stream YAML migration → `hallow validate` → `hallow test` (PASS + non-zero FAIL), and real VictoriaMetrics `v1.110.0` PromQL (`drop_metric`, `rename_metric`, `relabel_add`/`drop`/`replace`, and exact `25.0` `downsample` average).

## [0.20.0] - 2026-12-25
### Added
- **Pure-Rust Prometheus Pull Scraper & Kubernetes Pod Discovery (`src/sources/prometheus_scrape.rs`, `[sources.prometheus_scrape]`):** Native Prometheus 0.0.4 + OpenMetrics 1.0 text exposition parser and periodic HTTP/HTTPS pull scraper supporting static target lists, live `K8sPodIndex` annotation discovery (`prometheus.io/scrape`, `prometheus.io/port`, `prometheus.io/path`, `prometheus.io/scheme`), gzip responses, Bearer/Basic auth, `keep_metrics`/`drop_metrics` regexes, `drop_labels`, and direct OTLP metric encoding (verified live against VictoriaMetrics `v1.110.0`: `4,926` scraped samples → `838` VM + `162` Hallow series).
- **Native Edge Agent Collectors (`src/sources/edge.rs`, `src/sources/streaming.rs`):**
  - **OS Host Metrics (`[sources.host_metrics]`):** Native Linux `/proc/{stat,meminfo,loadavg,diskstats,net/dev,uptime}` collector with `host_root` container mount support (plus macOS/cross-platform fallback), verified live on AL2023 (`379` datapoints) and VictoriaMetrics PromQL.
  - **Linux `systemd-journald` (`[sources.journald]`):** Streaming `journalctl --follow --output=json` collector handling string and byte-array `MESSAGE` fields, unit/priority filtering, and atomic cursor checkpointing (verified live on AL2023: `30` records, `3` cursor saves).
  - **Kubernetes Events (`[sources.k8s_events]`):** Live `/api/v1/events` collector with bounded FIFO `resourceVersion`/`uid:count` deduplication (verified live into ClickHouse `25.1` `RowBinary`).
  - **CRI & Docker Container Log Unwrapping (`[sources.files]`):** Recursive `**` globbing (`/var/log/pods/**/*.log`), CRI partial-line (`P`/`F`) reassembly with `cri_max_partial_bytes` cap, Docker JSON log unwrapping, and automatic K8s `namespace`/`pod`/`uid`/`container` path metadata extraction.
- **Lock-Free Per-Core Multi-Ring `io_uring` Transport (`src/io_uring_transport.rs`, `src/sources/syslog.rs`, `src/sources/wire_protocols.rs`):** Added `ring_workers` (`0` = auto CPU count), `udp_inflight` (`1..=256`), `pin_ring_cores`, and lock-free `spawn_udp_per_worker_ingress` with pinned per-core `SO_REUSEPORT` `tokio-uring` threads and zero cross-core mutexes, plus O(N) zero-copy framing in `SyslogStreamFramer` and `StatsD` TCP.
- **Live AWS EC2 Multi-Ring `io_uring` & Real Linux Edge Proof (`benchmarks/aws/run_v020_multiring_iouring_and_edge.sh`, `benchmarks/results/v0.20-edge-agent-and-multiring-iouring.md`):** Measured on `2× c7g.2xlarge` (kernel `6.18.65`): lock-free 8-ring `io_uring` beats Tokio by **`2.68×`** on `netflow_udp` (`879k ev/s`, `-25.45 pp` drops, `-37%` p99) and **`1.22×`** on `syslog_udp` (`852k ev/s`, `-6.88 pp` drops), while improving `io_uring` TCP by **`7.1×–10.2×`** vs `v0.19.0` (`5.38M` Syslog TCP / `10.80M` StatsD TCP with `-1.9%` total CPU).
- **DaemonSet Edge Helm & Schema Parity (`deploy/helm/hallow/`, `docs/schema/hallow-config.schema.json`, `deploy/grafana/hallow-overview-dashboard.json`):** Added `events` ClusterRole RBAC, `mountHostFs`/`mountJournald` DaemonSet volume mounts, full Draft 2020-12 JSON Schema parity across all 23 `[sources.*]` connectors, and Grafana Edge + Multi-Ring `io_uring` panels.

## [0.19.0] - 2026-12-25
### Added
- **50 Gbps AWS EC2 Hardware Ceiling Proof (`benchmarks/aws/run_v019_scale_ceiling.sh`, `benchmarks/results/v0.19-scale-and-chaos-proof.md`):** Measured on `2× c7gn.4xlarge` (16 vCPU Graviton3E, 50 Gbps ENA, Cluster Placement Group): **14.97M spans/s** (`46.83 Gbps`, 93.7% of NIC) OTLP HTTP/1.1 at **$0.047/TB** (`100.00%` error & slow recall), **14.73M spans/s** (`46.13 Gbps`) OTLP gRPC at **$0.048/TB**, **5M** Syslog+PII → ClickHouse `RowBinary` (`4.43M ev/s` ingress, `2.23M ev/s` e2e, `15M` redactions, `0` leaks), and **5.01M ev/s** simultaneous 4-signal saturation (`13.91 Gbps`, `$0.159/TB`, `0` drops/OOMs).
- **Linux `io_uring` vs `tokio` Kernel Shootout (`benchmarks/aws/run_v019_io_uring_shootout.sh`):** Measured head-to-head on `2× c7g.2xlarge` (kernel `6.18.65`, `LimitMEMLOCK=infinity`) across Syslog TCP/UDP, StatsD TCP, and NetFlow UDP. Verified **100%** registered fixed-buffer reuse and up to **`-63.6%`** kernel `sys` CPU reduction (`-27.8 MiB` RSS on Syslog TCP), while honestly documenting that multi-core `tokio` remains faster for throughput (`7.72M–15.38M ev/s`) until multi-ring `SO_REUSEPORT` `io_uring` lands in `v0.20+`.
- **6-Node AWS EC2 + S3 HA Failover & `SIGKILL` Chaos Soak (`benchmarks/aws/run_v019_ha_chaos_soak.sh`):** Proved live across `2× c7g.large` HA Leaders + `3× c7g.xlarge` Workers + `1× c7g.2xlarge` ClickHouse `25.1` (`24 vCPUs`): **`3,400 ms`** Active Leader `SIGKILL` failover (`3/3` workers followed, standby rejoin `epoch=2`), **`1,085 ms`** Canary (`34%`) → 1-click Rollback, exact **`3,355,446 B`** `fsync` DiskWal recovery across `worker-2` `SIGKILL` during a live ClickHouse outage + **`4,171 ms`** full FIFO auto-drain, **`2,695,100 / 2,695,100`** (`100.0000%`) ClickHouse `uniqExact(seq)` delivery (`0` PII leaks, `0` OOMs, flat RSS), and **`2,691,600`-row** real AWS S3 Zstd Parquet → ClickHouse `hallow replay` (`0` failures).
- **Replay CLI `--username` Flag (`src/lib.rs`):** Added `--username` to `hallow replay` for authenticated ClickHouse, Elasticsearch, Loki, and Basic-auth replay targets.
### Fixed
- **ClickHouse Header Authentication Default (`src/destinations/http_sinks.rs`):** Automatically sends `x-clickhouse-user: default` alongside `x-clickhouse-key` when a password or token is configured without an explicit `username`, resolving HTTP `403` rejections from password-protected ClickHouse `25.1` servers.
- **Replay `body_regex` Whitespace Preservation (`src/replay.rs`):** Removed `.trim()` on `ReplayRequest::body_regex` so intentional leading/trailing space anchors (e.g. `' seq=([1-9]|1[0-5]) '`) are preserved verbatim during cold-to-hot replay filtering.
- **OCI Helm Chart Release Publishing (`.github/workflows/release.yml`, `deploy/helm/hallow/Chart.yaml`):** Replaced non-standard top-level `license:` with OCI `annotations` (`org.opencontainers.image.source` & `org.opencontainers.image.licenses`), pinned Helm `v3.17.3` (avoiding Helm `v4.3.3` two-step digest-tag GHCR race), and added transient retry logic on `helm push`.

## [0.18.0] - 2026-12-25
### Added
- **Supply-Chain Signing, OS Packaging & OCI Helm Charts (`.github/workflows/release.yml`, `deploy/`):** Keyless Cosign signing for multi-arch GHCR Distroless images and all release archives/packages (`.sigstore.json`), GitHub SLSA Build Provenance attestations (`actions/attest-build-provenance`), CycloneDX SBOM (`hallow-v*.cdx.json`), native `.deb` & `.rpm` Linux packages (`deploy/nfpm.yaml`) with hardened `systemd` unit (`deploy/systemd/hallow.service`), OCI Helm chart publishing (`oci://ghcr.io/surya-koritala/charts/hallow`), SHA-256-stamped Homebrew formula (`deploy/homebrew/hallow.rb`), and CI `cargo package --locked` verification.
- **Draft 2020-12 Config JSON Schema & Parity Tests (`docs/schema/hallow-config.schema.json`, `tests/schema_parity.rs`):** Full IDE autocompletion/validation schema covering all 17 `HallowConfig` sections, 19 sources, 23 destination kinds, and 38 transform steps with automated CI parity tests against `deploy/hallow.example.toml` and all 8 built-in Solution Packs.
- **Pure-Rust Config Migration CLI (`src/migrate.rs`, `hallow migrate`):** Converts Vector TOML (including automatic `buffer.type = "disk"` → persistent FIFO WAL), OpenTelemetry Collector YAML (`receivers`/`processors`/`exporters`), and Fluent Bit INI (`[INPUT]`/`[FILTER]`/`[OUTPUT]`) directly into strictly validated `hallow.toml`, plus documented `v0.x` evolution rules in `docs/COMPATIBILITY_POLICY.md`.
- **GitHub Pages Documentation & Migration Site (`docs-site/`, `.github/workflows/docs.yml`):** Editorial static site deployed to `https://surya-koritala.github.io/Hallow/` featuring tabbed multi-OS installation, Cribl Stream & Vector migration guides, an interactive container memory & sizing calculator backed by Hallow's empirical `512 MiB` cgroup rule, CLI/schema reference, `Cmd+K` instant offline search, Light/Dark modes, and the complete verified Proof & Security Ledger.

## [0.17.0] - 2026-12-25
### Added
- **Real-Vendor Sources & Wire Protocol Live E2E (`scripts/live_sources_e2e.sh`):** Live Docker proof across real Elastic Filebeat 8.17 (`Lumberjack v2` zlib → ClickHouse 25.1 `RowBinary` with 0 PII leaks), Fluent Bit 3.2 (`MessagePack Forward` + ACK → OpenSearch 2.18 `_bulk`), OpenTelemetry Collector 0.120 (`OTLP gRPC` + `HTTP Protobuf` + `HTTP JSON`) & Prometheus 3.2 (`Snappy Remote Write`) → Jaeger 2.4 + Grafana Loki 3.3 + VictoriaMetrics 1.110, Redpanda 24.3 + Schema Registry (binary Apache Avro + Snappy `RecordBatch v2` → Kafka Zstd sink), and NATS JetStream 2.11 round-trip.
- **Live Resilience, `SIGKILL` Zero-Loss WAL & Auth E2E (`scripts/live_resilience_and_auth_e2e.sh`):** Real ClickHouse 25.1 `RowBinary` & `JSONEachRow`, `100,000`-event live vendor outage + hard `kill -9` (`SIGKILL`) persistent FIFO disk buffer SQL reconciliation (`100,000/100,000` distinct rows), Redis 7 `enrich_redis` + live outage circuit breaker, 2-node RustFS S3 HA Leader `307` redirect & `SIGKILL` failover, real Dex OIDC `jwks_url` + RSA-SHA256 signed SAML 2.0 XML-DSig & hash-chained audit verification, plus DuckDB S3 Parquet SQL & `hallow replay`.
- **Real Live AWS Cloud Services E2E (`benchmarks/aws/run_live_aws_services_e2e.sh`):** Live AWS (`us-east-2`) proof of AWS Kinesis Data Streams (`PutRecords` → `GetRecords` `500/500`), AWS S3 native `If-Match` HA Leader `SIGKILL` failover (`3,057 ms`) + Cold Zstd Parquet + `hallow replay` (`1,000/1,000`), and live AWS Secrets Manager (`aws-sm://`) + AWS KMS (`aws-kms://`) resolution with zero plaintext leaks and verified zero-leftover cleanup.
- **Permanent GitHub Actions `live-container-e2e` CI Gate (`scripts/ci_live_container_e2e.sh`, `.github/workflows/ci.yml`):** Every PR now runs real ClickHouse 25.1 (`RowBinary` + `SIGKILL` WAL zero-loss test), Grafana Loki 3.3, Redis 7, and RustFS S3 (Parquet replay + 2-node HA failover) containers before merge.
### Fixed
- **Kafka `RecordBatch v2` Snappy Decompression (`src/sources/streaming.rs`):** Added codec `2` (`decompress_kafka_snappy`) supporting both raw Snappy blocks (`rpk`/`franz-go`/`librdkafka`) and Xerial `\x82SNAPPY\x00` chunk framing (`kafka-clients`).
- **AWS Kinesis `x-amz-target` & STS Credentials (`src/sources/cloud_streams.rs`, `src/destinations/http_sinks.rs`):** Fixed target prefix from `AmazonKinesis_20131202.*` to real AWS `Kinesis_20131202.*` and added `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/`AWS_SESSION_TOKEN`/`AWS_REGION` fallback for Kinesis destinations.
- **Live Destination Secret URI Resolution & AWS SigV4 (`src/destinations/router.rs`, `src/control/auth.rs`):** Wired `SecretsResolver` (`aws-sm://`, `aws-kms://`, `vault://`, `k8s-secret://`, `file://`, `env://`) into `DestRuntime` via cached `OnceCell`, added `AWS_REGION`/`AWS_DEFAULT_REGION` fallback, and signed `x-amz-security-token` in canonical AWS SigV4 headers.
- **OIDC `jwks_url` Startup/Periodic Refresh & SAML+OIDC Coexistence (`src/control/fleet.rs`, `src/control/auth.rs`):** Eagerly fetches & refreshes `jwks_url` in `start_leader()`, and reads literal `"role"`/`"groups"` on SAML-minted session JWTs even when OIDC uses custom claim names.
- **Async Enrichment Clock Domain Alignment (`src/server.rs`):** Aligned `process_log_shard_batch` pipeline clock to Unix epoch milliseconds matching `src/async_enrich.rs` TTL expiry & circuit-breaker cooldown recovery.

## [0.16.0] - 2026-12-25
### Added
- **Per-Destination Persistent FIFO Disk Buffers & Circuit Breakers (`src/wal.rs`, `src/destinations/`):** Upgraded `DiskWal` with `peek_oldest_segment`, delivery-confirmed `ack_segment`, `seal_if_nonempty`, and optional `wal_sync_mode = "fsync"`, wired directly into `DestinationRouter` (`wal_max_bytes` up to `64 GiB`, `wal_segment_bytes`, token-bucket `wal_drain_max_bps`, lock-free `Closed`/`Open`/`HalfOpen` circuit breaker, automatic startup recovery + FIFO background drain across vendor outages and `SIGKILL` crashes, plus `hallow_dest_disk_buffer_*` & `hallow_dest_circuit_open` metrics and Grafana panels).
- **Active-Standby HA Control Plane Leader (`src/control/ha.rs`, `src/control/fleet.rs`, Helm):** Zero-new-dependency object-store atomic CAS leader election (`s3://`, `gs://`, `az://`, `file://`), remote group/bundle state replication, `GET /api/v1/ha/status`, standby `307 Temporary Redirect` / `503` write fencing, multi-leader worker failover (`leader_urls`), CLI `--ha-store-uri`/`--ha-node-id`/`--ha-advertise-url`, and multi-replica HA Helm Leader StatefulSet (`< 5s` failover verified live).
- **Live Linux `--features io-uring` Source Wiring & `hallow doctor` CLI (`src/io_uring_transport.rs`, `src/sources/syslog.rs`, `src/sources/wire_protocols.rs`, `src/doctor.rs`):** Wired `[io_uring]` directly into live Syslog UDP/TCP, StatsD UDP/TCP, and NetFlow UDP listeners with Prometheus transport metrics (`hallow_transport_backend`, `hallow_transport_*_total`), and added `hallow doctor [-c ...] [--json]` preflight checks for cgroup memory sizing, storage writability/`tmpfs` hazards, `RLIMIT_MEMLOCK`/`RLIMIT_NOFILE`, TLS cert readability, and secret references.
- **Native Pure-Rust Binary Windows `.evtx` Tailer & Windows x86_64 Release Target (`src/sources/evtx.rs`, `.github/workflows/`):** `#![forbid(unsafe_code)]` binary `ElfFile`/`ElfChnk` + BinXML template/substitution decoder and checkpointed `.evtx` directory/file tailer, native `windows-latest` CI verification job, and `hallow-windows-amd64.zip` release artifacts.
### Fixed
- **Dependabot Rust Toolchain Pin (`.github/dependabot.yml`):** Added explicit `ignore` for `dtolnay/rust-toolchain` so Dependabot updates GitHub Actions cleanly without proposing nonexistent Rust toolchain tags, and updated CI/Release workflow actions to current versions.

## [0.15.0] - 2026-12-25
### Added
- **16-Target Untrusted Parser ASan `libFuzzer` Suite (`160,000,000` Runs, `0` Crashes):** Added 13 new fuzz targets in `fuzz/fuzz_targets/` (`fuzz_syslog_parser`, `fuzz_http_intake_decoders`, `fuzz_splunk_s2s_decoder`, `fuzz_fluent_msgpack`, `fuzz_netflow_ipfix`, `fuzz_prom_rw_snappy`, `fuzz_beats_lumberjack`, `fuzz_event_tape_parsers`, `fuzz_kafka_record_batch`, `fuzz_otlp_json_and_avro`, `fuzz_snmp_and_wef`, `fuzz_pii_and_expr`, `fuzz_auth_jwt_saml`) for 16 total targets verified across 10M runs each on Linux ARM64.
- **Zero-Allocation Hot-Path Counting Allocator Suite (`tests/zero_alloc_hot_path.rs`):** Proves `0` steady-state heap allocations (`0 B`) across `EventTape` parsers/serializers, `PiiFirewall` (clean, Mask, NIST FF1), `DrainLogFolder`, `CardinalityFirewall`, `K8sPodIndex` (`ip`, `pod`, `ns/pod`, `enrich_k8s`), and full compiled `PipelineEngine` + `Hallow-QL`.
- **Opt-In Linux `--features io-uring` Registered-Buffer Transport (`src/io_uring_transport.rs`):** Safe `#![forbid(unsafe_code)]` Linux `tokio-uring` UDP/TCP transport using `IORING_REGISTER_BUFFERS` (`FixedBufRegistry`) with automatic `RLIMIT_MEMLOCK` fallback and byte-for-byte differential verification against Tokio (`hallow version` now reports `crypto` and `transport`).
- **Production Helm Umbrella Stack & Grafana Overview Dashboard:** Upgraded `deploy/helm/hallow/` with `leader-statefulset.yaml` + PVC, `leader-service.yaml`, `leader-configmap.yaml`, `worker-daemonset.yaml`, `rbac.yaml` (`enrich_k8s` ClusterRole), `hpa.yaml` (`autoscaling/v2`), `servicemonitor.yaml`, and import-ready 46-metric `deploy/grafana/hallow-overview-dashboard.json`.
- **AWS EC2 Mixed-Pipeline Shootout & 1-Hour Flat-RSS Soak (`benchmarks/results/v0.15-aws-mixed-shootout.md`):** Reproducible `2x c7g.2xlarge` shootout vs Vector `v0.64.0` (`3.2×` faster, `3.0×` less CPU, `$0.18/TB` vs `$0.59/TB`) and Cribl Stream `v4.21.2` (`13.3×` faster, `23.6×` less CPU, `10.9×` less RAM), plus a 3,609s sustained mixed-signal soak processing `491.0M` events inside `512 MiB` RAM with `0` OOMs and `+0.68 MiB/hr` RSS drift.
### Fixed
- **WEF XML UTF-8 boundary panic** in `parse_rfc3339_utc_ns` (`src/sources/extra_protocols.rs`) when multi-byte UTF-8 appears at byte 18.
- **Kafka RecordBatch v2 `i64::MAX` overflow & EOF DoS loops** in `src/sources/streaming.rs` on hostile/truncated wire responses.
- **Fluentd MessagePack exponential nested-map-key JSON OOM** in `src/sources/wire_protocols.rs` (fixed with non-recursive compound map key rendering, `256 KiB` JSON output cap, and `16,384` node decode budget).
- **Zero-alloc `K8sPodIndex::lookup_by_ns_pod` & `enrich_event`** in `src/k8s_enrich.rs` (eliminated temporary tuple `String` and `K8sPodRecord` clones on the hot path).

## [0.14.0] - 2026-12-24
### Added
- **Pure-Rust SAML 2.0 SSO & mTLS X.509 Client-Certificate RBAC:** Native Service Provider metadata (`GET /api/v1/auth/saml/metadata`), Deflate-compressed `HTTP-Redirect` login (`GET /api/v1/auth/saml/login`), and RSA-SHA256 XML-DSig ACS verification (`POST /api/v1/auth/saml/acs`) minting group-mapped RBAC session JWTs; plus native inbound HTTPS/mTLS on `hallow leader` (`server_tls`) with pure-Rust ASN.1 DER extraction of client certificate `CN`, `OU`, and `SPIFFE` SAN URIs (`[[auth.mtls_rules]]`).
- **Kubernetes Secrets & AWS KMS Resolvers:** Extended `SecretsResolver` with `k8s-secret://namespace/name/key` (projected volume mount fast-path + live Kubernetes API Base64 decode) and `aws-kms://[key_id#]ciphertext_b64` (pure-Rust AWS SigV4 `TrentService.Decrypt`), automatically scrubbed by `SecretRedactor`.
- **10 Turnkey SaaS Collector Presets & Live Dry-Run API (`POST /api/v1/collectors/test`):** Added `wiz`, `workday`, and `cloudflare` presets alongside `okta_system_log`, `crowdstrike_falcon`, `m365_entra`, `github_audit`, `palo_alto`, `salesforce`, and `generic_rest`, plus bounded 1-page live dry-run preview (`dry_run_collector`) in both standalone and leader modes.
- **Non-Blocking Async Redis (`RESP2`/`RESP3`) & HTTP JSON Enrichment:** Added `[[lookups.redis]]`, `[[lookups.http]]`, and pipeline steps `enrich_redis` / `enrich_http` backed by a bounded LRU TTL cache, negative caching, circuit breaker, background prefetch pool, and Prometheus `hallow_async_enrich_*` counters.
- **Optional FIPS 140-3 TLS Crypto Profile (`--features fips`):** Switches `rustls` from default pure-Rust `ring` to FIPS 140-3 validated `aws-lc-rs` (`hallow version` & `/api/v1/whoami` report active `crypto_provider`).
- **Embedded Web Console (`v0.14.0`):** 9 turnkey SaaS Collector Wizard cards with brand SVG marks and interactive **Test Collector** live dry-run preview, `enrich_redis`/`enrich_http` stages in the Visual Pipeline Builder, and SAML 2.0 / mTLS / OIDC / crypto provider visibility in Audit & Access.

## [0.13.0] - 2026-12-24
### Added
- **Compiled `Hallow-QL` Expression VM (`eval`) & Bounded JSON Array `unwind`:** Panic-free recursive-descent compiler with 25+ builtins (`lower`, `upper`, `trim`, `substr`, `replace`, linear-time `regex_replace`, `split`, `concat`, `len`, `starts_with`, `ends_with`, `contains`, `base64_encode`/`decode`, `url_decode`, `sha256`, `hmac_sha256`, `json_get`, `int`, `float`, `str`, `coalesce`, `clamp`, `now_ms`, `cidr_match`) plus bounded `unwind` array fan-out directly on `EventTape`.
- **Dynamic Interpolated Routing & Stateful Streaming Operators:** Safe sanitized `${service}`/`${severity}` interpolation for Splunk/Elastic index, ClickHouse table, Kafka/Kinesis topic, and NATS subject; bounded tumbling-window `window_aggregate` (`count`/`sum`/`avg`/`p50`/`p95`/`p99` reservoir sampling with `__overflow__` cap -> OTLP metrics); and bounded LRU/TTL `correlate` multi-event session stitching.
- **OTLP/HTTP JSON, Apache Avro & ClickHouse `RowBinary`:** Full `Content-Type: application/json` OTLP/HTTP transcoder for `/v1/traces`, `/v1/logs`, and `/v1/metrics` (`camelCase` + `snake_case`), pure-Rust Apache Avro binary decoder (`parse_avro` step + Confluent Schema Registry client in `[sources.kafka]` with `value_format = "avro"`), and ClickHouse LEB128 native `RowBinary` encoder (`format = "row_binary"`).
- **5 Additional Enterprise Protocols (Zero New Crates):** Native **NATS / JetStream** source (`[sources.nats]`) and destination (`kind = "nats"`), **InfluxDB Line Protocol & Graphite Plaintext** (`[sources.metrics_line]` + `/write` & `/api/v2/write`), **GELF** (`[sources.gelf]` chunked UDP/TCP/HTTP + `/gelf`), **SNMP Traps v1/v2c** (`[sources.snmp]` ASN.1 BER), and **Windows Event Forwarding (`WEF` / `EVTX` XML & WinRM SOAP)** (`/wef`, `/wsman`).
- **Zero-Downtime Source Hot-Reload (`SourceSupervisor`):** Differential per-source hot-reload across all 18 telemetry sources via `POST /api/v1/config/apply` & `POST /-/reload` with partial `[sources.<name>]` merging so unchanged listeners stay live with zero drops.
- **Embedded Web Console (`v0.13.0`):** 6 new brand-recognized connectors (`NATS` source/sink, `InfluxDB/Graphite`, `GELF`, `SNMP Traps`, `WEF`), ClickHouse `JSONEachRow` vs `RowBinary` selector, **Save & Apply Live** on Source cards, and `eval`/`unwind`/`window_aggregate`/`correlate` stages in the Visual Pipeline Builder.

## [0.12.0] - 2026-12-24
### Added
- **Pure-Rust Elastic Beats / Lumberjack v2 Receiver (`[sources.beats]`):** Native TCP/TLS server supporting Window (`2W`), JSON (`2J`), Key/Value Data (`2D`), bounded zlib-compressed (`2C`) frames with decompression-bomb protection, and mandatory ACK (`2A`) handshakes for Filebeat, Metricbeat, and Winlogbeat.
- **Cloud Streaming Sources & Sinks (Zero C Dependencies):**
  - **AWS Kinesis Data Streams:** Pure-Rust AWS SigV4 JSON-RPC source (`ListShards`, `GetShardIterator`, `GetRecords` with atomic shard sequence checkpoints) and SigV4 `PutRecords` destination (`kind = "kinesis"`).
  - **Google Cloud Pub/Sub:** Pure-Rust OAuth2 Service Account RS256 JWT authentication + token caching, `:pull`/`:acknowledge` source (`[sources.pubsub]`), and `:publish` destination (`kind = "pubsub"`).
  - **Azure Event Hubs:** Native TLS `SASL/PLAIN` Kafka-wire consumer (`[sources.event_hubs]`) and pure-Rust HMAC-SHA256 `SharedAccessSignature` batch JSON sink (`kind = "event_hubs"`).
- **Lock-Free Kubernetes Pod & Cloud Metadata Enrichment:** Background `/api/v1/pods` poller & offline snapshot (`[lookups.k8s]`) + AWS IMDSv2 / GCP / Azure / static metadata cache (`[lookups.cloud_meta]`), exposed as `enrich_k8s` and `enrich_cloud_meta` pipeline steps and in the Visual Pipeline Builder.
- **Pure-Rust HTTPS GitOps Bundle Sync (`[gitops]` in `hallow leader`):** Pull, drift-detect, auto-deploy, and push TOML policy bundles directly over HTTPS against GitHub Contents API, GitLab Repository Files API, or Generic HTTP (`GET /api/v1/gitops/status`, `POST /api/v1/gitops/sync`, `POST /api/v1/gitops/push`) with a live GitOps sync bar in the embedded Fleet Console and 7 new brand-recognized connectors in the Connections Hub.

## [0.11.0] - 2026-12-24
### Added
- **Zero-Downtime Hot-Reload for Destination Pools:** Live atomic swap of `[[destinations.destinations]]` and `[[destinations.routes]]` with graceful background drain of superseded pools (`0` dropped events, `0` restarts).
- **Live Config Apply API:** `GET /api/v1/config`, `POST /api/v1/config/apply` (upsert-by-name `merge_destinations` in standalone mode and signed bundle upload + deploy in leader mode), plus `HEAD` support on `/healthz`, `/readyz`, and `/assets/*`.
- **8 Built-In Telemetry Solution Packs (`GET /api/v1/packs`, `POST /api/v1/packs/preview`, `POST /api/v1/packs/install`):** AWS CloudTrail, AWS VPC Flow Logs, Nginx/Envoy Access Logs, Kubernetes Container Logs, Okta OCSF Audit, Palo Alto Firewall, PCI/HIPAA PII Firewall, and OpenTelemetry Noise & Log Fold.
- **Visual Route & Pipeline Builder + Packs Catalog UI:** Bidirectional Visual ↔ TOML editor inside Workbench, Packs catalog page with 1-click live install, and 1-click **Save & Apply Live** in Connection Settings (`57 KB` gzipped total, zero Node.js runtime).

## [0.10.0] - 2026-12-24
### Added
- **Control Plane & Fleet Leader (`hallow leader`):** Multi-node Worker Group orchestration, HMAC-SHA256 signed bundles, unified LCS diffing, deterministic progressive Canary rollouts (`10% -> 25% -> 50% -> 100%`), 1-click Rollback, and Webhook/Slack/PagerDuty alerting.
- **Enterprise Governance:** RBAC (`Viewer`, `Operator`, `Editor`, `Admin`) with Worker Group isolation, pure-Rust OIDC/JWT (`HS256`/`RS256` JWKS via `ring`), tamper-evident SHA-256 hash-chained audit ledger (`/api/v1/audit/verify`), and external secrets resolution (`env://`, `file://`, HashiCorp `vault://`, AWS Secrets Manager `aws-sm://`).
- **Live Capture & Pipeline Preview:** Zero-overhead atomic SSE wire tap (`/api/v1/capture/stream`) and nanosecond stage profiler with Before/After diffs and `$/yr` cost savings (`/api/v1/preview`).
- **Embedded SolidJS + TypeScript Web Console:** Obsidian Instrument design with Inter / SF Pro + JetBrains Mono typography, official inline SVG brand logos across 27 connectors, live `POST /api/v1/connections/test` reachability probe, and syntax-highlighted JSON/TOML/Diff/structured log rendering.

## [0.9.0] - 2026-12-24
### Added
- **19 Pure-Rust Enterprise Destinations:** Splunk HEC & S2S v3, Datadog Logs & Series, Elasticsearch/OpenSearch `_bulk`, Grafana Loki, ClickHouse `JSONEachRow`, Prometheus Remote Write, Kafka/Redpanda (`Produce v3` Zstd/Gzip `RecordBatch v2` + SASL PLAIN), Syslog RFC 5424/6587, Snowflake, BigQuery, Microsoft Sentinel, CrowdStrike LogScale, Google SecOps, Slack, PagerDuty, Custom Webhooks, OTLP HTTP.
- **Multi-Cloud Cold Lakes, DLQ & Replay:** S3 / GCS / Azure Blob lakes (Parquet, NDJSON, CSV, CEF, LEEF, Iceberg REST Catalog), isolated fan-out/weighted/failover pools, Dead-Letter Queues (`POST /-/dlq/replay`), and multi-GB/s cold-to-hot `hallow replay` / `POST /-/replay`.

## [0.8.0] - 2026-12-23
### Added
- **12 Pure-Rust Enterprise Sources:** Syslog UDP/TCP/TLS, Unified HTTP Intake (Splunk HEC, Datadog, Elastic `_bulk`, Loki, Webhooks), Prometheus Remote Write (Snappy), StatsD/DogStatsD, Fluent Forward (MessagePack + ACK), Splunk S2S v3/v4, NetFlow v5/v9 & IPFIX, pure-Rust Kafka/Redpanda Consumer, AWS S3 + SQS puller, Checkpointed Multiline File Tailer, and Scheduled SaaS REST Collectors.

## [0.7.0] - 2026-12-23
### Added
- **Zero-Alloc `EventTape` & Compiled Pipeline Bytecode VM:** JSON, KV/logfmt, CSV, Syslog, CEF, LEEF, XML, Regex/Grok extraction, AutoTimestamp, metrics-from-logs, and OCSF / ECS / Splunk CIM normalization.
- **Single-Pass PII Firewall & Zero-Copy Lookups:** Multi-pattern DFA (`mask`, salted `sha256_hash`, NIST SP 800-38G `ff1_encrypt`, `drop_field`), flat-arena CSV lookups, pure-Rust MaxMind GeoIP2 MMDB reader, and Threat-Intel IOC CIDR/domain matching.

## [0.6.0] - 2026-12-23
### Added
- **Thread-Per-Core Silicon Engine:** Shared-nothing core-pinned shards, kernel `SO_REUSEPORT` multi-accept listeners, `mimalloc v3`, SIMD `zlib-rs` (NEON/AVX2), and reusable Zstd contexts — hitting `12.05M` spans/s on 8-vCPU Graviton3.

## [0.1.0] - [0.5.0] - 2026-12-22
### Added
- Core OOM-proof slab arena tail sampler with 100% error recall and pre-sampling RED metrics, lock-free `AtomicHll` metric cardinality firewall, JSON-aware SIMD Drain log storm folder, Maglev consistent-hash cluster ring, lossless S3 Zstd Parquet cold tap, pure-Rust TLS/mTLS with live cert rotation, CRC-32 disk WAL, and zero-downtime `SIGHUP` / `POST /-/reload`.

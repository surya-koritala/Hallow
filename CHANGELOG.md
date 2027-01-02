# Changelog

All notable changes to **Hallow** are documented in this file.

## [Unreleased]

### Added
- **Several sources of one kind,** for example two syslog ports or two Kafka clusters. Each one more gets a name, such as `[sources.more.dmz.syslog]`, and starts, changes and stops by itself. Two that would share a port or a position file are refused with a clear message. Update the machines before the leader gives them such settings, because older ones refuse them.
- **Rules for one of these sources:** Its logs have the field `hallow.source_name`, for example `dmz`, for conditions of rules and routes. Its numbers on `/metrics` have the label `name`.
- **Moving to Hallow keeps all sources.** When Cribl, Vector, Fluent Bit or the OpenTelemetry Collector had several of one kind, each one keeps its own address, and its logs go where they went before. Until now, only the first one was taken over.

### Fixed
- **Company login (OIDC):** When the sign-in service does not say whether an email address is checked, Hallow asks it again. When that fails, the login works as it did in 0.31.1, unless a rule is open to everybody.

## [0.31.2] - 2027-01-02

### Security
- **A damaged MMDB file cannot stop Hallow,** and a list of bad addresses also finds `::ffff:192.0.2.1`, which is the address 192.0.2.1.
- **Company login (OIDC):** When an earlier rule asks for a claim that the ID token does not have, Hallow now asks the sign-in service for it, and nobody gets more rights when it does not answer. Before, a later rule could give somebody the wrong role. An empty claim is no value for a rule with `*`. A person keeps the account when the name changes there, so one who is turned off does not get a new one.
- **The limit for guessing passwords** counts all addresses of an IPv6 network as one.
- **A new password also ends the links to sign in** that were made before, on every leader.

### Fixed
- **`[hot_export]` sends nothing twice to other destinations:** When its queue was full, they got a batch already, and the sender sent it again. Now nobody gets it then, until there is room for it. Metrics and traces no longer wait for the default endpoint when nothing runs there. What waits on the disk also goes out while new data comes all the time.
- **The full copy keeps a stored file that cannot be read for a moment,** for example when too many files are open. Before, it was deleted.
- **Traces:** A span with a very large resource was lost without a word.
- **PagerDuty from the console works:** Its key was sent at the wrong place. `token` and `token_env` count now, next to `index`.
- **Log types:** A value that cannot be converted stays in the log. The logs of a container are no longer taken for those of Docker.
- **Passkeys work on a second leader** that passes requests on to the active one, and its cookies are only sent over TLS.
- **Links from `hallow leader sign-in-link` are not lost** when the leader runs, also with several leaders. A second leader has the people of one that was alone before at once.
- **Sending stored logs again with a longer `last`** also sends the older logs of a file that was sent already.
- **A leader with very many groups becomes the active one,** also when it takes longer than its lease to read them. One that stops gives the lease back at once.
- **`--reset-admin` with several leaders** waits until the leader is the active one, and says so when it does not become that.
- **Alerts:** A test for Alertmanager shows up there, and so do alerts that are told only once. The test of a PagerDuty destination with compression works.
- **Upgrades of a group do not stop** because of a destination that failed before.
- **Collectors stop when they get the same place again,** and do not ask ten times each time.
- **VPC Flow Logs:** Lines without traffic and of a ping are valid JSON, with `null` for what is missing.
- **Fluent Forward:** A field `chunk` of a log is no request for an answer.
- **Search:** `severity=notice` and `severity=WARN*` look at the text.
- **Clusters with `dns_discovery`** use TLS when `[ingress.tls]` is on, and forget pods that are gone.
- **Redis:** `redis://[::1]` works without a port.
- **Moving to Hallow:** `regex_filter` of Cribl with several patterns keeps what fits one of them, and `/m` and `/s` count. Key options of Fluent Bit such as `Logstash_Prefix_Key` name a field. Shares of Vector and OpenTelemetry that Hallow cannot keep exactly are named.
- **Console:** Sizes in TB and with a decimal point work, and the preview of rules no longer counts `hallow.source` as a change. Settings take such values too, for example `1.5GiB`.
- **Console:** A rule that keeps one of 100 same lines no longer takes logs away from rules after it. For that, a rule can have the output `next_rule`. The chart of agents has no peaks at its end and shows the last hour after a change of leaders, savings count only the logs that a destination gets, a Prometheus source can be read more often than every 5 seconds, and a channel says when its token has to be typed again.
- **Helm:** Prometheus reads each leader once.
- The docs say which setting Spark needs to read the full copy. Athena, DuckDB and ClickHouse need none.

## [0.31.1] - 2027-01-01
> **Action required if people or programs sign in with a token of your own sign-in service (JWT):** A token needs an end (`exp`) now, and its role has to be one that Hallow knows. One without is refused.
>
> **Look at your filters if they compare a number with `==` or `!=`:** `status == "500"`, `status == 500` and `status == 500.0` now mean the same, whether the log has a number or a text. Before, a rule such as `status != "500"` was true for the number 500.
>
> **Look at your rules if they use `correlate`:** A session that ends because its time is over, or because Hallow stops, is now a log of its own and goes the way of the others. Before, it was lost.
>
> **Look at `tls.proxy_url` of Kafka, syslog, Splunk S2S, NATS, Redis, Postgres and buckets:** It did nothing there before, and now they go through that proxy. Take it out where the way is direct.
>
> **If you use `[gitops]`:** The leader now looks for changes every 30 seconds by itself (`poll_interval_ms`, `0` is never), and with `auto_deploy = true` it gives them to the machines. Passwords and tokens stand in Git as `(hidden)`, and the leader puts them back.
>
> **If you use the Kubernetes operator:** When all resources of a group are deleted, its settings are taken back from the machines.

### Security
- **A filter with many brackets no longer stops Hallow:** 0.31.0 set a limit for expressions, but not for the filters of routes. More than 64 brackets around each other, or 1,000 times `&&` and `||`, are refused now.
- **A token without an end is refused,** and so is one with a role that does not exist, which was read as `viewer` before. An empty list of groups now means no group, and not all of them.
- **An access token with the name of a person is not that person:** With such a token, somebody could add a passkey for the person, and remove theirs.
- **The limit for guessing passwords cannot be got around:** Who tried very many names could make Hallow forget the count for a name. It is kept for 15 minutes now.
- **More secrets are hidden:** In the changes that others see, headers of destinations and the secret addresses of Discord and Microsoft Teams were shown in full. So was the address that stored alerts are sent to.
- **Files with secrets can only be read by Hallow,** also those of alerts, savings, saved searches and bundles of the leader.
- **The preview cannot read variables of the machine:** `hmac_sha256` in an expression could ask for one.
- **A collector only follows the next page on the same server.** An answer with an address of another server got the token before.
- **The test of a connection refuses addresses with spaces or line breaks.**
- **Clients cannot use up all connections:** They get three quarters of the files that the system lets Hallow open, and one that does not finish its TLS or its headers is closed.
- **No token in the list of processes:** The Helm chart gives the token of the operator as a variable, and no longer on its command line.
- **The console opens only the syslog port you ask for:** A source for TCP also opened UDP 5140, and the other way round. Save such a source again to close the port.

### Fixed (Logs That Were Lost)
- **A full or broken disk is no success:** When the disk queue could not be written, some senders heard that their logs were safe. They are told to try again now, and the log of Hallow says why.
- **One damaged place in the disk queue does not take what comes after it:** The batches behind it are read, and the damage is counted in `hallow_dest_disk_buffer_damaged_total`.
- **`[hot_export.wal]` goes on after a batch that is refused:** One batch that the other side would never take held up all after it.
- **The full copy keeps what waits for it:** After a crash, a file that could not be read for a moment was deleted. With `on_backpressure = "drop"`, a full queue left files that stayed for ever, and the lost logs were not counted.
- **S3 with SQS:** Messages that came through SNS or EventBridge, and files that could not be read, were deleted from the queue without their logs. A large file is sent in parts now, `max_object_bytes` counts for every file, and logs of CloudTrail have the time of their event.
- **Kinesis:** New shards are found, a shard that was split is read to its end, and credentials of the machine are renewed.
- **CloudWatch Logs:** Logs that arrive up to two minutes late are found, also when there are very many.
- **Fluent Bit and Fluentd:** A message with very many logs (about a thousand with seven fields each) was refused, and the connection closed. One broken log no longer takes the others with it, and it is counted.
- **Files with `multiline = true`:** After a crash, a log that could still get more lines is read again. Such logs also have the time of their first line now, not that of the next log.
- **New files after a change of the settings:** They had no name of the machine, and with `start_at_beginning = false` their first lines were left out.
- **Databricks:** A batch that grew over the limit of 10 MB stopped its task, and its logs were lost.
- **Unix socket:** All fields of a JSON log are kept. Before, only its service, level and message were.
- **Metrics of a `downsample` rule** that waited were lost when the settings changed and when Hallow stopped.
- **Traces:** When a trace is kept, all of it is: a very large span, or very many spans, could take the others with them. A batch larger than the queue is taken when the queue is empty.
- **A source that is changed keeps its port open:** A sender that connected at that moment was cut off. With `reuse_port = false`, the change failed. This works on Linux 5.6 and later.
- **Slack and PagerDuty:** A message shows up to 20 logs and says how many more there are. Before, it showed one.
- **Histograms and summaries reach Prometheus and Datadog:** They come as `NAME_bucket`, `NAME_sum` and `NAME_count`, and quantiles with the label `quantile`. Before, they were left out without a word.
- **Windows and sessions are sent when Hallow stops,** and a session ends when its time is over.
- **OTLP as JSON keeps everything:** Exceptions and links of spans, examples of metrics, exponential histograms and summaries were lost, and a `null` made Hallow refuse the request.
- **Sending stored logs again goes on where it stopped.** Before, a file counted as sent when only a part of it was.
- **systemd journal:** Texts of more than 4 KB were left out. They are complete now, and the Docker image has `journalctl`, without which it read nothing.
- **A machine that starts while its leader is away** uses the last settings from that leader. Before, it started with its own file only, and logs could go nowhere.

### Fixed (Wrong Results)
- **Traces kept the service of someone else:** When many services send, a span could get the resource of another service. It now has its own, always.
- **ClickHouse with a table for each service (`table = "logs_${service}"`):** Logs of several services could all go to the table of the first. So did failed logs that were sent again.
- **Numbers in filters and expressions** are equal however they are written, see above. `NaN` and `infinity` in a text are no numbers.
- **`aggregate_metric` with `value_field`:** A log without the number counted as 1. It adds nothing now.
- **`set` takes more than one field:** `value = "${host}-${port}"` did nothing before.
- **`rename` from `body`, `service` or `severity`** did nothing. It copies them now.
- **`auto_timestamp` reads the time of PostgreSQL logs,** also with a zone such as `+02`.
- **Lists and objects stay what they are when something in them is hidden,** and no longer become a text.
- **`only_new`:** Logs in which two words change were taken for news more often than they are.
- **`[sources.http]`:** `/write` reads the `precision` of InfluxDB. Without that, seconds were stored as 1970. A webhook can send JSON over several lines.
- **Logs of the OpenTelemetry Collector in the form of Elasticsearch** are read the same in any order of their fields.
- **Splunk forwarders** whose first bytes come in small pieces are no longer cut off.
- **Settings that cannot be used change nothing:** When a new destination could not start, new sources and certificates stayed in use.
- **Redis:** When it did not answer in time, or had no memory left, a batch was sent again at once, and some logs came twice.
- **TLS to an IPv6 address** works for syslog, Splunk and Redis.
- **Collectors:** A page without logs made a log of the answer itself, and the number of the page went up each time.
- **Sending stored logs again (`/-/replay`):** All settings of the destination count, also brokers, TLS and region. Before, some were left out without a word, and so was a folder whose path has `logs` or `traces` in it.
- **A signal that a destination does not take** is named in a warning at the start.
- **`suppress`, `window_aggregate` and `correlate` see all logs:** Each CPU core counted for itself, so that "one in a minute" could be sixteen. They also keep what they know when other settings change.
- **`correlate` no longer writes an old session over another log.**
- **Lookups find numbers,** and a lookup can use the service of a log.
- **Names with `@`, `-` or `/`** can be used in expressions, in backticks where they need them.
- **Reading `key=value`, CSV and XML:** Commas between pairs, more than 64 columns, `>` in a value and elements that are there twice are read.
- **Empty lists and objects stay in the log,** and `serialize_json` can write `user.id` as an object again with `nested = true`.
- **`downsample`** keeps counters as counters and does not add up totals.
- **Prometheus remote write:** Labels are sorted and have only the letters that it allows, so that strict receivers take them.
- **Datadog metrics of the old API (v1)** had the value 0.
- **Syslog output** keeps the time, the host and the facility of the log.
- **NetFlow:** The templates of two devices are no longer mixed up, and fields with a length of their own are read.
- **Collectors** put the next page of a `POST` into its body, as Wiz needs it, and two collectors no longer share the file with their place.
- **Search:** `severity=warn` finds only warnings, whether a log says `WARN`, `warning` or `WARN2`, and brackets in `body="a[0]"` are text.
- **`aws_role_arn` works for all AWS destinations:** Kinesis, Firehose, SQS, CloudWatch Logs, OpenSearch and S3. Before, only Kafka used it. Keys of a destination are no longer sent with the session of the machine.
- **`tls.proxy_url` works for all destinations but UDP,** and `tls.ca_path` also for buckets. What a destination cannot use is named at the start.

### Fixed (Leader and Console)
- **A second leader takes over everything:** The audit log, alerts, saved searches and the numbers of the last day were gone before. Two leaders can no longer be active at the same moment, and one that cannot read what the others know does not take over.
- **Git:** New files on GitLab can be written, and passwords are not.
- **Kubernetes operator:** It finds the leader that is active, and deploys nothing again when it restarts.
- **Kubernetes names:** The API server answers from memory. With `own_node_only = true` under `[lookups.k8s]`, each Hallow asks only for the pods of its node.
- **OpenTelemetry collectors (OpAMP)** no longer get the settings of Hallow, which they cannot read.
- **Settings from a leader belong to that leader:** A machine that moves to another one does not start with those of the old one.
- **Saved searches and alerts of a single machine** are kept over a restart.
- **Console:** The key for FF1 encryption has a field. Editing GELF and Prometheus sources keeps what was set, sources without a form say so, a renamed connection keeps its token, and the preview of `suppress` is right.
- **The Grafana dashboard** asked for six numbers that do not exist.

### Fixed (Moving to Hallow)
- **Nothing is left out without a word:** What a mover does not take over is named at the end of the new file, for Cribl, Vector and Fluent Bit. A variable in the middle of a value that looks like a secret is no longer written into the file.
- **Cribl:** A route whose filter cannot be translated no longer keeps the logs from the routes after it. `Boolean(x)`, `!x` and `x && y` ask what JavaScript asks, and the same words in a text stay a text. Keys, roles, tokens, headers, certificates, several hosts and the disk queue are moved. Several groups are refused, because each has its own routes, and packs are named.
- **Vector:** OTLP over gRPC stays gRPC. AWS keys and roles, sizes of batches, times and programs in `.vrl` files are moved. Lists such as `[r'a', r'b']`, `is_json`, `now()` and `.level ?? "info"` mean what they mean in Vector.
- **Fluent Bit:** Buffers on the disk and `Retry_Limit no_limits` become a disk queue. `Logical_Op and` with `Exclude` leaves out only what fits all rules. `Match_Regex` works for files, `env` in YAML is read, and `AWS_Auth` and `AWS_Role_ARN` are moved.
- **Cribl:** A mask works on the fields that it names. Before, it turned on the rules for all personal data in all logs. `__e.name.length` is read.
- **Vector:** `is_null` is also true for a field that is null, and `.severity == "crit"` means the severity that syslog logs have in Hallow.
- **OpenTelemetry Collector:** Every `IsMatch` of a condition is moved, not only the first. A `sampling_percentage` of 0 sends no logs, and not all of them.
- **Fluent Bit:** `Rename` and `Copy` leave a field that is there as it is. Only `Hard_rename` and `Hard_copy` replace it.

### Changed (Documentation)
- The README and the docs no longer name an Iceberg catalog and CSV or CEF files, which no setting could turn on. They say which of our libraries have `unsafe` code, and the commands for `.deb` and `.rpm` install the newest version.
- The Linux release is tested with the same options that it is built with, and all parsers get random data once a week.

### Fixed (Windows)
- **The Windows service starts:** Hallow did not answer Windows as a service has to, so `install-service.ps1` failed. It writes its log to `C:\ProgramData\Hallow\logs\hallow.log`, and keeps its files in `C:\ProgramData\Hallow`. A folder `C:\var\lib\hallow` of an older version stays in use.
- **Files that are replaced by new ones with the same name** are noticed, and files that were moved are not read twice.

## [0.31.0] - 2027-01-01
> **Action required if a machine signs in to the leader with a key of the role `operator` or `editor`:** Give it a machine key before you update the leader. With another key it goes on with the settings it has, but gets no new ones. Machine keys and admin tokens work as before.
>
> **Action required if `[sources.http]` has a `bearer_token`, but no `splunk_hec_token` or `datadog_api_key`:** Splunk and Datadog senders need that token now as well. Until now they could send without one.

### Added (Savings)
- **Filters that are never held back (`always_send` under `[logs]`):** List filters in the same language as `[[pipelines.routes]]`, such as `'service == "payments"'`, and matching logs are always sent on `only_new` routes even when nothing about them is new.
- **A test of what `only_new` saves, which anyone can repeat (`benchmarks/savings`):** It sends public logs of real systems through Hallow and counts what a log tool still gets.
- **A new word can make a log news:** Where words are seldom new, a log with a word that none before it had is sent. Before, rare problems could stay in the full copy only, when many logs of the same form came before them.

### Changed (Console)
- **A new console:** All settings are in one place, with one bar to look at the changes and save them. Home shows the money saved first, and what needs a look. Live logs and search are one page. A connection opens next to the list, with its test. Press ⌘K or Ctrl+K to find a page, a setting, a connection or a machine. Old addresses still work.
- **Personal data shows what it hides:** How many values of each kind were hidden, and how the logs that come in now look with other settings.
- **Search shows the newest logs first,** and its chart counts all logs that it finds, not only those on the page.

### Changed (Log Types)
- **A type is only used when it is sure:** When a field or the name of the service says the type, or the log has its maker's mark such as `%ASA-`, it is used at once. A log that only looks like a type now stays as it is, and **Settings > Log types** asks about it. You see one of the logs and what a yes adds, and say yes, choose another type, or leave it without one. Set `only_sure = false` under `[log_types]` to use every type at once as before.
- **Give logs that Hallow does not know a name:** The console shows them by service, with what changes from log to log already marked: email addresses, IP addresses, times, numbers and words. Name the parts and the type, and every such log gets these fields. In the settings it is one line, such as `pattern = "charge failed for <user.email> after <duration_ms:number> ms"` under `[[log_types.own]]`.
- **A search for `hallow.log_type` in stored logs says why it finds nothing:** They are stored as they came, without a type.

### Added (Ways to Run)
- **Hallow next to an app on Kubernetes (`sidecar.enabled` in the Helm chart):** Every new pod with the label `hallow.to/sidecar: "true"` gets it. It needs Kubernetes 1.36 or later and no extra service.
- **Settings from the variable `HALLOW_CONFIG`:** For places where a file is hard to give, such as Amazon ECS and Google Cloud Run.

### Added (Search)
- **Search, group and sort stored logs by any field:** For example `event_type=dns | stats count() by dest_ip | sort -count`. It works for the fields of a log, for those in a log that is JSON, and for `action="deny"` in a log that is plain text. Nothing has to be set up first.

### Added (Sources)
- **Live Windows events (`[sources.windows_events]`):** Reads Security, System, Application and any other channel as events arrive, with their full text. After a restart it goes on where it stopped. It reads more than 20,000 events a second. Until now, Hallow only read `.evtx` files.

### Added (Destinations)
- **12 more services are ready in the console:** Dash0, Logz.io, Observe, Chronosphere, Uptrace, Last9, Middleware, Hydrolix, Kloudfuse, OpenObserve, Parseable and VictoriaLogs. Choose one, enter your key, and logs go there with OpenTelemetry.
- **Sumo Logic (`kind = "sumo_logic"`):** Paste the address of your HTTP source. The console and all messages hide the secret in it.
- **SentinelOne:** Choose it in the console and enter your write key.
- **Databricks (`kind = "databricks"`):** Logs, traces and metrics go straight into your Delta tables with Zerobus Ingest, without files or jobs in between.

### Performance
- **Log types are found and read almost six times faster:** With `[log_types]` on, two cores now take 1.02 million real firewall and network logs a second (0.17 before; Vector does 0.09 with the same work). Hallow learns how the logs of a type are built, and then writes their fields straight into the output. The output is the same as before, byte for byte.
- **The full copy is written up to 50% faster and needs 120 MB less memory:** With it on, two cores now take 0.71 million real firewall and network logs a second (0.47 before), and 0.41 million of 1 KB (0.32). Its files have the same format.
- **Logs of your own programs are read up to three times as fast with `[log_types]` on:** Two cores now take 1.73 million JSON logs a second of 570 bytes that are of no known type (0.50 before), and 1.47 million `name=value` logs (0.61 before). On a processor without AVX-512 it is 0.88 million (0.39) and 0.86 million (0.39). With `[log_types]` off and email addresses hidden, two cores with AVX-512 take 3.13 million of the same JSON logs (1.85 before).
- **After an outage, the disk queue is sent twice as fast:** When a log tool was away for a minute and 250,000 logs a second kept coming, Hallow has caught up after 28 seconds on four cores (61 before). All cores now work on what waited on disk.
- **With a memory limit, it catches up in less than a minute instead of 13:** With 512 MB and the same test it takes 44 seconds. Hallow gave every freed piece of memory back to Linux at once there, and that took most of the time. Below 512 MB it still does, because that is safest, and the test takes 102 seconds.
- **Compressed logs are sent up to 54% faster on Intel and AMD, and are about 20% smaller:** The Linux downloads and the Docker image now compress with ISA-L, the open source library of Intel. On two cores with gzip on, 1 KB logs go from 0.70 to 1.08 million a second, and real firewall and network logs from 1.29 to 1.70 million. Building from source uses zlib as before, unless you add `--features fast-gzip`.

### Security
- **Only machines and admins get settings with the secrets in them:** People with the roles `operator` and `editor` could fetch the settings of their groups with all tokens and passwords.
- **A test of a connection sends a hidden token only to the address it belongs to:** With a new address, the token has to be typed in again.
- **Metrics that are thinned out are masked too:** With `[pii]` on, metrics of a `downsample` rule went out with the email addresses and other personal data in their labels.
- **`[sources.http]` asks for the `bearer_token` on every path,** also for Splunk and Datadog senders that have no token of their own.
- **A very long expression no longer stops Hallow:** One with more than 1,000 operators is refused. Before, the preview in the console took any length.
- **`k8s-secret://` only reads secrets,** and no other files of the machine.

### Fixed
- **`sample` and `aggregate_metric` work with numbers:** With a number as `key_field`, or without that field, `sample` kept all logs or dropped all. Metrics by a field such as `status` counted all its numbers as one.
- **Your own certificate authority can be set in the console:** It wrote a setting that Hallow does not know.
- **A folder is not a program:** A log with a path such as `/release/vault/123` was taken for one of HashiCorp Vault. The name of a program now only counts where a log says who wrote it.
- **A broken date in a log no longer stops the program that reads it:** With `[log_types]` on, a date such as `Jan 01 10:00:€`, with a sign where a digit belongs, was read past its end.
- **A stop right after the start loses nothing:** What waited for a destination that had not begun yet was dropped without a word.
- **`trace_id=abc*` finds the traces that start with `abc`:** It found nothing before, only `trace_id=abc` did.
- **Folders work on Windows:** The full copy and files as a destination failed with an address such as `file:///C:/logs`.
- **Kafka with OAuth:** When a broker refuses a token, Hallow now gets a new one at once. Before, it could take an hour. Getting a token for one cluster no longer holds up the others.

## [0.30.0] - 2026-12-30
> **Action required if you keep a full copy (`[cold_tap]`) and replay it with an older version:** Older versions can search the new files, but when they replay them, the logs arrive without their text. Replay with this version. It reads the old files too.

### Changed (License)
- **The router is under the GNU AGPL v3 (`LICENSE`):** It stays open source and free for every company. Run it as it is and nothing changes for you. If you change its code and others use your version, they can ask you for its source. `v0.29.0` stays under the Apache License 2.0, and the leader keeps its own license. Settings, Helm chart, examples and documentation are under the Apache License 2.0. [Questions and answers](LICENSING.md)

### Added (Savings)
- **The first page of the console says what Hallow saves:** How much of your logs each destination gets, and what that saves a month once you say what you pay there. It counts what is sent, and looks at a few logs every few seconds for their size.
- **It proposes what else could go:** Health checks, requests for pictures and scripts, debug logs, and lines that repeat. Each has an example and its cost. One click makes the rule, after a look at the change. It never proposes to drop warnings or errors.
- **`price_per_gb` and `price_per_million` for a destination.** A leader keeps the prices itself, so machines with older versions do not see them.

### Added (Easier Sign-In)
- **A start link:** The first start of a leader prints a link that signs you in. It works once, for 24 hours. New people get such a link for 7 days, and `hallow leader sign-in-link --name NAME` makes one for someone who is locked out.
- **Passkeys:** Sign in with your fingerprint, face or screen lock. They need HTTPS or localhost.

### Added (Easier Start)
- **The first page of a new machine shows the logs that are there:** containers, nginx, Apache, PostgreSQL, MySQL, Redis and the system, and how much each one writes. Choose what to read and where it goes. If Hallow may not read something, it says so and shows the command that allows it.
- **Connect Splunk, Datadog, Elasticsearch or Loki with an address and a token:** You can paste the address from your browser. Hallow sends a test log and says step by step what works, and what to do if something does not.
- **Trust one certificate (`tls.trusted_cert_sha256`):** For servers that made their own, as Splunk does. The console shows the fingerprint, and all other certificates are checked as usual.
- **`hallow run` needs no settings file:** What you change in the console is saved in `/var/lib/hallow/hallow.toml`, or in `~/.local/state/hallow` if you are not root. It prints the address of the console when it starts.
- **Logs of Docker containers carry the name of the container,** and no longer its long ID.

### Performance
- **Datadog, Elasticsearch, OpenSearch and Loki get logs 6 to 10 times faster:** They are on the direct path now, as Splunk and webhooks are. On two cores, 1 KB logs per second: Datadog 3.2 million (0.35 before), Elasticsearch 3.7 (0.37), OpenSearch 3.7 (0.35) and Loki 3.5 (0.57).
- **The full copy is written 35% faster and needs about half the space:** The text of a log is stored once.
- **About 10% more logs of 1 KB and larger on the same cores:** Batches went through one more copy in memory before they were sent over HTTP. On two cores, Hallow now delivers 3.8 million logs of 1 KB per second (334 TB a day), 0.56 million of 8 KB (396 TB) and 75,000 of 64 KB (425 TB).
- **OpenSearch without AWS credentials no longer waits for them:** Every request asked the metadata service of AWS for keys first, and all others waited for the answer. Hallow now asks again after 10 seconds, and only when you set a region.

### Fixed
- **The `.deb` and `.rpm` packages start:** Their settings stored logs in a folder that the service may not write to, so it stopped at once. They now come with a short settings file that works. The service has its own user `hallow`, which may read the logs of the system and save settings from the console. If you changed `/etc/hallow/hallow.toml`, it stays as it is. To save settings from the console, it has to belong to the new user: `sudo chown hallow:hallow /etc/hallow/hallow.toml`.
- **API keys for Datadog and Elasticsearch from the console:** `auth_mode = "api_key"` sent them in a header that these two do not read. They now get `DD-API-KEY` and `Authorization: ApiKey`.
- **`start_at_beginning = false` no longer skips the first lines of new files:** It only counts for files that are there when Hallow starts.
- **Patterns with `(?i)` and `.` or `[^ ]` work:** `(?i)error.*timeout` was refused by the published program, and only by that one, so our tests did not see it.
- **`sample` without `key_field` kept or dropped every copy of a line that never changes.** It now also looks at the time of a log, so 1 in N of them stay.

## [0.29.0] - 2026-12-30
### Added (Own Network Layer, an Experiment)
- **TCP straight from the network card (`crates/hnet`, `HALLOW_NET`):** Hallow can read syslog and send HTTP without the network code of Linux. On two cores and a 50 Gbps card of AWS it delivered 16.0 million logs of 160 bytes per second, and 9.5 million with the network code of Linux. At 1 KB it was 4.6 and 3.1 million. No log was lost.
- **Off by default, and in the Linux downloads.** To build it yourself, use `--features own-net`. [`benchmarks/network-layer`](benchmarks/network-layer) has the scripts, all results and the limits.

### Performance (Everything)
- **Faster without any setting:** On two cores, Hallow delivers 11.3 million syslog messages of 160 bytes per second, 3.4 million of 1 KB and 1.3 million of 3 KB. `v0.28.4` delivered 7.6, 2.9 and 1.1 million in the same test ([`benchmarks/syslog-race`](benchmarks/syslog-race)).
- **A test with real logs (`benchmarks/syslog-race/volume.py`):** It finds out how many terabytes a day a program can take, with public logs of firewalls, network sensors and a web server.

### Changed (Look of the Console)
- **The console is black and yellow, and opens dark.** Yellow marks what you can press, what is kept and what was hidden. The switch at the bottom left has the light theme and the one of your system.

### Added (Sign-In for the Leader)
> **Action required if you run a leader:** It now asks people to sign in. The first start makes the account `admin` and prints its password (or takes it from `HALLOW_ADMIN_PASSWORD`). Machines that already report to a leader without a token keep working, and the console asks you to give them keys. Tokens in `[[auth.tokens]]` work as before. `--no-sign-in` brings back the old behavior for tests on one computer.

- **People and teams:** Admins add people in the console and give each one a role and the worker groups they see. Others cannot see those machines, settings, logs or stored logs. A change of role counts at once, and someone who is removed is out at once.
- **Keys for machines and scripts:** A machine key can report in and fetch settings, and nothing else. Until now every machine held an admin token.
- **Company login with OpenID Connect and SAML (`[auth.oidc]`, `[auth.saml]`):** Tested with Keycloak. Rules say who gets which role, and nobody else gets in.
- **The change log has dates and shows refused attempts** and sign-ins.
- **SAML has new settings:** The old ones (`idp_sso_url`, `group_role_map`, `session_secret` and others under `[auth.saml]`) are gone. The old SAML refused valid signed answers of common login servers and accepted a copied answer twice.
- **Uses `openidconnect`, `samael` and `argon2`** instead of our own code for these.

### Added (Secrets From Vault)
- **`[secrets]` says where secrets are (`src/control/secrets.rs`):** The address of Vault or OpenBao could not be set, so `vault://` never worked. Hallow signs in with a Kubernetes service account, an app role or a token.
- **Any setting can refer to a secret,** also in `leader.toml`. Before, only the token and password of a destination could. If one cannot be read, Hallow does not start or reload, and says why.
- **A new password works without a restart:** Tokens and passwords of destinations are read again every five minutes and when the destination refuses them. No logs are lost meanwhile. When Vault is away, the last known ones are used.
- **`hallow doctor` checks that they can be read.**

### Added (Easier Setup of a Leader)
- **The Helm chart makes the keys (`leader.enabled=true`):** the password of `admin`, the machine key and the signing secret, kept on upgrades. Without `leader.existingSecret` the leader was open to everyone in the cluster.
- **Machines report under the name of their host.** The default `worker_id` was `worker-0` for all of them, so they overwrote each other. In a DaemonSet it is the name of the node.
- **The `.deb` and `.rpm` packages have a service for the leader:** `systemctl enable --now hallow-leader`, with its settings in `/etc/hallow/leader.toml`.
- **Keys from the environment:** `HALLOW_MACHINE_KEY`, `HALLOW_LEADER_ADMIN_TOKEN` and `HALLOW_BUNDLE_SIGNING_SECRET`, so they do not show in the list of processes.

### Added (Change Settings Safely)
> **Action required if a leader sends destinations to its machines:** They now stand next to the destinations in the machines' own files instead of replacing them. To stop one from a machine's own file, press **Stop** in the console, or send a destination with the same name and `enabled = false`.

- **See what will change before you send it:** Every change in the console first shows what is new, changed, gone and kept, line by line, with warnings such as "No longer hidden in logs: card numbers" or "No destination is left". You choose which machines get it first and write down why.
- **The Rules page shows the real settings** of a group or a machine. It showed a sample.
- **Packs add to your settings.** They replaced all settings of the group. A pack never switches off hiding of personal data that is on.
- **Two people at once:** When someone else changed the settings in the meantime, your change is put on top of theirs.
- **Connections page:** One row for each connection with its group and number of machines, not one row for each machine. You can stop one, start it again and change its settings.
- **A single machine can save a change to its file.** Your comments stay, and the file from before is kept as `hallow.toml.previous`.
- **API:** `POST /api/v1/config/plan` says what a change would do. Settings with unknown names and empty versions are refused.
- **Uses `toml_edit`, `similar` and `@decimalturn/toml-patch`** instead of our own code for these.

### Added (Which Logs Go Where)
- **Send only some logs to a destination (`match_output`):** A route under `[[destinations.routes]]` can ask for the `output` of a rule, for example only errors to Splunk and everything to ClickHouse. The `output` had no effect before.
- **Which logs, in the console:** A connection gets all logs, only errors, some services, or the output of a rule. The console writes the routes and the rule.
- **`hallow doctor` and the console say when nothing reaches a destination.** The console also says so before you send a change that leaves some logs without a destination, or that takes the place of rules in the machines' own files.
- **Logs that no route takes are counted (`hallow_unrouted_total`).** The overview showed them as sent.

### Added (Moving From Vector, OpenTelemetry, Fluent Bit and Cribl)
- **Each destination gets the logs that it got before (`src/migrate/`):** `hallow migrate` follows the inputs, tags and routes of your old settings. Before, every destination got everything, and steps for one of them ran for all.
- **Give it a folder:** `hallow migrate --from cribl DIR` reads all settings in it. You can also name several files.
- **Conditions come along:** `if` and `else` in VRL, `where` in OpenTelemetry, `Condition` in Fluent Bit and the filter of each function in Cribl.
- **Secrets stay out of the new file:** `${NAME}` becomes `env://NAME`.
- **It says what it could not translate,** with the name of the part and what to do.
- **Your searches and dashboards go on:** Index names with dates, data streams, folders, labels, source types and the names of fields stay what they were. We sent the same logs through the real Vector 0.64, Fluent Bit 5.2 and Collector 0.167, and then through Hallow with the migrated settings, to 20 destinations in all. Each log arrived once, in the same index or folder, with the same fields. The few differences, such as `ERROR` for `err`, are listed in `scripts/migrate_e2e.py`.
- **Cribl does what it did:** Fields and pipelines of inputs, pipelines of outputs, `final` functions, `chain`, `regex_filter`, `keep` and `remove` with `*`, and rules that ask which input a log came from (`__inputId`). Two file inputs can go two ways. `_raw` of a syslog message is its text, without what stands before it.
- **Files that Fluent Bit settings name are read too:** `Parsers_File`, `@INCLUDE` and `includes`.
- **The Collector's new names are known,** such as `file_log`, `host_metrics` and `k8s_attributes`.
- **Metrics go only to destinations that take them.** Splunk or S3 got them too.
- **Uses `yaml-rust2`** to read YAML. Our own reader did not know all of it.

### Added (Rules)
- **Steps for some logs only (`when`):** `{ type = "when", expr = '...', steps = [...], otherwise = [...] }`. Before, this needed one more route and rule set for each case.
- **Functions in conditions:** `ends_with(path, ".js")`, `lower(host) == "web"` and all others work in routes, `filter` and `when`. They worked only in `eval`.
- **A route can take a copy (`copy = true`):** The routes after it get the log as it came, also when its steps change or drop it.
- **Where a log came in (`hallow.source`):** Rules can ask for it, such as `hallow.source == "syslog"`. It is not sent.
- **File patterns:** `*` works in the folders of `[sources.files] paths` too, such as `/var/log/pods/*/*/*.log`, and `**` anywhere. This uses the crate `glob`.
- **The rules editor has all steps.** It had a form for 24 of them.
- **The preview uses your logs:** It takes the next ones that come in and runs again after each change. It showed three made-up logs.
- **The pack for NGINX also reads the usual text format,** not only JSON.
- **`*` in the names of `drop_fields` and `keep_fields`:** `debug_*` drops all fields that start with `debug_`.
- **`auto_timestamp` finds the time in a line** or in its JSON, such as the date in an access log. It worked only when the whole field was a time.

### Added (Log Types)
- **Hallow knows 240 types of logs (`[log_types]`, `src/log_types/`):** Such as those of nginx, PostgreSQL, Kafka and many firewalls, also from Fortinet. It makes fields of their text before your rules, such as `http.status_code`. The text stays. It is off until you turn it on.
- **It does not guess.** The sender, container, program or file can name the type. Without a name, a log must have enough of the text that logs of a type have, and fit one type and no other. All other logs stay as they are. We checked this with real logs of Fortinet firewalls, Suricata, Windows and IIS.
- **What it costs:** With log types on, two cores took 1.4 million logs of 1 KB per second of no known type, and 3.5 million with them off. Of real firewall logs, which it knows, they took 0.23 million, and 2.8 million with log types off.
- **In the console:** Connections shows which types come in and how many logs of each, and turns this on and off. Also at `GET /api/v1/log-types` and in `/metrics` (`hallow_log_types_logs_total`).
- **Types of your own (`definitions_dir`),** and names of the Open Cybersecurity Schema Framework (`ocsf = true`).
- **Uses the open source log definitions of Datadog** (`integrations-core` and `integrations-extras`, BSD-3-Clause). `hallow licenses` prints their license.

### Added (Live Logs From Every Machine)
- **Watch all machines on one page:** The console of a leader shows live logs of all machines, one group or one machine, and says which machine each is from. It showed nothing before. People see only the machines of their groups, and the change log says who watched.
- **Personal data is hidden before anyone sees it,** and nobody can find it with a search.
- **Watching does not slow a machine down.** It switched the fast path off. A machine now sends at most what a person can read, and the page says how much comes in and whether more of it matches.
- **Machines need no open port for this:** Each machine opens one connection to the leader, and the leader asks over it for live logs, searches, tests and saved logs to send again. It can ask for nothing else. Before, the leader needed a way in to every machine.
- **Tests run on the machines:** **Test** in the console now says whether a machine of the group reaches the address. Before, the leader tried it. Testing a collector needs the role `editor`, it was `operator`.
- **Saved logs of all machines:** Send them again for a group at once, not for one machine at a time.
- **Rules can be tried on the live logs of the group** that they are for.
- **API:** `POST /api/v1/capture` is gone. `GET /api/v1/capture` can wait for new logs (`wait_ms`), and the stream takes `per_second`, `group` and `worker`.

### Added (Alerts and 30 Days of Charts)
> **Action required if a program reads the alerts of a leader:** The messages to a webhook have other fields now (`title`, `detail`, `status`, `machines`, `destination`, `since_ms`, `ended_ms`). `key`, `worker_id`, `message` and `fired_ns` are still there. A problem is told after it lasted a minute (`alert_after_ms`), and again after 4 hours (`cooldown_ms`, it was a minute).

- **An alert says what is wrong and where:** "Nothing gets through to splunk", with the reason, the group and the machines. It named a machine and a number before.
- **An alert ends.** The same people hear when it is fixed. Alerts stayed until the leader was started again.
- **One message for all machines** that have the same problem, as Prometheus Alertmanager does it. Mute a problem for an hour, a day or a week.
- **Alerts page in the console:** What is wrong now, who hears about it, and the problems of the last 30 days. Add Slack, Microsoft Teams, PagerDuty, Prometheus Alertmanager or a webhook, choose the groups, and send a test.
- **Charts of the last hour, day, week or 30 days,** for all machines, a group, one machine or one destination. The leader keeps them in its data folder, and a standby leader has them too.
- **A leader remembers its machines after a restart.** A machine that went away while the leader was off was forgotten without an alert.
- **A machine says when someone stops it,** so that is not an alert unless it stays away for 10 minutes. Remove machines that are gone in **Fleet**.
- **Connections show what is wrong now** and the last answer of the destination. They showed every failed try since the start.
- **Uses `redb`** to store the numbers.

### Added (Upgrades From the Console)
- **Upgrade the machines of a group in Fleet:** One machine goes first. When it has worked for a minute, the others follow, a quarter at a time. The upgrade stops when a machine fails, stays away, or when a destination fails only on upgraded machines.
- **A machine that does not work goes back by itself** to the version from before, also when the new version cannot start or does not reach the leader.
- **No open port closes:** The new version takes over the ports of the old one, in the same process. In our test with 69,436 UDP and 13,484 HTTP logs sent to one machine during an upgrade, none was lost. Open TCP connections close, and 1 of 69,385 logs was lost there. This needs Linux 5.6 or newer. On older Linux and macOS the ports open again.
- **Only signed releases:** A machine checks that a file was built by the release workflow of this project from the tag of that version, before it uses it and at every start.
- **Machines need no way to the internet.** The leader gets the files from GitHub, from a copy in your network (`[upgrades] source`) or from its data folder.
- **Kubernetes, containers and Windows:** The console shows their version and says how to upgrade them.
- **The first upgrade to 0.29 is by hand,** as before. Later ones can come from the console.
- **API:** `/api/v1/upgrades`.
- **Uses `sigstore-verify` and `listenfd`** instead of our own code for these.

### Added (AI Agents)
- **Page "AI agents" in the console:** Model calls, tokens, cost, tools and runs of every agent, for the last hour, day, week or 30 days, by service. It reads the traces and logs that agents send already, with the names of OpenTelemetry, OpenInference, OpenLLMetry, Langfuse and the Vercel AI SDK.
- **An alert when an agent is stuck:** It calls the same tool with the same input 10 times in one run (`loop_calls`).
- **Prices of models:** Type them in, or look them up in the open price list of LiteLLM. The leader gets the list from GitHub only when someone presses the button, or from `model_prices` in its settings. A cost that is already in a span is used as it is.
- **Only count (`send_once = false`):** Everything is sent as it came, and the page shows how much could be saved.
- **API:** `/api/v1/agents`, also on a machine without a leader. New counters in `/metrics`: failed calls, seconds, runs, tools, loops, cached tokens and cost (`hallow_agent_*`).
- **An agent's conversation is sent once (`[agents]`, `src/agents.rs`):** Every call of an agent to a model has the whole conversation so far in its span or log, so your log tool gets the first message again with each call. With `[agents] enabled = true`, a short note takes the place of everything the same service has sent before: messages, system prompts, tool definitions and long texts. The note says which span or log has it. The archive gets all of it. It is off by default.
  - Works on spans and logs with `gen_ai.`, `llm.`, `ai.`, `openinference.`, `traceloop.`, `langfuse.` or `mcp.` attributes, with text and JSON.
  - A trace with such a span is always kept, whatever `[sampling]` says, also when the span is larger than `arena.max_single_span_bytes`.
  - A log of an agent is always sent, also on a route with `only_new = true`. It can also be known by its event name, such as `gen_ai.client.inference.operation.details`.
  - After `resend_after` (1 hour by default), and after a restart or reload, everything is sent in full again.

### Added (Keep Everything, Send What Is New)
> **Action required if you set `[logs] enabled = true`:** Log folding is gone. The setting does nothing now, so all logs are sent. To send fewer again, set `only_new = true` on a route. `hallow validate`, `hallow doctor` and the log of Hallow tell you when this is about you.

- **Send only what is new (`only_new` on a route):** The destination gets the 1st, 10th, 100th and 1,000th log of a kind, and all warnings and errors. The archive (`[cold_tap]`) gets every log. In the console it is a box in the settings of a connection.
- **What is new:** Another word, status, level, service or field, a kind that comes back after ten quiet minutes (`quiet_after`), and a kind that suddenly comes ten times as often. Numbers, ids, addresses and times do not count. If you have to see each value, as in a SIEM, send all logs there.
- **Nothing is held back that is not stored:** This needs an archive with a `spool_dir` and `on_backpressure = "block"`. Without it, after a start until the first file is stored, and while the storage does not work, all logs are sent.
- **Only real logs are sent, as soon as they come.** No summaries and no waiting. The 10th log of a kind says so (`hallow.count`, `hallow.pattern`), and `hallow.jump` says how many times more than usual come.
- **The most common logs in the console:** Which kinds of logs come most, how many were sent and how many are only stored, for all machines. Also at `GET /api/v1/patterns`.
- **Get the others when you need them:** **Send stored logs** in the console sends logs from the archive to one of your connections, by time, service, severity and text. Your alert tool can do it too: let it call `POST /api/v1/stored/send?destination=NAME&last=15m` with a key of the role `operator` when an alert fires. Logs that the destination has already are left out, and an alert that fires again sends nothing twice. A connection that you add later can get the logs from before it, too. On a leader this asks all machines of the group. Each machine sends what it stored itself.
- **Why folding is gone:** It took "payment accepted" and "payment declined" for the same log, and the logs that it folded away could not be found anywhere without an archive.
- **The archive loses nothing in a crash:** With a `spool_dir`, logs are written there before the sender gets an answer. Before, a crash lost what came since the last file, up to 30 seconds. `spool_sync_mode = "fsync"` also covers a crash of the machine. After a crash, a batch can be stored twice.
- **A batch of logs goes to the next worker that has room.** It was refused when one worker was busy.
- **Metrics:** `hallow_logs_held_back_total`, `hallow_dest_held_back_events_total`, `hallow_log_patterns` and `hallow_log_patterns_evicted_total`. The names with `folded` and `templates` stay until 0.31.

### Added (New Destinations)
- **Files (`object_storage`):** Logs as JSON or text files in Amazon S3, Google Cloud Storage, Azure Blob Storage, MinIO, R2 or a folder, one folder for each hour, with `${service}` in the path if you like. The archive (`[cold_tap]`) still writes Parquet, which Hallow can search. This is for other tools that read files.
- **Postgres (`postgres`):** Logs go into a table that you make. Hallow fills the columns it knows and leaves out the others. When the table refuses a log, the others still get in.
- **Redis and Valkey (`redis`):** Into a list, a channel or a stream.
- **Amazon SQS (`sqs`) and Data Firehose (`firehose`):** Standard and FIFO queues. The logs of a service keep their order in a FIFO queue. Only the messages that AWS did not take are sent again.
- **Set up in the console:** All of these, and New Relic, Grafana Cloud, Dynatrace, Honeycomb, Axiom, Better Stack, Coralogix, SigNoz and Elastic Cloud with the right address and key header filled in.
- **TLS for Kafka, NATS, syslog and Splunk S2S in the console:** Before, only the settings file could turn it on.
- **An AWS region is enough for Kinesis:** `endpoint` can stay empty, as for CloudWatch Logs.
- **Kafka and NATS can send all of a log (`format = "json"`):** Time, service, severity and all fields. They sent only the text, which stays the default.
- **Kinesis, Pub/Sub and Event Hubs can send the other fields of a log:** Set `attributes_field`.
- **Uses `object_store` and `tokio-postgres`** instead of our own code for these.

### Added (Agents That You Have Already)
> **Action required if Filebeat, Logstash, Fluent Bit, Fluentd or another client of Elasticsearch sends to Hallow:** The text of such a log is its message now, and everything else is a field, such as `user.name` or `tags.0`. Before, the text was the whole record as JSON. Rules that look into that JSON can use the fields. A log that does not name its service gets the name of its container, or of its index without the date.

- **Point your agents at Hallow (`src/sources/records.rs`):** Text, level, time, service and fields arrive as they are. Tested with 22 ways of sending from the current versions of Filebeat, Logstash, Fluent Bit, Fluentd, Vector, the OpenTelemetry Collector and Grafana Alloy (`scripts/senders_e2e.py`).
- **Their output for Elasticsearch works:** Hallow answers what they ask an Elasticsearch server at the start. Filebeat and Logstash stopped there before.
- **Their output for Loki works too:** Hallow reads the Protobuf format of Alloy and Promtail, and structured metadata.
- **Sign in as they do it:** The token of `[sources.http]` can be a password or an API key too, not only a bearer token.

### Added (JSON Logs)
- **A JSON line can be the log (`as_log = true` in the step `parse_json`):** Its message becomes the text, and its level, time and service become those of the log. In the console it is a box that is on for new rules. The level can be a number, as pino writes it.
- **More ways to read JSON:** `text` says which member is the message, `into = "app"` puts the fields under a name, and with `keep_text = false` a log has no text when its JSON has no message.
- **Rules can set the severity:** `{ type = "set", field = "severity", value = "error" }`. It became a field with the same name before.
- **Rules can ask for a severity by its name:** `severity == "error"` and `severity >= "warn"`. These were never true before, only numbers worked.
- **`copy_field` and `rename` can write the text, the service and the severity.** They made fields called `body`, `service` and `severity`.
- **Rules can look into an object:** `user.name == "ann"` works when an OpenTelemetry log has an object `user`.

### Fixed (Fields)
> **Action required if you use `drop_fields`, `keep_fields` or `rename` with the name of an object:** The step now also takes what is inside, such as `user.email` for `user`. Before, `drop_fields = ["user"]` left `user.email` in the log and it was sent.

- **`exists(user)` is true when there is something inside `user`.**
- **A renamed field does not hide another one:** When a log has a field with the new name already, that one stays.
- **Lists and objects stay what they are (`src/tape.rs`):** When a rule or masking had an OpenTelemetry log, a list or an object in it became one text, which Elasticsearch can refuse.
- **`keep_fields` keeps more than 64 fields.** It dropped the others.
- **Rules and masking take 1,024 fields of a log,** it was 512, and Hallow says so when it has to leave some out.
- **`${name}` in a value works for numbers.** Nothing was set.
- **An OpenTelemetry log with a level that is only a text** gets the severity for it. Rules such as `severity >= 17` did not see it.

### Fixed (Fluentd)
- **Fluentd can deliver (`src/sources/wire_protocols.rs`):** Hallow could not read its batches and closed the connection.

### Fixed (Splunk HEC)
- **Times are exact.** A time such as `1776000020.25` was off by some nanoseconds.
- **`fields` keep numbers and yes / no,** and `service.name` and the level in them count.

### Added (Names, Labels and Dates)
- **All fields of a log get to where you look at them (`src/destinations/shape.rs`):** Elasticsearch, OpenSearch, Datadog, Google Cloud Logging and LogScale now get the host, file, pod and all other fields. They got only time, service, severity and text. Set `attributes_field = "."` to have the fields next to the text, or `attributes_field = ""` to leave them out.
- **Your own names (`names`):** `names = { "host.name" = "host", severity = "level" }` gives parts and fields of a log the names that your dashboards know. An empty name leaves one out.
- **An index or folder for each day:** `index`, `table`, `topic` and the folder of files can have `${date}`, `${time:%Y.%m.%d}` and the name of any field in them, not only `${service}` and `${severity}`.
- **`${field:level}` is the field `level`,** and not the severity of the log.
- **The time as a number (`time_format`):** `seconds` or `milliseconds` since 1970.
- **Loki: your own labels (`labels`),** and the other fields as structured metadata (`attributes_field = "structured_metadata"`).
- **Splunk: `source` and `sourcetype`** can be set. An empty text leaves them to the token.
- **Splunk: names for indexed fields.** With `names`, the service and the severity can be indexed fields too, and a list becomes one field with many values.
- **The number of the severity** can have a name too (`severity_number`).
- **A place for where a log is from (`resource_field`):** The service, machine, container and pod go into an object or a column of their own, such as `ResourceAttributes` in a ClickHouse table of the OpenTelemetry Collector.
- **Tested with the real servers (`scripts/search_e2e.py`):** Elasticsearch 9.6, OpenSearch, Loki and ClickHouse, in 15 forms. In each, no log is missing and searches by level, number, time and word find what they should, also after all four were away for a while.
- **Elasticsearch data streams with your own names** get `data_stream.type`, `dataset` and `namespace`, by which Kibana finds logs.
- **JSON for Splunk, Loki and CloudWatch Logs (`format = "json"`):** All of a log in the event or line, not only its text.
- **ClickHouse: a table with your own columns.** With `attributes_field = "."`, each field goes into the column with its name.
- **All of this is in the console** too, in the settings of a connection.
- **Uses `chrono`** to write dates.

### Changed (Names, Labels and Dates)
> **Action required if you read logs from Elasticsearch, OpenSearch, Datadog, Google Cloud Logging or LogScale:** They have more fields now, which can cost more there. Set `attributes_field = ""` to get what you had. `@timestamp` is a date such as `2026-12-29T08:12:34.443Z`. A name for an index with `${…}` in it is written in small letters, because Elasticsearch refuses others.

- **Logs from files say which machine they are from (`host.name`).** Set `host` under `[sources.files]` for another name, or `host = ""` for none. In Kubernetes the logs of pods have the name of the node (`k8s.node.name`).

### Fixed (Elasticsearch Data Streams)
- **Data streams take our logs.** Elasticsearch makes one for every index with a name like `logs-shop-prod` and refused all logs for it. Hallow notices this at the first answer and sends them as new documents (`create`).

### Fixed (One Bad Log)
- **When a destination refuses a batch because of one log, only that log is set aside (`src/destinations/router.rs`).** It took up to 255 good logs with it, for example when a field is a word in one log and a number in the others.

### Fixed (Addresses With a Path)
> **Action required if the address of an OTLP destination has a path that does not end in `/v1/logs`, `/v1/metrics` or `/v1/traces`:** Hallow now adds that part, as other OpenTelemetry tools do. It used such an address as it is.

- **`https://otlp.example.com/otlp` works,** as Loki and Grafana Cloud give it. Hallow sent to that address itself and got 404.
- **Elasticsearch, OpenSearch and Loki can be behind a path** such as `https://logs.example.com/search`.

### Fixed (Logs From Datadog to Datadog)
- **Logs of a Datadog agent keep their source and tags (`ddsource`, `ddtags`)** on the way to Datadog, which chooses the pipeline for a log by its source. The source became `hallow`.

### Fixed (Logs From Splunk to Splunk)
- **Events keep their source and source type** when they come from a Splunk forwarder or HEC and go on to Splunk. The source type became `hallow`, and the source the name of the service.
- **With `index = ""`, or when a log does not have the field that `index` names,** the event goes to the default index of the token.
- **Splunk S2S output sends the host, the source and the source type.**
- **Events that are only text keep their host** (`attributes_field = ""`).

### Fixed (Syslog)
- **Alert, critical and notice have the numbers that OpenTelemetry gives them:** 19, 18 and 10. They were 20, 19 and 9. The names stay `ERROR` and `INFO`.

### Performance (Destinations That Are Slow or Down)
> **Action required before you go back to an older version:** Let the disk buffer (`wal_mode`) empty first. It is compressed now, and versions before 0.29 cannot read it.

- **The disk buffer empties while new logs come in (`src/destinations/buffer.rs`):** It uses `concurrency` requests at once, so old and new logs can arrive mixed. With `concurrency = 1` they stay in order. Before, one request at a time went out and all others waited.
- **A slow destination does not hold up the others:** With a disk buffer, a batch that waits longer than 250 ms goes to the disk. Before, this began only when the memory queue was full.
- **The disk buffer needs less room.** Its files are compressed.
- **Batches that wait for a slow destination are sent together,** up to `batch_max_rows` and `batch_max_bytes`.
- **More requests at a time when a destination is slow or far away (`src/destinations/requests.rs`):** It starts with 8 and allows up to 512 while the answers do not take longer. All of them together use at most an eighth of the memory. When the destination says it is too much, the number goes down. It was always 8. When answers take 50 ms, 2 cores send 2.8 million logs of 1 KB a second. A number in `concurrency` stays as you set it. `hallow_dest_requests_at_once` shows the present number. Brokers, Postgres and Redis keep 8.
- **A webhook takes up to 5,000 logs or 1 MB in a request,** it was 100 logs. When it answers 413, the batch is split.
- **`wal_dir` is optional:** The default is `/var/lib/hallow/buffer`, or `~/.local/state/hallow/buffer` for a user who may not write there. Two destinations with the same `wal_dir` no longer share their files.
- **New connections in the console have a disk buffer,** with 5 GiB on each machine. You can choose another size, or none.
- **Kubernetes:** The Helm chart gives each pod a volume for it. `worker.state.hostPath` keeps it on the node.
- **Changing the settings does not set the counters of a destination back to 0.**

### Changed (Testing a Connection)
- **The Test button sends a log:** It used to look only if anything answers at the address, so a wrong token or a missing table passed. Now one of your machines sends a test log with all of the settings, and you see what the other side said. PagerDuty gets a test that calls nobody.
- **Also at `POST /api/v1/connections/test`:** With `name`, a machine sends a test log to a destination that it has (role `operator`). With `settings`, it goes to a destination that you want to add (role `editor`). With `kind` and `endpoint` it still only looks for an answer.
- **Clearer reasons:** When a destination cannot be reached, you see why, such as "connection refused" or a wrong certificate.

### Fixed (Settings That the Console Did Not Show)
- **Changing a connection in the console keeps the rest of its `tls` settings:** When you emptied the proxy, the certificates went away with it.

### Fixed (Emoji in JSON Logs)
- **Emoji and other rare characters arrive whole (`src/sources/mod.rs`):** When a program wrote them as two escapes in its JSON, as Python does, they became two question marks.

### Fixed (Logs That AWS Did Not Take)
- **Kinesis and CloudWatch Logs: a busy or locked out AWS no longer costs logs (`src/destinations/answers.rs`):** AWS answers 400 when a stream is too busy, when a key has expired and when a stream does not exist. Hallow read that as "these logs are wrong" and set them aside or dropped them. Now it waits and sends them again.

### Added (AI Assistants)
- **An assistant can use Hallow (`/mcp`):** Every leader and every machine is an MCP server now. An assistant can see what is wrong, search stored logs, watch live ones, find what costs most, try rules, and plan and make a change. It uses a key from **People and keys** and can do what the role of the key can. What it does is in the change log.
- **You decide what it may change:** With a key of the role `viewer` it can only look. Tools that change something say so, so your assistant asks first.
- **Durations can be in days** (`7d`) in all settings.

### Fixed (Archive)
> **Action required if several machines store logs in one place and you set `cold_tap.node_id`:** Give each machine another name, or take the setting out. It is the name of the machine now. The Helm chart gave all pods the same one.

- **Files of two machines no longer replace each other (`src/cold.rs`):** With the same `node_id`, a file could get the name of one that was there already. Names now have a random part too.
- **A search by time finds all logs:** A file has the logs of one hour now. Before, a file went under the hour of its first log, so a search could miss what came just after the full hour. Searches also find those logs in older files.
- **Stored logs keep where they are from:** Host, pod, namespace and other fields of the sender are stored in the new columns `raw_resource` and `raw_scope`, and come back when logs are sent again. Before, only the service stayed. Older files are read as before.
- **Files that cannot be listed count as failed** when stored logs are sent again. Nothing said so before.
- **Helm: `config.coldTap.spool`** keeps logs on a volume until they are stored. It is on when the archive is on, with up to 2 GiB.

### Security (Admin Port of a Machine)
> **Action required if your own programs read `/api/` or `/-/` of a machine that has a leader, from another computer:** Set `ingress.admin_auth_token_env` on the machine, or ask the leader.

- **A machine with a leader no longer answers strangers:** Without a token, anyone who could reach its admin port could read its logs and change its settings. Now only programs on the same computer and the leader can. `/healthz`, `/readyz` and `/metrics` answer everyone, as before.
- **A missing token closes the port:** When the variable that `ingress.admin_auth_token_env` names was not set, the port was open to everyone. Now it is open to the same computer only.
- **Hallow says so at start** when a machine on its own listens on the network without a token.

### Fixed (Masking and Pipelines Lost Parts of OTLP Logs)
- **The event name, the flags and the number of dropped attributes stay (`src/server.rs`):** They were lost when `[pii]` or `[pipelines]` was on and the logs could not take the direct path. The event name is masked like any other field.
- **A body that is a list or a map becomes JSON (`src/server.rs`):** In the same case it arrived as unreadable bytes. What is inside is masked first.

### Performance (Sending over a Busy Network)
- **BBR for destinations (`src/tls.rs`):** Connections to destinations now use the BBR algorithm of Linux when the system allows it. It keeps its speed after a lost packet. New setting `tcp_congestion` (`auto`, `system` or a name). Without root, the `tcp_bbr` module has to be loaded on the host first (`modprobe tcp_bbr`).
- **Queue sized by memory (`src/destinations/mod.rs`):** `max_queue_bytes` of a destination is now 1/64 of the memory that Hallow may use, from 32 MiB to 128 MiB. It was always 32 MiB. A value that is set stays as it is.

### Fixed (Datadog Agents)
- **The empty log with which an agent tests its key is not stored.**
- **Logs keep their own fields:** Fields that an application adds to its logs were dropped when they came in as Datadog logs.

### Fixed (Logs That Went to the Wrong Place)
- **Batches with logs of several services (`src/destinations/router.rs`):** With `match_service`, the whole batch went where its first log goes. Now each log goes where its own service says. Traces and metrics had the same problem. Webhook, Splunk, ClickHouse and OTLP destinations were not affected for logs, unless a setting switched the fast path off.
- **A destination gets a log once,** also when two routes lead there. It got it once for each route.

### Fixed (Leader)
- **A new or changed signing secret works at once.** Machines refused settings that were saved before it.
- **SIGHUP reads the settings again.** It stopped the leader.
- **The token of an alert does not go to another address** when someone changes the address without entering the token again.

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
- **Multi-Cloud Cold Lakes, DLQ & Replay:** S3 / GCS / Azure Blob lakes (Parquet, NDJSON), isolated fan-out/weighted/failover pools, Dead-Letter Queues (`POST /-/dlq/replay`), and multi-GB/s cold-to-hot `hallow replay` / `POST /-/replay`.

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

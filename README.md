<p align="center">
  <a href="https://hallow.to/benchmarks/"><img alt="At 1 TB of logs a day, Hallow takes a yearly log bill from $822,250 to $73,863, at list prices and with its own machines and storage included. On 29 days of public security logs it sends 96.6% less to the log tool and keeps every log. One program cuts, hides, keeps, searches and sends logs, metrics, traces, security events and what AI agents do. It knows 240 types of logs and has 59 places to send them to. It reads 1,019,674 real logs a second into fields on two CPU cores, and Vector 88,546. Hallow moves 425 TB of logs a day on two CPU cores, and Vector 125 TB with the same job. Hallow delivers 16 million logs a second on two CPU cores over a 50 Gbps network, with its own network layer, and Vector 1.04 million. The normal download delivers 11,335,677 a second on one machine. With the same job, Fluent Bit delivers 878,014, Vector 784,399 and the OpenTelemetry Collector 309,069. On Kubernetes logs Hallow delivers 3,494,738 a second, 32 times the speed of Vector. A million of these logs take 1.1 seconds of CPU time, against 14.2 for Fluent Bit, 17.8 for the OpenTelemetry Collector and 35.2 for Vector. At full speed Hallow uses 63 MB of memory, Vector 162, Fluent Bit 260 and the OpenTelemetry Collector 366. In one hour it moved 4.8 billion logs and lost none." src="docs/assets/speed.svg" width="100%" /></a>
</p>

<h3 align="center">Ultra-fast router and collector for logs, metrics, traces and security.<br />Cuts log bills by up to 96.6%.</h3>

<p align="center">
  <b>Hallow</b> is open source, and one small program.<br />
  It sends what matters to Splunk, Datadog and Elastic, and keeps every log searchable in your own storage.
</p>

<p align="center">
  <a href="https://hallow.to/">Website</a> &nbsp;&nbsp;
  <a href="https://hallow.to/install/">Install</a> &nbsp;&nbsp;
  <a href="https://hallow.to/docs/">Docs</a> &nbsp;&nbsp;
  <a href="https://hallow.to/benchmarks/">Benchmarks</a> &nbsp;&nbsp;
  <a href="https://github.com/surya-koritala/Hallow/releases">Releases</a>
</p>

<p align="center">
  <a href="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml"><img src="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/surya-koritala/Hallow/releases"><img src="https://img.shields.io/badge/release-v0.31.1-ffc42e.svg" alt="Release v0.31.1" /></a>
  <a href="LICENSING.md"><img src="https://img.shields.io/badge/license-AGPL_v3-111111.svg" alt="License: AGPL v3" /></a>
</p>

```bash
curl -fsSL https://hallow.to/install.sh | sh
```

<p align="center">
  <a href="https://hallow.to/benchmarks/"><img alt="Hallow moves 425 TB of logs a day on 2 CPU cores, loses none, and costs nothing per gigabyte." src="docs/assets/numbers.svg" width="100%" /></a>
</p>

## What it saves

We sent public logs of real systems through Hallow with one switch on. The log tool gets what is new, and your own storage gets everything.

| Logs | Taken in | Sent to the log tool | Less |
| :--- | ---: | ---: | ---: |
| 29 days of a network: firewalls, Windows servers, web | 27.8 GB | 0.95 GB | **96.6%** |
| 14 days of a supercomputer at a US national laboratory | 1.1 GB | 0.03 GB | **97.2%** |

No log was lost. The first set has two attacks in it, and 21 of their 22 traces still reached the log tool. In the second, the operators had marked 15 kinds of problems, and all 15 did.

A log tool with one flat price for each gigabyte then costs 96.6% less. With a yearly contract, each gigabyte costs more when you send less. This is such a bill, at public list prices and with the machines and storage for Hallow included:

| Logs a day | Before | With Hallow | Less |
| :--- | ---: | ---: | ---: |
| 1 TB | $822,250 | **$73,863** | 91% |
| 5 TB | $3,823,750 | **$220,517** | 94% |

[How we counted, and how to test it with these logs yourself](benchmarks/savings)

## What it does

<p align="center">
  <img alt="Your systems send every log to Hallow. It drops the noise, hides personal data, keeps a full copy in your own storage, and sends what matters to Splunk, Datadog or Elastic." src="docs/assets/how-it-works.svg" width="100%" />
</p>

<table>
  <tr>
    <td width="50%" valign="top"><h3>Stop paying for noise</h3>Keep health checks, debug lines and repeats out of Splunk and Datadog, and off the bill.</td>
    <td width="50%" valign="top"><h3>Delete nothing</h3>Every log can go to your own storage first, for about 2 cents a gigabyte a month on Amazon S3. Search it there or send it on later.</td>
  </tr>
  <tr>
    <td width="50%" valign="top"><h3>Personal data stays home</h3>Emails, card numbers and keys are blacked out before a log leaves your network.</td>
    <td width="50%" valign="top"><h3>Your log tool can go down</h3>Turn on the disk queue and logs wait on disk, then go out when the tool is back.</td>
  </tr>
  <tr>
    <td width="50%" valign="top"><h3>Look before you change</h3>The console shows your own logs before and after a rule. One click takes a change back.</td>
    <td width="50%" valign="top"><h3>Leave Cribl in one command</h3><code>hallow migrate</code> brings your settings over, from Vector, Fluent Bit and OpenTelemetry too.</td>
  </tr>
</table>

<p align="center">
  <img alt="The home page of the Hallow console: what is saved a month, what comes in, what each tool gets and what needs a look" src="docs/assets/console.png" width="100%" />
</p>

## 425 TB of logs a day, on two CPU cores

Same machine, same job: take logs in, hide email addresses, send them on. No log was lost.

| Size of each log | Hallow | Vector |
| :--- | ---: | ---: |
| 1 KB | **334 TB a day** | 43 TB a day |
| 8 KB | **396 TB a day** | 100 TB a day |
| 16 KB | **404 TB a day** | 108 TB a day |
| 64 KB | **425 TB a day** | 125 TB a day |

You send 50 TB a day? That takes less than one core. [Run the test yourself](benchmarks/syslog-race).

## 8 to 32 times faster than Vector

Same machine, same job: take logs in, hide email addresses, send them on. Logs per second:

| | Hallow | Vector | Fluent Bit | OpenTelemetry |
| :--- | ---: | ---: | ---: | ---: |
| Short logs, 2 cores | **11,335,677** | 784,399 | 878,014 | 309,069 |
| 1 KB logs, 2 cores | **3,445,890** | 443,652 | lost logs | 70,389 |
| Kubernetes logs, 8 cores | **3,494,738** | 109,790 | 74,868 | 66,027 |

Do not take our word for it. [The scripts are here](benchmarks), and [all results](https://hallow.to/benchmarks/) include the one test where Vector is faster.

## How it compares

| | Hallow | Cribl Stream | Vector | Fluent Bit | OpenTelemetry |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Open source | Yes | No | Yes | Yes | Yes |
| Web console | Yes | Yes | No | No | No |
| Free, with no data limit | Yes | 1 TB a day | Yes | Yes | Yes |
| Search the stored logs | Yes | Extra product | No | No | No |

Cribl details are from its public pages, December 2026. Read more: [a Cribl alternative](https://hallow.to/cribl-alternative/) and [a Vector alternative](https://hallow.to/vector-alternative/).

## What you pay for today, and what it costs here

| What log tools and log pipelines charge for | With Hallow |
| :--- | :--- |
| Every gigabyte you send in | Nothing. No price per gigabyte and no limit |
| A second product that cuts the noise first | One switch: `only_new = true` |
| Keeping logs for a year | Your own storage, about 2 cents a gigabyte a month, at a tenth of their size |
| Searching old logs | Built in, by any word or field, without loading them back |
| Hiding personal data | Built in, before a log leaves your network |
| Making fields of 240 types of logs | Built in |
| One console for many machines, with company login | Built in, free up to US $100M in yearly revenue |
| Moving over from another tool | `hallow migrate` brings your settings |

It runs as one central service, on every machine, or [next to each app](https://hallow.to/docs/kubernetes/).

## Start in two minutes

```bash
sudo hallow run
```

Open `http://127.0.0.1:9090`. Hallow shows the logs that it found on this machine. Choose which ones to read, and connect Splunk, Datadog, Elasticsearch or Loki with an address and a token.

<p align="center">
  <img alt="The first page of the Hallow console: it found the logs of containers, nginx, PostgreSQL and the system, and offers to send them to Splunk, Datadog, Elasticsearch or Grafana Loki" src="docs/assets/start.png" width="100%" />
</p>

<details>
<summary><b>With a settings file</b></summary>

Save this as `hallow.toml`:

```toml
# Take syslog in
[sources.syslog]
enabled = true
tcp_addr = "0.0.0.0:5140"

# Hide emails, card numbers and keys
[pii]
enabled = true

# Keep every log. A folder works too: "file:///var/log/copy"
[cold_tap]
enabled = true
destination = "s3://your-bucket/logs"

# Send them to Splunk
[destinations]
enabled = true

[[destinations.destinations]]
name = "splunk"
kind = "splunk_hec"
endpoint = "https://splunk.example.com:8088/services/collector/event"
token_env = "SPLUNK_HEC_TOKEN"
```

Then start it and open the console at `http://127.0.0.1:9090`:

```bash
hallow run --config hallow.toml
```

</details>

<details>
<summary><b>Docker and Kubernetes</b></summary>

```bash
docker run -v "$PWD/hallow.toml:/etc/hallow.toml" -p 5140:5140/tcp \
  ghcr.io/surya-koritala/hallow:0.31.1 run --config /etc/hallow.toml
```

```bash
helm install hallow oci://ghcr.io/surya-koritala/charts/hallow --version 0.31.1
```

</details>

## Works with what you have

**Logs come from** OpenTelemetry, syslog, files, Kubernetes, Splunk forwarders, Datadog Agent, Elastic Beats, Fluent Bit, Prometheus, Kafka, AWS, Google Cloud, Azure, Windows, Okta, CrowdStrike, Microsoft 365, GitHub, Cloudflare and more.

**Logs go to** Splunk, Datadog, Elasticsearch, OpenSearch, Microsoft Sentinel, Grafana Loki, ClickHouse, Snowflake, BigQuery, Databricks, Amazon S3, Google SecOps, SentinelOne, Sumo Logic, Azure Monitor, Kafka, Postgres, Slack, PagerDuty, any webhook and more.

**It reads** JSON, key=value, CSV, syslog, CEF, LEEF and XML, and takes the time, level and fields out of 240 types of logs, such as nginx and Cisco firewalls. A log that it does not know goes through as it came.

[See every connection](https://hallow.to/connections/)

## Guides

- [Reduce Splunk costs](https://hallow.to/reduce-splunk-costs/)
- [Reduce Datadog log costs](https://hallow.to/reduce-datadog-log-costs/)
- [Hide personal data in logs](https://hallow.to/hide-personal-data-in-logs/)
- [Collect Kubernetes logs](https://hallow.to/docs/kubernetes/)
- [Search old logs in S3](https://hallow.to/docs/search/)
- [See what your AI agents do and cost](https://hallow.to/docs/ai-agents/)

## Questions

**Is it free?** Yes. The router is open source for every company, with no limit on data. The leader, which runs many machines from one console, is free for companies up to US $100M in yearly revenue.

**Does it replace Splunk or Datadog?** No. You keep your searches, dashboards and alerts, and send them less.

**Where does my data go?** Only where you send it. Hallow runs on your own machines, and you do not need an account.

<details>
<summary><b>All features in detail</b></summary>

| Layer | Built-In Support |
| :--- | :--- |
| **Sources (31+)** | OTLP (gRPC, HTTP Protobuf & JSON), Prometheus Pull Scraper (K8s Pod Discovery + OpenMetrics), Host Metrics (`/proc`), Linux `systemd-journald`, K8s Events, CRI/Docker Container Log Tailer, Unix Domain Socket (`SOCK_STREAM`/`SOCK_DGRAM`), Syslog (UDP/TCP/TLS), Splunk HEC & S2S v3/v4, Datadog, Elastic Beats (Lumberjack v2) & `_bulk`, Fluentd/Fluent Bit (MessagePack), Loki, PromRW (Snappy), StatsD/DogStatsD, InfluxDB Line, Graphite, NetFlow/IPFIX, GELF, SNMP Traps, Kafka/Redpanda (+ Avro & SASL `SCRAM-SHA-256`/`512`, `OAUTHBEARER`, `AWS_MSK_IAM`), NATS JetStream, AWS CloudWatch Logs, Kinesis & S3+SQS, GCP Pub/Sub, Azure Event Hubs, Windows live Event Log (`[sources.windows_events]`), WEF XML & native binary `.evtx`, 10 SaaS REST Collectors (`Okta`, `CrowdStrike`, `M365`, `GitHub`, `Wiz`, `Cloudflare`, ...). |
| **Transform & Firewall** | Zero-alloc `EventTape` (JSON, KV, CSV, Syslog, CEF, LEEF, XML, multiline), compiled **`Hallow-QL` v2** (**105** builtins, `if`/`? :`/`in`, IPv4/IPv6 CIDR, URL, UA, JSON/KV, crypto, dates), OCSF/ECS/CIM presets, stateful `window_aggregate` & `correlate`, compiled OTLP `[metric_transforms]` (drop/keep/rename/relabel/downsample), single-pass PII firewall, `GeoIP2` MMDB / IOC / K8s / Cloud / Async Redis & HTTP enrichment, tail sampling, HLL cardinality firewall. |
| **Destinations & Lakes (30+)** | ClickHouse (`ArrowStream`, `RowBinary` & `JSONEachRow`), OTLP (`otlp_grpc` HTTP/2 & `otlp_http`), OpenSearch & AWS CloudWatch Logs (native AWS SigV4 + IRSA/IMDSv2/ECS IAM chain), GCP Cloud Logging (auto Metadata OAuth2), Azure Monitor DCR (auto IMDS OAuth2), Elasticsearch, Splunk (HEC & S2S), Datadog (Logs & Series), Grafana Loki, Prometheus Remote Write, Kafka/Redpanda (`RecordBatch v2` Zstd, SASL `PLAIN`/`SCRAM-SHA-256`/`512`/`OAUTHBEARER`/`AWS_MSK_IAM` + TLS/mTLS), NATS, Kinesis, Data Firehose, SQS, Pub/Sub, Event Hubs, Redis, Postgres, JSON files in S3/GCS/Azure/MinIO, Syslog, Snowflake, BigQuery, Databricks (Zerobus Ingest into Delta tables), Microsoft Sentinel, LogScale, Google SecOps, SentinelOne, Sumo Logic, Slack, PagerDuty, Webhooks. All but UDP go through an HTTP proxy (`tls.proxy_url`, and `HTTPS_PROXY` for those over HTTP). The archive keeps logs, metrics and traces as Zstd Parquet in S3/GCS/Azure or a folder, with `hallow search --query` and `hallow replay`. |
| **Control Plane & Ops** | Embedded SolidJS Web Console (`:9090` on each machine / `:9095` with `hallow leader`), search in the archive + CSV/JSON export & time chart, with the leader also over all machines, with saved searches and **scheduled alerts** (Webhook/Slack/PagerDuty), **Kubernetes CRD Operator (`hallow operator`, `HallowPipeline`/`HallowSource`/`HallowDestination`)**, **OpenTelemetry OpAMP** server (`POST /v1/opamp`), which shows the health of your collectors, in-browser `hallow test` runner (`POST /api/v1/test`), Visual Pipeline Builder, 8 1-click Solution Packs, Live SSE Capture & Before/After Preview, a second leader that takes over (object-store CAS), and with the leader canary rollouts, 1-click rollback, GitOps sync, RBAC with access tokens, JWT or client certificates, hash-chained audit log, AWS SM/KMS/K8s secrets, zero-downtime hot-reload, `hallow doctor`, `hallow test`, `hallow migrate` (`cribl`/`vector`/`otel`/`fluent-bit`), Helm umbrella stack, Windows Service installer & Grafana dashboard. |

</details>

<details>
<summary><b>All benchmark numbers</b></summary>

December 2026. Logs are counted where they arrive, and each number is the middle of three runs.

**Kubernetes log files**, one AWS `c7gd.2xlarge` (8 cores), 512 MB memory limit, personal data masked:

| | Logs per second | Memory | CPU seconds per 1M logs |
| :--- | ---: | ---: | ---: |
| **Hallow 0.28.4** | **3,494,738** | 48 MB | 1.1 |
| Vector 0.64.0 | 109,790 | 334 MB | 35.2 |
| Fluent Bit 5.2.2 | 74,868 | 43 MB | 14.2 |
| OpenTelemetry Collector 0.167.0 | 66,027 | 227 MB | 17.8 |

**Syslog**, messages per second on two cores of an AWS `c7a.4xlarge`, email addresses masked, 60 seconds, no message lost:

| Message size | Hallow 0.29.0 | Fluent Bit 5.2.2 | Vector 0.64.0 | OpenTelemetry Collector 0.167.0 |
| :--- | ---: | ---: | ---: | ---: |
| 160 bytes | **11,335,677** | 878,014 | 784,399 | 309,069 |
| 1 KB | **3,445,890** | – | 443,652 | 70,389 |
| 3 KB | **1,266,952** | – | 254,246 | 25,224 |

At 1 KB and 3 KB Fluent Bit did not deliver every message at full speed, so it has no number there. The script and all settings are in [`benchmarks/syslog-race`](benchmarks/syslog-race).

**Larger messages**, the same test and machine with `v0.30.0`:

| Message size | Hallow 0.30.0 | | Vector 0.64.0 | |
| :--- | ---: | ---: | ---: | ---: |
| 1 KB | **3,779,616** a second | **334 TB** a day | 485,088 | 43 TB |
| 8 KB | **559,982** | **396 TB** | 140,780 | 100 TB |
| 16 KB | **285,505** | **404 TB** | 76,484 | 108 TB |
| 64 KB | **75,055** | **425 TB** | 22,067 | 125 TB |

**Terabytes a day with real logs.** Logs of firewalls, network sensors and a web server ([Boss of the SOC v1](https://github.com/splunk/botsv1), 636 bytes on average) on two cores of an AWS `c7a.4xlarge`, email addresses masked. Each step ran for a minute, in three rounds, and every program did the same in all three. No log was lost. The table shows the CPU cores used:

| Logs a day | Hallow 0.29.0 | Vector 0.64.0 |
| :--- | ---: | ---: |
| 10 TB | **0.18** | 0.69 |
| 25 TB | **0.42** | 1.59 |
| 50 TB | **0.74** | fell behind |
| 75 TB | **1.09** | – |
| 100 TB | **1.43** | – |
| 125 TB | **1.76** | – |

Hallow also ran at 100 TB a day for an hour: 6.56 billion logs, none lost, 1.44 cores and at most 127 MB of memory. The script is [`benchmarks/syslog-race/volume.py`](benchmarks/syslog-race/volume.py).

**Our own network layer (experiment).** Hallow can take packets straight from the network card, without the network code of Linux. Over a 50 Gbps network it delivered **16.0 million** logs of 160 bytes per second on two cores, and Vector delivered 1.04 million. At 1 KB it was 4.55 million, or 402 TB a day, and that nearly fills the network card. It is in the Linux downloads and off by default. How to turn it on, its limits and all results: [`benchmarks/network-layer`](benchmarks/network-layer).

**Crash test** (`v0.28.0`) with the disk queue always on: the process was killed three times, and all 2,405,600 confirmed logs arrived.

These numbers use the direct path, which is on by default. Steps that have to remember earlier logs take the normal path, which is slower: 693,000 logs per second at 160 bytes with `v0.28.0`. The [benchmarks page](https://hallow.to/benchmarks/) shows both, along with a case where Vector is faster. Scripts are in [`benchmarks/aws`](benchmarks/aws), and reports for older versions in [`benchmarks/results`](benchmarks/results).

</details>

## Help

Something does not work, or your tool is missing? [Open an issue](https://github.com/surya-koritala/Hallow/issues). If Hallow helps you, a star helps others find it.

[Quickstart](https://hallow.to/docs/quickstart/) · [All settings](https://hallow.to/docs/settings/) · [Move from another tool](https://hallow.to/docs/migrate/) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## License

The router is open source under the [GNU AGPL v3](LICENSE) and free for every company. That covers every source, destination and rule, search, the web console and the Kubernetes operator. Run it as it is and you owe nothing. Change it for others to use, and you share your changes.

The leader, which manages many machines, is in [`src/enterprise`](src/enterprise) and has [its own license](src/enterprise/LICENSE). It is free for companies up to US $100M in yearly revenue. Larger companies get a 90-day free trial and then need a commercial license. [Questions and answers](LICENSING.md)

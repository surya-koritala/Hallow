import { CodeBlock } from '../components/CodeBlock';
import { DataTable } from '../components/DataTable';
import {
  REF_DESTINATIONS_WAL_TOML,
  REF_HA_LEADER_TOML,
  REF_IO_URING_TOML,
  REF_JSON_LOGS_TOML,
  REF_LOG_TYPES_TOML,
  REF_SECRETS_TOML,
  REF_ROUTES_TOML,
  REF_RULES_TOML,
  REF_ASSISTANT_JSON,
  REF_DATABRICKS_TOML,
  REF_POSTGRES_SQL,
  REF_STORES_TOML,
  REF_SEARCH_FIELDS_SH,
  REF_SUMO_SENTINELONE_TOML,
  REF_ONLY_NEW_TOML,
  REF_SIDECAR_SH,
  REF_SIDECAR_YAML,
  REF_WINDOWS_EVENTS_TOML,
  REF_SAFE_CHANGES_TOML,
  REF_SHAPE_TOML,
  REF_SIGN_IN_TOML,
  REPO_URL,
  SCHEMA_URL,
  VSCODE_SCHEMA_DIRECTIVE,
  VSCODE_SETTINGS_JSON,
} from '../data/snippets';

export function ReferencePage() {
  return (
    <article class="doc-article">
      <header class="page-hero">
        <div class="eyebrow">Operations Reference · CLI, Schema &amp; Policy</div>
        <h1 class="page-title">Configuration, CLI &amp; Schema</h1>
        <p class="page-lead">
          Complete CLI subcommand reference, VS Code JSON Schema autocomplete, disk buffer &amp; circuit
          breaker configuration, Active-Standby HA Leader coordination, optional Linux <code>io_uring</code>, and our{' '}
          <code>v0.x</code> compatibility guarantees.
        </p>
      </header>

      <section class="doc-section" id="cli-commands">
        <h2>CLI Reference</h2>
        <DataTable id="cli-ref-caption" caption="Hallow CLI subcommands and key flags">
          <thead>
            <tr>
              <th scope="col">Command</th>
              <th scope="col">Key Flags</th>
              <th scope="col">Purpose</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row"><code>hallow run</code></th>
              <td><code>-c, --config &lt;PATH&gt;</code></td>
              <td>Starts OTLP gRPC (<code>:4317</code>), HTTP (<code>:4318</code>), enabled enterprise sources, and the embedded Web Console (<code>:9090</code>).</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow leader</code></th>
              <td><code>-c</code>, <code>--bind</code>, <code>--data-dir</code>, <code>--signing-secret</code>, <code>--machine-key</code>, <code>--admin-token</code>, <code>--reset-admin</code>, <code>--ha-store-uri</code>, <code>--ha-node-id</code>, <code>--ha-advertise-url</code></td>
              <td>Starts the Fleet Control Plane Leader &amp; Web Console (<code>:9095</code>) with optional Active-Standby object-store CAS HA.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow doctor</code></th>
              <td><code>-c &lt;PATH&gt;</code>, <code>--json</code></td>
              <td>Preflight host diagnostics: config invariants, cgroup memory (<code>&lt;= 70%</code> law), storage writability &amp; <code>/tmp</code> tmpfs check, <code>io_uring</code>/<code>RLIMIT_MEMLOCK</code>, <code>RLIMIT_NOFILE</code>, TLS PEMs, and secret refs.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow validate</code></th>
              <td><code>-c, --config &lt;PATH&gt;</code></td>
              <td>Strictly parses and validates a TOML file (<code>deny_unknown_fields</code>); exits <code>0</code> on success or <code>2</code> on error.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow replay</code></th>
              <td><code>--source</code>, <code>--target-kind</code>, <code>--target-endpoint</code>, <code>--signal</code>, <code>--service</code>, <code>--min-severity</code>, <code>--regex</code>, <code>--rate-limit</code>, <code>--from-ns</code>, <code>--to-ns</code></td>
              <td>Streams and filters archived Parquet/NDJSON from <code>s3://</code>, <code>gs://</code>, <code>az://</code>, or <code>file://</code> directly into any live destination.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow migrate</code></th>
              <td><code>--from &lt;vector|otel|fluent-bit|cribl&gt; &lt;INPUT&gt;... -o &lt;OUTPUT&gt;</code></td>
              <td>Turns the settings of another router, one file, several or a folder, into a <code>hallow.toml</code>. What it could not translate stands at the end of the file.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow search</code></th>
              <td><code>--source</code>, <code>--query</code></td>
              <td>Searches the archive in a bucket or a folder from the command line. <code>hallow search --help</code> lists all flags.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow test</code></th>
              <td><code>-c &lt;PATH&gt;</code>, <code>-t &lt;TESTS&gt;</code>, <code>--json</code></td>
              <td>Sends the logs of a file with tests through the settings and checks what comes out, before a rule is used.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow operator</code></th>
              <td><code>--leader-url</code>, <code>--namespace</code></td>
              <td>Gives the leader the sources, pipelines and destinations that are set up as objects in Kubernetes.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow licenses</code></th>
              <td><em>(none)</em></td>
              <td>Prints the licenses of the open source definitions in the program.</td>
            </tr>
            <tr>
              <th scope="row"><code>hallow version</code></th>
              <td><em>(none)</em></td>
              <td>Prints semantic version alongside active TLS crypto provider (<code>ring</code> or <code>aws-lc-rs-fips</code>) and network backend (<code>tokio</code> or <code>io_uring</code>).</td>
            </tr>
          </tbody>
        </DataTable>
      </section>

      <section class="doc-section" id="json-schema">
        <h2>VS Code &amp; Even Better TOML Schema Setup</h2>
        <p>
          Hallow publishes its strict JSON Schema at{' '}
          <a href={SCHEMA_URL} target="_blank" rel="noreferrer">
            <code>{SCHEMA_URL}</code>
          </a>
          . Adding the <code>#:schema</code> comment to line 1 of any <code>hallow.toml</code> gives instant
          autocomplete, inline hover documentation, and typo detection in VS Code, Cursor, and Taplo-powered editors.
        </p>
        <div class="compare-grid">
          <CodeBlock code={VSCODE_SCHEMA_DIRECTIVE} lang="toml" label="Per-file #:schema directive" />
          <CodeBlock code={VSCODE_SETTINGS_JSON} lang="json" label=".vscode/settings.json (Even Better TOML)" />
        </div>
      </section>

      <section class="doc-section" id="routes">
        <h2>Which Logs Go Where</h2>
        <p>
          Without <code>[[destinations.routes]]</code>, every destination gets everything. With them, a destination gets
          what its routes let through: a signal (<code>match_signal</code>), services (<code>match_service</code>), or the
          logs that a rule gave an <code>output</code> (<code>match_output</code>). A <code>*</code> stands for any text.
        </p>
        <p>
          A log that several rules took counts for the output of each. A destination gets a log once, however many routes
          lead there. After a route with <code>final_route = true</code>, the routes below it are skipped.{' '}
          <code>hallow doctor</code> and the console say when nothing reaches a destination. Logs that no route takes are
          not sent anywhere, and <code>hallow_unrouted_total</code> counts them.
        </p>
        <CodeBlock code={REF_ROUTES_TOML} lang="toml" label="Only errors to Splunk, everything to ClickHouse" />
      </section>

      <section class="doc-section" id="agents">
        <h2>Agents That You Have</h2>
        <p>
          Filebeat, Logstash, Fluent Bit, Fluentd, Vector, the OpenTelemetry Collector and Grafana Alloy can send to
          Hallow with the outputs that they have. The text, level, time and service of a log arrive as such, and the rest
          as fields.
        </p>
        <DataTable id="agents-caption" caption="Where to point an agent">
          <thead>
            <tr>
              <th scope="col">Output of the Agent</th>
              <th scope="col">Address</th>
              <th scope="col">Turn On in Hallow</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Logstash (Filebeat and other Beats)</td>
              <td>
                <code>hallow:5044</code>
              </td>
              <td>
                <code>[sources.beats]</code>
              </td>
            </tr>
            <tr>
              <td>Forward (Fluent Bit, Fluentd)</td>
              <td>
                <code>hallow:24224</code>
              </td>
              <td>
                <code>[sources.fluent]</code>
              </td>
            </tr>
            <tr>
              <td>OpenTelemetry</td>
              <td>
                <code>hallow:4317</code>, <code>http://hallow:4318</code>
              </td>
              <td>On from the start</td>
            </tr>
            <tr>
              <td>Elasticsearch, Splunk HEC, Datadog, HTTP</td>
              <td>
                <code>http://hallow:8088</code>
              </td>
              <td>
                <code>[sources.http]</code>
              </td>
            </tr>
            <tr>
              <td>Loki</td>
              <td>
                <code>http://hallow:8088/loki/api/v1/push</code>
              </td>
              <td>
                <code>[sources.http]</code>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <p>
          The token of <code>[sources.http]</code> can be a bearer token, an API key or the password of any user. Logs that
          are one line of JSON, as Loki, Splunk and HTTP outputs often send them, stay as they came. Read them with a rule
          if you need their fields:
        </p>
        <CodeBlock code={REF_JSON_LOGS_TOML} lang="toml" label="A JSON line becomes a log with fields" />
      </section>

      <section class="doc-section" id="only-new">
        <h2>Send Only What Is New</h2>
        <p>
          Most logs say what others said a moment ago. With <code>only_new = true</code>, a destination gets the first log
          of each kind, then the 10th, the 100th and so on with their number, one every 10 minutes while it goes on, and
          one when there are suddenly many more. Warnings and errors always go. Every log is in your full copy, where you
          can search it or send it on later.
        </p>
        <p>
          Two logs are of one kind if they differ only in numbers, ids, addresses and times, or in a word that changes
          all the time, like the name of a user. A word that is new where words are seldom new is news, and that log goes.
        </p>
        <p>
          Hallow only holds logs back while the full copy takes them. For the first seconds after a start, and when the
          storage is down, it sends everything.
        </p>
        <p>
          To keep some logs from ever being held back, list filters under <code>always_send</code> in{' '}
          <code>[logs]</code>. Each entry uses the same filter language as <code>[[pipelines.routes]]</code>, and a log
          that matches any of them is always sent even when nothing about it is new.
        </p>
        <CodeBlock code={REF_ONLY_NEW_TOML} lang="toml" label="Send only what is new, and keep everything" />
      </section>

      <section class="doc-section" id="sidecar">
        <h2>Next to Your App</h2>
        <p>
          Hallow runs as one central service, on each node or machine, or next to each app as a sidecar. On Kubernetes 1.36
          and later, the Helm chart adds it to every new pod with the label <code>hallow.to/sidecar: &quot;true&quot;</code>.
          Kubernetes does that by itself, so there is no extra service to run. If it does not work, the app still starts.
        </p>
        <CodeBlock code={REF_SIDECAR_SH} lang="sh" label="Hallow next to an app" />
        <p>
          Hallow starts before the app and stops after it, and jobs still finish. The app gets the address in{' '}
          <code>OTEL_EXPORTER_OTLP_ENDPOINT</code>, unless it has one. If you set nothing else, personal data is masked in the
          pod and everything goes to the central Hallow. Your own settings can say something else:
        </p>
        <CodeBlock code={REF_SIDECAR_YAML} lang="yaml" label="Your own settings for the sidecar" />
        <p>
          Anywhere else that runs containers, such as Amazon ECS or Google Cloud Run, put the text of your settings into the
          variable <code>HALLOW_CONFIG</code>. Hallow then needs no file.
        </p>
      </section>

      <section class="doc-section" id="rules">
        <h2>Rules</h2>
        <p>
          A route under <code>[[pipelines.routes]]</code> takes the logs its <code>filter</code> is about, runs the steps
          of a pipeline on them and gives them an <code>output</code>. The output <code>null</code> drops them. The
          routes below it are skipped, unless you say <code>final_route = false</code>: then they get the log with the
          changes. With <code>copy = true</code> they get it as it came.
        </p>
        <p>
          The step <code>when</code> runs its <code>steps</code> on some logs and those under <code>otherwise</code> on the
          others. Conditions can use all functions, such as <code>lower(host) == &quot;web&quot;</code>.{' '}
          <code>hallow.source</code> says where a log came in: <code>syslog</code>, <code>files</code>,{' '}
          <code>kafka</code>, <code>splunk_hec</code>, <code>otlp</code> and so on.
        </p>
        <p>
          Steps can set the text (<code>body</code>), the <code>service</code> and the <code>severity</code> of a log like
          any field. <code>auto_timestamp</code> gives it the time that is in its text, such as the date in an access log, or
          in a field that you name.
        </p>
        <p>
          <code>drop_fields</code> and <code>keep_fields</code> take an object with all that is in it: <code>user</code> is
          also <code>user.email</code>. A <code>*</code> in a name is any text, such as <code>debug_*</code>.
        </p>
        <p>
          In a log that is still JSON text, a pattern such as <code>token=.*</code> takes the rest of the line. Write{' '}
          <code>{'token=[^"]*'}</code>, or read the JSON first.
        </p>
        <CodeBlock code={REF_RULES_TOML} lang="toml" label="Drop, copy and change" />
      </section>

      <section class="doc-section" id="log-types">
        <h2>Log Types</h2>
        <p>
          Hallow knows 240 types of logs, such as those of nginx, PostgreSQL, Kafka, and Fortinet, Cisco and Palo Alto firewalls.
          With <code>[log_types]</code> turned on, it makes fields of their text before your rules, such as{' '}
          <code>http.status_code</code>. <code>hallow.log_type</code> says which type it found. The text stays as it came,
          and so do the fields that the log had.
        </p>
        <p>
          A log is of the type that its sender names (<code>ddsource</code>, a Splunk source type, or{' '}
          <code>hallow.log_type</code>), or that its container, program or file is named after. Without a name, Hallow
          looks at the text. When it does not know the type, or two types fit, the log stays as it is.
        </p>
        <p>
          The console shows the types that come in under <strong>Settings</strong>, <strong>Log types</strong>, and turns this on and off.{' '}
          <code>hallow_log_types_logs_total</code> and <code>hallow_log_types_unknown_total</code> count them. The
          definitions, except the one for Fortinet, come from open source projects of Datadog. <code>hallow licenses</code> prints their license.
        </p>
        <CodeBlock code={REF_LOG_TYPES_TOML} lang="toml" label="Settings, all but the first are optional" />
      </section>

      <section class="doc-section" id="windows-events">
        <h2>Windows Events</h2>
        <p>
          On Windows, Hallow reads Security, System, Application and every other channel as events arrive, each with
          its full text and its fields. After a restart it goes on where it stopped. To read Security, run the service as{' '}
          <code>LocalSystem</code>, or add its user to the group <strong>Event Log Readers</strong>. A channel that cannot
          be read is tried again every minute, and the others go on.
        </p>
        <CodeBlock code={REF_WINDOWS_EVENTS_TOML} lang="toml" label="Windows events, all but the first are optional" />
      </section>

      <section class="doc-section" id="search-any-field">
        <h2>Search by Any Field</h2>
        <p>
          Every field of a stored log can be searched, grouped and sorted by its name, in the console and with{' '}
          <code>hallow search</code>. That works for the fields that came with a log, for those in a log that is JSON,
          such as <code>flow.bytes_toserver</code>, and for <code>action="deny"</code> in a log that is plain text. Nothing has to be set up or indexed first.
        </p>
        <CodeBlock code={REF_SEARCH_FIELDS_SH} lang="sh" label="Search stored logs" />
      </section>

      <section class="doc-section" id="dest-wal-cb">
        <h2>Disk Buffer &amp; Circuit Breaker</h2>
        <p>
          Every destination in <code>[[destinations.destinations]]</code> runs on an isolated worker pool with bounded
          in-memory queues (<code>max_queue_bytes</code>), a lock-free <code>Closed</code> / <code>Open</code> /{' '}
          <code>HalfOpen</code> circuit breaker, and an optional disk buffer (WAL) with compressed, checksummed segments. Note that{' '}
          <code>max_queue_bytes</code> is specified as an integer byte count, while <code>wal_max_bytes</code> and{' '}
          <code>wal_segment_bytes</code> accept human sizes such as <code>"4GiB"</code> and <code>"16MiB"</code>.
        </p>
        <div class="callout callout-warn" role="note" aria-label="Default behavior during an outage">
          <div class="callout-title">Default behavior: during an outage, logs wait in memory</div>
          <p>
            Without a disk buffer, batches that cannot be sent wait in memory, up to <code>max_queue_bytes</code>. Then
            senders are slowed down until the destination is back. What waits in memory is lost if Hallow stops before
            that. One destination that is down also holds up the others on its route. Set{' '}
            <code>wal_mode = &quot;on_backpressure&quot;</code> (or <code>&quot;always&quot;</code>) with{' '}
            enough room (<code>wal_max_bytes</code>) to ride out longer outages, or{' '}
            <code>on_backpressure = &quot;drop&quot;</code> for a destination that must never hold up the others. Dropped
            logs are counted in <code>hallow_dest_dropped_events_total</code>.
          </p>
        </div>
        <CodeBlock code={REF_DESTINATIONS_WAL_TOML} lang="toml" label="[destinations] Disk Buffer & Circuit Breaker" />
        <p>
          The console turns the disk buffer on for each new connection, with 5 GiB on each machine. It is in{' '}
          <code>/var/lib/hallow/buffer</code>, or in <code>~/.local/state/hallow/buffer</code> when Hallow runs as a user
          who may not write there. <code>wal_dir</code> sets another folder. When the destination is back, the disk
          buffer empties while new logs keep coming, so old and new logs can arrive mixed. Set{' '}
          <code>concurrency = 1</code> to keep the order.
        </p>
        <p>
          Without <code>concurrency</code>, a destination gets 8 requests at a time, and up to 512 while it answers slowly
          and keeps up. When it says that is too much, or takes longer to answer, the number goes down.{' '}
          <code>hallow_dest_requests_at_once</code> shows the present number.
        </p>
        <p>
          In Kubernetes the buffer is in a volume of the pod, which outlives a crash but not an upgrade. Set{' '}
          <code>worker.state.hostPath</code> in the Helm chart to keep it on the node.
        </p>

        <h3>At-Least-Once Delivery, Splunk HEC Indexer Ack &amp; Error Handling</h3>
        <p>
          Hallow provides <strong>at-least-once delivery</strong> (not exactly-once): during downstream crashes,
          network partitions, or ack timeouts, an event may be delivered more than once. For <code>splunk_hec</code>{' '}
          destinations, Hallow stamps a stable indexed <code>fields.hallow_event_id</code> on every event that stays
          identical across retries and WAL replays so Splunk queries can measure and remove duplicates with{' '}
          <code>| stats count, dc(hallow_event_id)</code> or <code>| dedup hallow_event_id</code>.
        </p>
        <DataTable id="splunk-wal-modes-caption" caption="How unacked Splunk HEC batches behave under each wal_mode">
          <thead>
            <tr>
              <th scope="col"><code>wal_mode</code></th>
              <th scope="col">Splunk HEC Indexer Ack &amp; Crash Behavior</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row"><code>&quot;always&quot;</code> (+ <code>wal_sync_mode = &quot;fsync&quot;</code>)</th>
              <td>
                Every batch is persisted to the WAL before sending to Splunk HEC and its per-segment replay checkpoint
                advances only after <code>/services/collector/ack</code> returns <code>true</code>. Survives both
                Splunk crashes and Hallow <code>SIGKILL</code> without losing unacked batches (resends with the same{' '}
                <code>hallow_event_id</code>; at-least-once).
              </td>
            </tr>
            <tr>
              <th scope="row"><code>&quot;on_backpressure&quot;</code></th>
              <td>
                Healthy batches stream through RAM. If a batch waits longer than 250 ms because Splunk is slow, if Splunk
                returns <code>503</code>, or an indexer ack times out after retries, the batch goes to the WAL and stays
                there until acked. Note: an
                in-flight batch awaiting its first ack in RAM is not yet on disk if Hallow itself is{' '}
                <code>SIGKILL</code>&apos;d; use <code>wal_mode = &quot;always&quot;</code> when Hallow crash recovery
                for in-flight unacked batches is required.
              </td>
            </tr>
            <tr>
              <th scope="row"><code>&quot;off&quot;</code> (default)</th>
              <td>
                Batches wait in memory while the destination is down. When <code>max_queue_bytes</code> is full, senders
                are slowed down until it is back. A crash or restart loses what waits. With{' '}
                <code>on_backpressure = &quot;drop&quot;</code> and no <code>failover_to</code> or <code>dlq_uri</code>, a batch
                is dropped after <code>max_retries</code> (<code>hallow_dest_dropped_events_total</code>).
              </td>
            </tr>
          </tbody>
        </DataTable>
        <p>
          <strong>HTTP Error Routing:</strong> Permanent client rejections (<code>HTTP 400</code>, <code>413</code>,{' '}
          <code>422</code>) increment <code>hallow_dest_permanent_errors_total</code>, route to <code>dlq_uri</code>{' '}
          (or a bounded on-disk quarantine folder via <code>quarantine_dir</code> / <code>&lt;wal_dir&gt;/quarantine</code>{' '}
          when no DLQ is configured, counted in <code>hallow_dest_quarantined_events_total</code>), and advance the WAL
          segment checkpoint so a single malformed batch never blocks healthy traffic behind it. Authentication errors
          (<code>HTTP 401</code>, <code>403</code>) and missing upstream resources (<code>HTTP 404</code>, e.g., a
          missing ClickHouse table or database) increment <code>hallow_dest_auth_errors_total</code> /{' '}
          <code>hallow_dest_not_found_errors_total</code>, emit rate-limited error alerts, and stay in the WAL to retry
          once fixed. If <code>splunk_hec_ack_enabled = true</code> and the server returns <code>HTTP 200</code> without
          an <code>ackId</code>, Hallow logs a <code>splunk_hec_ack_config_error</code>, increments{' '}
          <code>hallow_dest_splunk_ack_config_errors_total</code>, and does not resend the already-accepted batch.
        </p>
        <p>
          <strong>WAL Full Backpressure &amp; Shared Routes:</strong> When a destination&apos;s on-disk WAL reaches{' '}
          <code>wal_max_bytes</code>, <code>on_backpressure = &quot;block&quot;</code> (default) stops accepting new
          batches and returns HTTP <code>503 Service Unavailable</code> (Splunk HEC) or <code>429 Too Many Requests</code>{' '}
          (OTLP/Datadog/Elastic/Loki) to the sender without ever evicting already-accepted WAL segments. On graceful
          shutdown while the WAL is full, already-accepted in-flight batches are still persisted to disk (temporarily
          exceeding <code>wal_max_bytes</code>) and replayed on restart; if that disk write fails, Hallow falls back to{' '}
          <code>dlq_uri</code> or counts the exact events in <code>hallow_dest_dropped_events_total</code> with an
          error log. Note that in <code>&quot;block&quot;</code> mode, a single destination with a full WAL causes
          Hallow to reject incoming logs for <strong>every</strong> destination sharing that fan-out or weighted route
          so no accepted data is dropped — set <code>on_backpressure = &quot;drop&quot;</code> on secondary or
          lower-priority destinations so a stalled secondary cannot block critical destinations. With{' '}
          <code>on_backpressure = &quot;drop&quot;</code>, Hallow evicts the oldest sealed segment to make room,
          increments <code>hallow_dest_wal_evicted_segments_total</code> and{' '}
          <code>hallow_dest_dropped_events_total</code> by the exact evicted event count, and emits a rate-limited{' '}
          <code>dest_events_dropped</code> error log.
        </p>

        <h3 id="fields-of-a-log">Fields of a Log</h3>
        <p>
          Besides time, severity, service and text, a log can have a host, a file, a pod, trace ids and other fields.
          On a route with <code>only_new = true</code>, the 10th, 100th and 1,000th log of a pattern also has{' '}
          <code>hallow.count</code>, the number of logs so far, and <code>hallow.pattern</code>. Where they go depends on
          the destination:
        </p>
        <DataTable id="log-fields-caption" caption="Where the other fields of a log go">
          <thead>
            <tr>
              <th scope="col">Destination Kind</th>
              <th scope="col">If You Set Nothing</th>
              <th scope="col">What You Can Set</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>
                <code>elastic_bulk</code>, <code>opensearch</code>, <code>webhook</code>, <code>sumo_logic</code>,{' '}
                <code>object_storage</code>, <code>redis</code>, <code>sqs</code>, <code>firehose</code>
              </td>
              <td>In the object <code>attributes</code></td>
              <td>Another name, or <code>&quot;.&quot;</code> to have them next to the text</td>
            </tr>
            <tr>
              <td><code>datadog_logs</code>, <code>gcp_logging</code></td>
              <td>Next to the text</td>
              <td>The name of an object</td>
            </tr>
            <tr>
              <td><code>splunk_hec</code></td>
              <td>In <code>fields</code> and <code>host</code></td>
              <td><code>format = &quot;json&quot;</code>: the event is a JSON object with all of the log</td>
            </tr>
            <tr>
              <td><code>loki</code></td>
              <td>Not sent</td>
              <td>
                <code>attributes_field = &quot;structured_metadata&quot;</code> (Loki 3), or{' '}
                <code>format = &quot;json&quot;</code>
              </td>
            </tr>
            <tr>
              <td><code>cloudwatch_logs</code>, <code>kafka</code>, <code>nats</code></td>
              <td>Not sent, only the text is</td>
              <td><code>format = &quot;json&quot;</code></td>
            </tr>
            <tr>
              <td><code>clickhouse</code></td>
              <td>Not sent</td>
              <td>
                The name of a <code>Map(String, String)</code> column, which the table must have, or{' '}
                <code>&quot;.&quot;</code> if it has a column for each field
              </td>
            </tr>
            <tr>
              <td>
                <code>azure_monitor</code>, <code>sentinel</code>, <code>snowflake</code>, <code>bigquery</code>
              </td>
              <td>Not sent</td>
              <td>The name of a column, which the table must have</td>
            </tr>
            <tr>
              <td><code>kinesis</code>, <code>pubsub</code>, <code>event_hubs</code></td>
              <td>Not sent</td>
              <td>The name of an object, or <code>&quot;.&quot;</code></td>
            </tr>
          </tbody>
        </DataTable>
        <p>
          <code>attributes_field</code> is the setting for this. <code>attributes_field = &quot;&quot;</code> leaves the
          fields out.
        </p>

        <h3 id="names-labels-dates">Names, Labels and Dates</h3>
        <p>
          <code>names</code> gives the time (<code>time</code>), the service (<code>service</code>), the severity
          (<code>severity</code>), the text (<code>text</code>) or any field another name in the JSON that a destination
          gets, so your dashboards keep working after a move. An empty name leaves it out. With the fields next to the
          text, Elasticsearch and OpenSearch get <code>service.name</code> and <code>log.level</code>, as from Elastic’s own
          agents. If a log has a field with the
          name of its time or its text already, that one is used.
        </p>
        <p>
          <code>severity_number</code> can have a name too: 17 for an error, as in OpenTelemetry. The time is a date, or a
          number since 1970 with <code>time_format = "seconds"</code> or <code>"milliseconds"</code>.
        </p>
        <p>
          <code>resource_field</code> puts the fields that say where a log is from, such as its service, machine and pod,
          into an object or a column of their own. For a ClickHouse table that the OpenTelemetry Collector made, set{' '}
          <code>resource_field = "ResourceAttributes"</code> and <code>attributes_field = "LogAttributes"</code>.{' '}
          <code>hallow migrate --from otel</code> writes all of this for you.
        </p>
        <CodeBlock code={REF_SHAPE_TOML} lang="toml" label="hallow.toml" />
        <p>
          <code>index</code>, <code>table</code>, <code>topic</code>, <code>source</code>, <code>sourcetype</code>, the
          values of <code>labels</code> and the folder of <code>object_storage</code> can have{' '}
          <code>{'${service}'}</code>, <code>{'${severity}'}</code>, the name of any field,{' '}
          <code>{'${date}'}</code> and <code>{'${time:%Y.%m.%d}'}</code> in them. The time is that of the log, in UTC. A
          field called <code>level</code>, <code>service</code>, <code>severity</code> or <code>date</code> is{' '}
          <code>{'${field:level}'}</code>.
          Each different value of a label is a stream of its own in Loki, so keep them few.
        </p>

        <h3>Send Stored Logs When an Alert Fires</h3>
        <p>
          Logs that a route with <code>only_new = true</code> held back are in the archive (<code>[cold_tap]</code>). To get
          them, press <strong>Send stored logs</strong> on the Connections page, or let your alert tool call this address as
          a webhook, with a key of the role <code>operator</code>:{' '}
          <code>POST /api/v1/stored/send?destination=NAME&amp;last=15m</code>. More settings are <code>service</code>,{' '}
          <code>min_severity</code> (0 to 24), <code>text</code> (a regular expression), <code>limit</code> (100,000, the
          newest first) and <code>all=true</code>, which also sends what the destination already has. On a leader,{' '}
          <code>group</code> and <code>worker</code> say which machines to ask. The rules, masking and sampling of now apply.
          Each machine sends only what it stored itself, so for a machine that is gone, choose{' '}
          <strong>Another place…</strong> in the console. The first, 10th and 100th log of a kind can arrive twice.
        </p>

        <h3 id="files-databases-queues">Files, Databases and Queues</h3>
        <p>
          <code>object_storage</code>, <code>redis</code>, <code>sqs</code> and <code>firehose</code> get each log as one
          line of JSON with its time, service, severity, text and all other fields. <code>format = "text"</code> sends only
          the text. <code>kafka</code> and <code>nats</code> send only the text unless you set{' '}
          <code>format = "json"</code>. <code>attributes_field</code> names the member with the other fields, and an empty
          name leaves them out.
        </p>
        <p>
          On AWS, Google Cloud and Azure, Hallow uses the role of the machine or pod. Elsewhere, put the key into{' '}
          <code>username</code> and the name of the variable with the secret into <code>password_env</code>.
        </p>
        <CodeBlock code={REF_STORES_TOML} lang="toml" label="hallow.toml" />
        <p>
          In an SQS queue whose name ends with <code>.fifo</code>, the logs of a service keep their order. Hallow sends one
          request after the other there, so a standard queue is faster.
        </p>
        <p>
          Make the table for <code>postgres</code> first. Hallow fills those of the columns below that are there, and the
          column <code>timestamp_ns</code>. Your own columns keep their default values.
        </p>
        <CodeBlock code={REF_POSTGRES_SQL} lang="text" label="Table in Postgres" />

        <h3 id="sumo-and-sentinelone">Sumo Logic and SentinelOne</h3>
        <p>
          <code>sumo_logic</code> (alias <code>sumologic</code>) sends logs to a Sumo Logic HTTP Source as one JSON
          object per line (<code>application/x-ndjson</code>), up to 1 MB (1,000,000 bytes) before compression, with{' '}
          <code>gzip</code> on by default. The code after <code>/receiver/v1/http/</code> in <code>endpoint</code> is
          treated as a secret and hidden in logs, errors, metrics, and the console. Pass optional metadata headers (
          <code>X-Sumo-Category</code>, <code>X-Sumo-Name</code>, <code>X-Sumo-Host</code>) through{' '}
          <code>extra_headers</code>. Metrics and traces are not supported.
        </p>
        <p>
          SentinelOne accepts Splunk HEC events with Bearer authentication: use <code>kind = &quot;splunk_hec&quot;</code>,{' '}
          <code>auth_mode = &quot;bearer&quot;</code>, and{' '}
          <code>https://ingest.&lt;region&gt;.sentinelone.net/services/collector/event</code> for regions{' '}
          <code>us1</code>, <code>ca1</code>, <code>eu1</code>, <code>ap1</code>, <code>aps1</code>, or{' '}
          <code>apse2</code>. A field named <code>logfile</code> makes SentinelOne drop the log; drop or rename it
          (for example with <code>names = &#123; logfile = &quot;&quot; &#125;</code>) if your logs carry one.
        </p>
        <CodeBlock code={REF_SUMO_SENTINELONE_TOML} lang="toml" label="Sumo Logic and SentinelOne in hallow.toml" />

        <h3 id="databricks">Databricks (Zerobus Ingest)</h3>
        <p>
          <code>databricks</code> sends logs, traces and metrics as OTLP protobuf over HTTP to Databricks Zerobus
          Ingest (up to 10 MB per request before compression; <code>gzip</code> is allowed). Set <code>endpoint</code>{' '}
          to the Zerobus host (<code>https://&lt;workspace-id&gt;.zerobus.&lt;region&gt;.cloud.databricks.com</code> or{' '}
          <code>.azuredatabricks.net</code> on Azure) and <code>table</code> to a three-part prefix{' '}
          <code>catalog.schema.prefix</code> — logs go to <code>..._otel_logs</code>, traces to{' '}
          <code>..._otel_spans</code> and metrics to <code>..._otel_metrics</code>.
        </p>
        <p>
          Create the Delta tables first; the SQL to create the logs table is in the Databricks documentation page{' '}
          <strong>Zerobus Ingest OpenTelemetry</strong>. Use a service principal granted <code>USE CATALOG</code> on
          the catalog, <code>USE SCHEMA</code> on the schema, and <code>MODIFY</code> and <code>SELECT</code> on the
          target tables. Set <code>oauth_token_url</code> to the workspace address (Hallow adds{' '}
          <code>/oidc/v1/token</code> when no path is given), along with <code>oauth_client_id</code> and{' '}
          <code>oauth_client_secret_env</code>.
        </p>
        <CodeBlock code={REF_DATABRICKS_TOML} lang="toml" label="hallow.toml" />

        <h3>Per-Destination Batching Defaults</h3>
        <p>
          Each destination combines routed OTLP batches independently inside its own worker pool until any of{' '}
          <code>batch_max_rows</code>, <code>batch_max_bytes</code>, or <code>batch_max_wait_ms</code> is reached, so
          one slow destination never stalls siblings. Memory held in an open batch counts directly against{' '}
          <code>max_queue_bytes</code> (exposed as <code>hallow_dest_open_batch_bytes</code>), open batches flush on
          graceful shutdown, WAL frames are checkpointed or deleted only after the combined request succeeds, and
          retries resend the exact same encoded bytes so ClickHouse tables with <code>insert_deduplicate</code> can
          deduplicate retries cleanly. Setting any field to <code>0</code> applies the vendor-safe default below (set{' '}
          <code>batch_max_rows = 1</code> to disable combining).
        </p>
        <DataTable id="dest-batch-defaults-caption" caption="Default per-destination batch limits and vendor caps">
          <thead>
            <tr>
              <th scope="col">Destination Kind</th>
              <th scope="col">Default Rows</th>
              <th scope="col">Default Bytes</th>
              <th scope="col">Max Wait</th>
              <th scope="col">Vendor Limit &amp; Rationale</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row"><code>clickhouse</code></th>
              <td><code>50,000</code></td>
              <td><code>10 MiB</code></td>
              <td><code>1,000 ms</code></td>
              <td>MergeTree performs best at 10k–100k rows/insert to prevent <code>Too many parts</code>.</td>
            </tr>
            <tr>
              <th scope="row"><code>snowflake</code>, <code>bigquery</code></th>
              <td><code>10,000</code></td>
              <td><code>8 MiB</code></td>
              <td><code>1,000 ms</code></td>
              <td>BigQuery <code>insertAll</code> hard limit is 10 MiB / 10k rows; leaves JSON headroom.</td>
            </tr>
            <tr>
              <th scope="row"><code>splunk_hec</code></th>
              <td><code>5,000</code></td>
              <td><code>2 MiB</code></td>
              <td><code>500 ms</code></td>
              <td>Keeps POSTs within Splunk HEC best-practice 1–5 MB sizing for low indexer ack latency.</td>
            </tr>
            <tr>
              <th scope="row"><code>elastic_bulk</code>, <code>opensearch</code></th>
              <td><code>5,000</code></td>
              <td><code>5 MiB</code></td>
              <td><code>500 ms</code></td>
              <td>Matches Elastic/OpenSearch 5–15 MB <code>_bulk</code> guidance; stays under AWS 10 MiB cap.</td>
            </tr>
            <tr>
              <th scope="row"><code>datadog_logs</code>, <code>datadog_series</code></th>
              <td><code>1,000</code></td>
              <td><code>4 MiB</code></td>
              <td><code>500 ms</code></td>
              <td>Datadog Logs v2 hard cap is 1,000 events and 5 MiB uncompressed per request.</td>
            </tr>
            <tr>
              <th scope="row"><code>loki</code>, <code>otlp_http</code>, <code>otlp_grpc</code>, <code>prom_remote_write</code></th>
              <td><code>2,000–2,048</code></td>
              <td><code>2 MiB</code></td>
              <td><code>500 ms</code></td>
              <td>Stays safely below standard 4 MiB gRPC / Loki distributor request ceilings.</td>
            </tr>
            <tr>
              <th scope="row"><code>databricks</code></th>
              <td><code>2,048</code></td>
              <td><code>2 MiB</code></td>
              <td><code>500 ms</code></td>
              <td>Databricks Zerobus Ingest hard cap is 10 MB uncompressed OTLP protobuf per request; supports <code>gzip</code>.</td>
            </tr>
            <tr>
              <th scope="row"><code>cloudwatch_logs</code>, <code>event_hubs</code>, <code>azure_monitor</code>, <code>sentinel</code></th>
              <td><code>1,000</code></td>
              <td><code>768 KiB</code></td>
              <td><code>500 ms</code></td>
              <td>Hard 1 MiB API payload limit across CloudWatch <code>PutLogEvents</code>, Azure Monitor, and Sentinel DCR.</td>
            </tr>
            <tr>
              <th scope="row"><code>kinesis</code></th>
              <td><code>500</code></td>
              <td><code>4 MiB</code></td>
              <td><code>500 ms</code></td>
              <td>AWS Kinesis <code>PutRecords</code> hard cap is 500 records and 5 MiB per call.</td>
            </tr>
            <tr>
              <th scope="row"><code>firehose</code></th>
              <td><code>500</code></td>
              <td><code>2 MiB</code></td>
              <td><code>500 ms</code></td>
              <td>Firehose takes 500 records and 4 MiB per call.</td>
            </tr>
            <tr>
              <th scope="row"><code>sqs</code></th>
              <td><code>80</code></td>
              <td><code>256 KiB</code></td>
              <td><code>500 ms</code></td>
              <td>SQS takes 10 messages per call, so this is eight calls.</td>
            </tr>
            <tr>
              <th scope="row"><code>object_storage</code></th>
              <td><code>100,000</code></td>
              <td><code>16 MiB</code></td>
              <td><code>10,000 ms</code></td>
              <td>A few large files cost less and are faster to read than many small ones.</td>
            </tr>
            <tr>
              <th scope="row"><code>postgres</code>, <code>redis</code></th>
              <td><code>2,000</code></td>
              <td><code>2 MiB</code></td>
              <td><code>500 ms</code></td>
              <td>One statement for each batch.</td>
            </tr>
            <tr>
              <th scope="row"><code>kafka</code>, <code>nats</code>, <code>syslog</code>, <code>splunk_s2s</code></th>
              <td><code>1,024–2,048</code></td>
              <td><code>512–768 KiB</code></td>
              <td><code>200 ms</code></td>
              <td>Respects default 1 MiB Kafka/NATS broker limits with low streaming flush latency.</td>
            </tr>
            <tr>
              <th scope="row"><code>webhook</code></th>
              <td><code>5,000</code></td>
              <td><code>1 MB</code></td>
              <td><code>250 ms</code></td>
              <td>Fits what nginx takes by default. After HTTP <code>413</code> the batch is split.</td>
            </tr>
            <tr>
              <th scope="row"><code>sumo_logic</code></th>
              <td><code>5,000</code></td>
              <td><code>768 KiB</code></td>
              <td><code>250 ms</code></td>
              <td>Hard cap of 1 MB (1,000,000 bytes) before compression; gzip on by default; logs only.</td>
            </tr>
            <tr>
              <th scope="row"><code>slack</code>, <code>pagerduty</code></th>
              <td><code>100</code></td>
              <td><code>192–256 KiB</code></td>
              <td><code>250 ms</code></td>
              <td>Tight webhook payload limits (Slack 256 KiB, PagerDuty 512 KiB) and fast alert delivery. Encoded payloads are checked against every vendor hard cap and split automatically; HTTP <code>400</code>/<code>413</code> on combined batches binary-splits down to original batches while keeping <code>hallow_event_id</code> stable.</td>
            </tr>
          </tbody>
        </DataTable>
      </section>

      <section class="doc-section" id="ha-leader">
        <h2>Active-Standby HA Leader</h2>
        <p>
          Run 2 or more <code>hallow leader</code> replicas pointing at the same S3, GCS, or Azure Blob prefix.
          Leadership is coordinated via atomic object-store Compare-and-Swap (<code>PutMode::Create</code> /{' '}
          <code>PutMode::Update</code>) with zero external databases (no etcd, ZooKeeper, or Postgres). Standby leaders
          automatically return <code>HTTP 307 Temporary Redirect</code> on mutating API calls and take over in{' '}
          <code>&lt; 5s</code> if the active leader is <code>SIGKILL</code>&apos;d (measured at{' '}
          <code>3,057 ms</code> on real AWS S3).
        </p>
        <CodeBlock code={REF_HA_LEADER_TOML} lang="toml" label="leader.toml [ha] & worker [control_plane]" />
      </section>

      <section class="doc-section" id="sign-in">
        <h2>Sign-In, Teams &amp; Company Login</h2>
        <p>
          The first start of <code>hallow leader</code> makes the account <code>admin</code> and prints its password.
          Under <strong>Settings</strong>, <strong>People</strong> in the console, add people and give each one a role and the worker groups they
          see, and make keys for machines and scripts. A machine puts its key in <code>[control_plane] auth_token_env</code>;
          that key can report in and fetch settings, and nothing else. <code>--reset-admin</code> gives <code>admin</code> a
          new password.
        </p>
        <p>
          With OpenID Connect or SAML, people use the company login instead. Allow{' '}
          <code>/api/v1/auth/oidc/callback</code> under your <code>public_url</code> at the login server, or give it the
          SAML metadata address <code>/api/v1/auth/saml/metadata</code>. Both are tested with Keycloak.
        </p>
        <CodeBlock code={REF_SIGN_IN_TOML} lang="toml" label="leader.toml [auth]" />
      </section>

      <section class="doc-section" id="safe-changes">
        <h2>Changing Settings From the Console</h2>
        <p>
          Under <strong>Connections</strong>, <strong>Which logs</strong> picks what a destination gets: all logs, only
          errors, some services, or the output of a rule. It writes the <a href="#routes">routes</a> for you.
        </p>
        <p>
          Every change is shown before it is sent: what is new, changed, gone and kept, with warnings when personal
          data would no longer be hidden or a destination would get nothing. Send it to all machines of a group or to
          some of them first, and undo it with one click.
        </p>
        <p>
          Packs and new connections add to the settings that are there. Destinations from the leader stand next to the
          ones in a machine&apos;s own file. When both have the same name, the one from the leader counts,
          and so do the leader&apos;s routes to it.{' '}
          <strong>Stop</strong> on the Connections page writes <code>enabled = false</code>, and{' '}
          <strong>Start</strong> takes it away. On a machine without a leader, the console can save a change to{' '}
          <code>hallow.toml</code>. Your comments stay, and the file from before is kept as{' '}
          <code>hallow.toml.previous</code>.
        </p>
        <CodeBlock code={REF_SAFE_CHANGES_TOML} lang="toml" label="Settings of a worker group" />
      </section>

      <section class="doc-section" id="ai-assistants">
        <h2>AI Assistants (MCP)</h2>
        <p>
          A leader, and a machine on its own, is an MCP server at <code>/mcp</code>. Your assistant can ask it what is
          wrong, search the archive, watch live logs, find what costs most, try rules, and plan and make a change.
        </p>
        <p>
          Under <strong>Settings</strong>, <strong>Keys</strong>, press <strong>Add a key</strong> and give the settings it shows to your
          assistant. The key decides what the assistant sees and may do: <code>viewer</code> only looks,{' '}
          <code>operator</code> can also send stored logs, <code>editor</code> can also change settings. Start with a
          viewer. Everything that changes something is in the change log. On a machine without a leader, the key is its{' '}
          <code>admin_auth_token</code>.
        </p>
        <p>
          Anyone can write text into a log, also text that wants to steer an assistant. Hallow tells the assistant not to
          follow it, but only a key that cannot change anything is a safe limit.
        </p>
        <CodeBlock code={REF_ASSISTANT_JSON} lang="json" label="Settings of the assistant" />
      </section>

      <section class="doc-section" id="secrets">
        <h2>Secrets From Vault</h2>
        <p>
          Any setting can say where its secret is: <code>vault://path#key</code> for Vault and OpenBao,{' '}
          <code>aws-sm://name#key</code>, <code>aws-kms://ciphertext</code>, <code>k8s-secret://namespace/name/key</code>{' '}
          or <code>env://NAME</code>. If one cannot be read, Hallow does not start and says why. Tokens and passwords of
          destinations are read again every five minutes and when the destination refuses them, so a new one works
          without a restart. The others are read at start and reload. <code>hallow doctor</code> checks that they can be
          read.
        </p>
        <CodeBlock code={REF_SECRETS_TOML} lang="toml" label="[secrets]" />
      </section>

      <section class="doc-section" id="io-uring">
        <h2>Optional Linux io_uring Registered-Buffer Transport</h2>
        <p>
          Compiled on Linux with <code>--features io-uring</code> (still <code>#![forbid(unsafe_code)]</code>), Hallow
          runs Syslog UDP/TCP, StatsD UDP/TCP, and NetFlow UDP loops on kernel-registered fixed buffers (
          <code>IORING_REGISTER_BUFFERS</code>). If <code>RLIMIT_MEMLOCK</code> is too low, Hallow falls back cleanly to
          owned ring buffers and reports readiness via <code>hallow doctor</code> and Prometheus{' '}
          <code>hallow_transport_backend</code>.
        </p>
        <CodeBlock code={REF_IO_URING_TOML} lang="toml" label="[io_uring] configuration" />
      </section>

      <section class="doc-section" id="compat-policy">
        <h2>v0.x Compatibility Policy</h2>
        <p>
          Full contract:{' '}
          <a href={`${REPO_URL}/blob/main/docs/COMPATIBILITY_POLICY.md`} target="_blank" rel="noreferrer">
            docs/COMPATIBILITY_POLICY.md
          </a>
          . Even prior to <code>v1.0.0</code>, production configuration, cold Parquet archives, Prometheus metrics, and{' '}
          <code>/api/v1/*</code> APIs follow strict stability and deprecation windows.
        </p>
        <DataTable id="compat-policy-caption" caption="Hallow v0.x stability and upgrade guarantees">
          <thead>
            <tr>
              <th scope="col">Surface</th>
              <th scope="col">v0.x Policy</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <th scope="row">TOML Configuration (<code>hallow.toml</code>, <code>leader.toml</code>)</th>
              <td>
                Strict <code>deny_unknown_fields</code> parsing enforced in CI via{' '}
                <code>cargo test --test schema_parity</code> against <code>hallow-config.schema.json</code>. Additive by
                default; any rename or removal keeps a legacy alias for at least <strong>2 minor releases</strong> (or
                90 days).
              </td>
            </tr>
            <tr>
              <th scope="row">Cold Zstd Parquet &amp; Disk Buffer Formats</th>
              <td>
                Canonical Logs &amp; Traces Parquet columns and Arrow types are immutable (future columns append as
                nullable only). <code>hallow replay</code> and the disk buffer remain forward-compatible across
                every <code>v0.x</code> upgrade.
              </td>
            </tr>
            <tr>
              <th scope="row">Prometheus Metrics &amp; REST API (<code>/api/v1/*</code>)</th>
              <td>
                <code>/healthz</code>, <code>/readyz</code>, <code>/metrics</code>, <code>/-/reload</code>,{' '}
                <code>hallow_*</code> metric families, and <code>/api/v1/*</code> endpoints stay backwards-compatible;
                breaking payloads require <code>/api/v2/*</code> with at least <strong>2 minor releases</strong> of{' '}
                <code>v1</code> overlap.
              </td>
            </tr>
            <tr>
              <th scope="row">CLI Exit Codes &amp; Packaging Lockstep</th>
              <td>
                Exit codes <code>0</code> (success), <code>1</code> (runtime/doctor/replay failure), <code>2</code>{' '}
                (usage/config validation error). Rust MSRV <code>1.97+</code> (<code>edition = "2024"</code>); release
                CI verifies tag parity across <code>Cargo.toml</code>, Helm <code>Chart.yaml</code>, and multi-arch
                Distroless images.
              </td>
            </tr>
          </tbody>
        </DataTable>
      </section>
    </article>
  );
}

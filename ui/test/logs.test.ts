import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  countSearch,
  histogramFrom,
  withNewestFirst,
  addFieldToQuery,
  buildEntriesExport,
  buildHistogram,
  buildStatsExport,
  buildTimechartModel,
  entryFromHit,
  entryFromLive,
  escapeCsvCell,
  fieldsOf,
  fmtClockNs,
  fmtFullDateTimeNs,
  fmtLogCount,
  formatFieldTerm,
  getStatsColumns,
  matchesLivePredicates,
  parseBodyFields,
  parseLiveInput,
  shortUrlPreview,
  similarQuery,
  splitSearchInput,
  timeBoundsNs,
  toRfc4180Csv,
  validateAlertInput,
} from '../src/logs.ts';

test('time bounds compute nanosecond starts and validate custom ranges', () => {
  const now = 1_800_000_000_000;
  assert.deepEqual(timeBoundsNs('live', now), {});

  const hour = timeBoundsNs('1h', now);
  assert.equal(hour.fromNs, '1799996400000000000');
  assert.equal(hour.toNs, undefined);
  assert.equal(hour.fromMs, now - 3_600_000);
  assert.equal(hour.toMs, now);

  const custom = timeBoundsNs('custom', now, '2026-12-31T10:00:00Z', '2026-12-31T10:30:00Z');
  assert.equal(custom.error, undefined);
  assert.equal(custom.fromNs, `${Date.parse('2026-12-31T10:00:00Z')}000000`);
  assert.equal(custom.toNs, `${Date.parse('2026-12-31T10:30:00Z')}000000`);

  const inverted = timeBoundsNs('custom', now, '2026-12-31T11:00:00Z', '2026-12-31T10:00:00Z');
  assert.ok(inverted.error);

  const badDate = timeBoundsNs('custom', now, 'not-a-date', '');
  assert.ok(badDate.error);
});

test('timestamps and counts format cleanly in plain English', () => {
  const tsMs = Date.UTC(2026, 11, 31, 10, 42, 36, 118);
  const tsNs = tsMs * 1_000_000 + 500_000;
  assert.equal(fmtClockNs(tsNs), '10:42');
  assert.equal(fmtClockNs(tsNs, true), '31 Dec, 10:42');
  assert.equal(fmtFullDateTimeNs(tsNs), '31 December 2026, 10:42:36.118');
  assert.equal(fmtLogCount(0), '0 logs');
  assert.equal(fmtLogCount(1), '1 log');
  assert.equal(fmtLogCount(4200), '4,200 logs');
  assert.equal(fmtLogCount(12_000_000), '12 million logs');
});

test('search input splits bare words, field predicates, regexes, and pipes', () => {
  assert.deepEqual(splitSearchInput(''), { query: '', bodyRegex: '' });
  assert.deepEqual(splitSearchInput('timeout'), { query: '', bodyRegex: 'timeout' });
  assert.deepEqual(splitSearchInput('connection refused'), {
    query: '',
    bodyRegex: 'connection refused',
  });
  assert.deepEqual(splitSearchInput('timeout|status=50[0-9]'), {
    query: '',
    bodyRegex: 'timeout|status=50[0-9]',
  });
  assert.deepEqual(splitSearchInput('action=deny'), { query: 'action=deny', bodyRegex: '' });
  assert.deepEqual(splitSearchInput('service=fortigate action="deny"'), {
    query: 'service=fortigate action="deny"',
    bodyRegex: '',
  });
  assert.deepEqual(splitSearchInput('service=shipping "[GetQuote] received request"'), {
    query: 'service=shipping',
    bodyRegex: '\\[GetQuote\\] received request',
  });
  assert.deepEqual(
    splitSearchInput('service=checkout* | stats count(), avg(duration_ms) by service | sort -count'),
    {
      query: 'service=checkout* | stats count(), avg(duration_ms) by service | sort -count',
      bodyRegex: '',
    },
  );
  assert.deepEqual(splitSearchInput('| timechart span=1m count() by service'), {
    query: '| timechart span=1m count() by service',
    bodyRegex: '',
  });
  assert.deepEqual(splitSearchInput('rpc error: (503'), {
    query: '',
    bodyRegex: 'rpc error: \\(503',
  });
});

test('field terms quote when needed and insert before pipes without duplicates', () => {
  assert.equal(formatFieldTerm('action', 'deny'), 'action=deny');
  assert.equal(formatFieldTerm('user', 'hidden email'), 'user="hidden email"');

  assert.equal(addFieldToQuery('', 'action=deny'), 'action=deny');
  assert.equal(addFieldToQuery('action=deny', 'action=deny'), 'action=deny');
  assert.equal(
    addFieldToQuery('| stats count() by service', 'action=deny'),
    'action=deny | stats count() by service',
  );
  assert.equal(
    addFieldToQuery('service=fortigate | limit 20', 'action=deny'),
    'service=fortigate action=deny | limit 20',
  );
});

test('live filter parses service, severity, field predicates, and free text', () => {
  const parsed = parseLiveInput('service=fortigate severity>=WARN action=deny timeout');
  assert.equal(parsed.service, 'fortigate');
  assert.equal(parsed.severity, 13);
  assert.equal(parsed.text, 'timeout');
  assert.deepEqual(parsed.predicates, [{ key: 'action', op: '=', value: 'deny' }]);

  const entry = entryFromLive({
    seq: 1,
    timestamp_ns: 1_700_000_000_000_000_000,
    signal: 'logs',
    service: 'fortigate',
    severity: 13,
    body: 'srcip=10.0.2.141 action="deny" user="hidden email"',
    raw_bytes: 50,
    attributes: { devname: 'fw-01' },
  });
  assert.equal(matchesLivePredicates(entry, parsed.predicates), true);
  assert.equal(
    matchesLivePredicates(entry, [{ key: 'action', op: '=', value: 'accept' }]),
    false,
  );
  assert.equal(
    matchesLivePredicates(entry, [{ key: 'devname', op: '=', value: 'fw-*' }]),
    true,
  );
});

test('body field parsing and side-panel fields extract structured attributes and KV pairs', () => {
  assert.deepEqual(
    parseBodyFields('srcip=10.0.2.141 action="deny" user="hidden email"'),
    [
      ['srcip', '10.0.2.141'],
      ['action', 'deny'],
      ['user', 'hidden email'],
    ],
  );
  assert.deepEqual(parseBodyFields('{"event":"payment_failed","retries":3}'), [
    ['event', 'payment_failed'],
    ['retries', '3'],
  ]);

  const entry = entryFromHit(
    {
      signal: 'logs',
      timestamp_ns: 1_700_000_000_000_000_000,
      service_name: 'fortigate',
      severity_number: 13,
      severity_text: 'WARN',
      trace_id: '',
      span_id: '',
      span_name: '',
      duration_ns: 0,
      status_code: 0,
      body: 'srcip=10.0.2.141 action="deny" service="HTTPS"',
      attributes_json: '{"devname":"fw-01"}',
      source_file: '/var/lib/hallow/01.parquet',
    },
    0,
  );
  const fields = fieldsOf(entry);
  assert.ok(fields.some((f) => f.key === 'devname' && f.filterExpr === 'devname=fw-01'));
  assert.ok(fields.some((f) => f.key === 'action' && f.filterExpr === 'action=deny'));
  assert.ok(fields.some((f) => f.key === 'file' && f.filterExpr === ''));
});

test('similarQuery builds service and leading text prefix', () => {
  const q = similarQuery({
    signal: 'logs',
    service: 'checkout',
    body: 'could not charge the card: rpc error: code = Unavailable desc = connection refused',
  });
  assert.equal(q, 'service=checkout "could not charge the card: rpc error:"');
});

test('histogram counts total logs and error logs per time bucket', () => {
  const baseMs = 1_700_000_000_000;
  const e1 = entryFromLive({
    seq: 1,
    timestamp_ns: (baseMs + 12_000) * 1_000_000,
    signal: 'logs',
    service: 'frontend',
    severity: 9,
    body: 'ok',
    raw_bytes: 2,
    attributes: {},
  });
  const e2 = entryFromLive({
    seq: 2,
    timestamp_ns: (baseMs + 15_000) * 1_000_000,
    signal: 'logs',
    service: 'checkout',
    severity: 17,
    body: 'failed',
    raw_bytes: 6,
    attributes: {},
  });
  const hist = buildHistogram([e1, e2], 10, baseMs, baseMs + 100_000);
  assert.equal(hist.bars.length, 10);
  assert.equal(hist.maxTotal, 2);
  assert.equal(hist.bars[1].total, 2);
  assert.equal(hist.bars[1].errors, 1);
});

test('CSV and JSON exports follow RFC 4180 and stats column order', () => {
  assert.equal(escapeCsvCell('a,b'), '"a,b"');
  assert.equal(escapeCsvCell('say "hi"'), '"say ""hi"""');
  assert.equal(toRfc4180Csv(['a', 'b'], [['1', 'x,y']]), 'a,b\r\n1,"x,y"\r\n');

  const stats = [
    { group_keys: { service: 'checkout' }, values: { avg_ms: 12.5 }, count: 4 },
  ];
  assert.deepEqual(getStatsColumns(stats), {
    groupCols: ['service'],
    valueCols: ['avg_ms'],
    showStandaloneCount: true,
  });
  assert.equal(
    buildStatsExport(stats, 'csv'),
    'service,count,avg_ms\r\ncheckout,4,12.5\r\n',
  );

  const entry = entryFromLive({
    seq: 1,
    timestamp_ns: 1_700_000_000_000_000_000,
    signal: 'logs',
    service: 'frontend',
    severity: 13,
    body: 'hello, "world"',
    raw_bytes: 14,
    attributes: {},
  });
  const csv = buildEntriesExport([entry], 'csv');
  assert.match(csv, /^timestamp_ns,timestamp_utc,service,severity,body,/);
  assert.match(csv, /"hello, ""world"""/);
  const json = JSON.parse(buildEntriesExport([entry], 'json')) as Array<{ service: string }>;
  assert.equal(json[0].service, 'frontend');
});

test('timechart model builds stacked and grouped geometry', () => {
  const buckets = [
    { bucket_start_ns: 1_700_000_000_000_000_000, series: 'a', count: 5, value: 5 },
    { bucket_start_ns: 1_700_000_000_000_000_000, series: 'b', count: 3, value: 3 },
  ];
  const stacked = buildTimechartModel(buckets, 'stacked');
  assert.ok(stacked);
  assert.equal(stacked.bars.length, 2);
  assert.equal(stacked.yMax, 10);

  const grouped = buildTimechartModel(buckets, 'grouped');
  assert.ok(grouped);
  assert.equal(grouped.yMax, 5);
});

test('alert validation catches missing fields and invalid URLs', () => {
  const ok = validateAlertInput({
    name: 'Checkout errors',
    source: 's3://bucket/hallow',
    metricField: 'rows_matched',
    threshold: '5',
    intervalSecs: '60',
    lookbackSecs: '300',
    cooldownSecs: '300',
    notifyUrl: 'https://hooks.slack.com/services/T/B/X',
  });
  assert.deepEqual(ok, {});

  const bad = validateAlertInput({
    name: '',
    source: '',
    metricField: '',
    threshold: 'abc',
    intervalSecs: '0',
    lookbackSecs: '-1',
    cooldownSecs: '-5',
    notifyUrl: 'ftp://example.com',
  });
  assert.ok(bad.name);
  assert.ok(bad.source);
  assert.ok(bad.metric_field);
  assert.ok(bad.threshold);
  assert.ok(bad.interval_secs);
  assert.ok(bad.lookback_secs);
  assert.ok(bad.cooldown_secs);
  assert.ok(bad.notify_url);
  assert.equal(shortUrlPreview('https://hooks.slack.com/services/abc'), 'hooks.slack.com/services/abc');
});

test('the newest logs come first, when nobody asked for another order', () => {
  assert.equal(withNewestFirst(''), '| sort -timestamp');
  assert.equal(withNewestFirst('service=api'), 'service=api | sort -timestamp');
  assert.equal(withNewestFirst('| stats count() by service'), '| stats count() by service');
});

test('the chart counts all logs that a search finds', () => {
  const minute = 60_000;
  assert.deepEqual(countSearch('service=api timeout | sort -duration_ms', 0, 15 * minute), {
    query: 'service=api | timechart span=10s count() by severity',
    bodyRegex: 'timeout',
    spanMs: 10_000,
  });
  assert.equal(countSearch('', 0, 7 * 24 * 60 * minute).spanMs, 6 * 60 * minute);
  const start = 1_800_000_000_000;
  const chart = histogramFrom(
    [
      { bucket_start_ns: start * 1e6, series: 'INFO', count: 90, value: 90 },
      { bucket_start_ns: start * 1e6, series: 'ERROR', count: 10, value: 10 },
      { bucket_start_ns: (start + 2 * minute) * 1e6, series: 'WARN', count: 5, value: 5 },
    ],
    minute,
    start,
    start + 3 * minute,
  );
  assert.deepEqual(chart.bars.map((b) => [b.total, b.errors]), [[100, 10], [0, 0], [5, 0]]);
  assert.equal(chart.maxTotal, 100);
});

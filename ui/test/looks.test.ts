import assert from 'node:assert/strict';
import test from 'node:test';
import { looksOf } from '../src/looks.ts';

const nothing = { problems: [], connections: [], machines: [], version: '', savings: [] };
const splunk = { name: 'splunk', failing: 0, problem: '', lost: 0, waiting: 0 };

test('nothing needs a look when all is well', () => {
  assert.deepEqual(looksOf({ ...nothing, connections: [splunk] }), []);
});

test('the worst comes first', () => {
  const looks = looksOf({
    ...nothing,
    connections: [{ ...splunk, waiting: 3 }, { ...splunk, name: 'loki', lost: 1 }],
    machines: [{ worker_id: 'web-3', hallow_version: '0.30.0' }],
    version: '0.31.0',
  });
  assert.deepEqual(looks.map((l) => l.title), [
    '1 log for loki lost',
    '3 logs for splunk set aside',
    'web-3 runs another version',
  ]);
  assert.deepEqual(looks[2].to, { page: 'settings', sub: 'updates' });
});

test('a connection that fails is not said twice', () => {
  const failing = { ...splunk, failing: 1, problem: 'connection refused' };
  assert.equal(looksOf({ ...nothing, connections: [failing] }).length, 1);
  const problem = { id: 'a', title: 'splunk gets no logs', detail: 'connection refused', severity: 'critical' as const };
  assert.deepEqual(
    looksOf({ ...nothing, problems: [problem], connections: [failing] }).map((l) => l.id),
    ['problem a'],
  );
});

test('without a full copy, that is an idea', () => {
  const group = { group: '', machines: 1, seconds: 60, logs_a_day: 1, bytes_a_day: 1, archived: false, destinations: [], kinds: [] };
  assert.deepEqual(looksOf({ ...nothing, savings: [group] }).map((l) => l.id), ['copy']);
});

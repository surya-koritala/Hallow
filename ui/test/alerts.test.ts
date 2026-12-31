import assert from 'node:assert/strict';
import { test } from 'node:test';
import { MUTES, PROGRAMS, programOf, whatWas } from '../src/alerts.ts';

test('whatWas explains every alert kind in plain words', () => {
  assert.equal(
    whatWas({ problem: 'machine', machines: ['web-1'], destination: '', group: 'prod' }),
    'web-1 did not report',
  );
  assert.equal(
    whatWas({ problem: 'machine', machines: ['web-1', 'web-2'], destination: '', group: 'prod' }),
    '2 machines did not report',
  );
  assert.equal(
    whatWas({ problem: 'destination', machines: [], destination: 'splunk', group: 'prod' }),
    'Nothing got through to splunk',
  );
  assert.equal(
    whatWas({ problem: 'refused', machines: [], destination: 'datadog', group: 'prod' }),
    'datadog refused some logs',
  );
  assert.equal(
    whatWas({ problem: 'lost', machines: [], destination: 'loki', group: 'prod' }),
    'Logs for loki got lost',
  );
  assert.equal(
    whatWas({ problem: 'settings', machines: ['web-3'], destination: '', group: 'prod' }),
    'web-3 did not take the new settings',
  );
  assert.equal(
    whatWas({ problem: 'upgrade', machines: ['web-2'], destination: '', group: 'prod' }),
    'The upgrade of prod stopped at web-2',
  );
  assert.equal(
    whatWas({ problem: 'loop', machines: [], destination: 'planner', group: 'prod' }),
    'planner repeated the same call',
  );
  assert.equal(
    whatWas({ problem: 'loop', machines: [], destination: '', group: 'prod' }),
    'An agent repeated the same call',
  );
});

test('program lookup finds every supported channel and mute durations increase', () => {
  for (const p of PROGRAMS) {
    assert.equal(programOf(p.id).title, p.title);
  }
  assert.equal(programOf('pagerduty').address, '');
  assert.equal(programOf('pagerduty').key, 'Integration key');
  for (let i = 1; i < MUTES.length; i += 1) {
    assert.ok(MUTES[i].minutes > MUTES[i - 1].minutes);
  }
});

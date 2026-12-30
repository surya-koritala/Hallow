import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sentText, startNs, storedPath } from '../src/stored.ts';

const ask = {
  destination: 'splunk',
  group: '',
  last: '15m',
  service: '',
  severity: 0,
  text: '',
  all: false,
};

test('the address only has what was asked for', () => {
  assert.equal(storedPath(ask), '/api/v1/stored/send?destination=splunk&last=15m');
  const more = { ...ask, group: 'eu 1', service: ' pay* ', severity: 17, text: 'a&b', all: true };
  assert.equal(
    storedPath(more),
    '/api/v1/stored/send?group=eu+1&destination=splunk&last=15m&service=pay*&min_severity=17&text=a%26b&all=true',
  );
});

test('a search starts so many minutes ago, or has no start', () => {
  assert.equal(startNs(1_800_000_000_000, 60), '1799996400000000000');
  assert.equal(startNs(1_800_000_000_000, 0), undefined);
});

test('the answer says what happened', () => {
  const text = (report: Parameters<typeof sentText>[0]) => sentText(report).text;
  assert.equal(text({ sent: 1 }), 'Sent 1 log');
  assert.equal(text({ sent: 1200, already_sent: 1 }), 'Sent 1,200 logs, 1 log had arrived before');
  assert.equal(text({ already_sent: 7 }), 'Nothing to send, 7 logs had arrived before');
  assert.equal(text({}), 'No stored logs fit');
  assert.equal(text({ running: true }), 'Still sending, it goes on in the background');
  const partly = sentText({ sent: 5, failed: 2, machines: 3, answered: 2 });
  assert.equal(partly.text, 'Sent 5 logs, 2 logs could not be sent, 1 of 3 machines did not answer');
  assert.equal(partly.isError, true);
  assert.equal(sentText({ sent: 5, machines: 3, answered: 3 }).isError, false);
});

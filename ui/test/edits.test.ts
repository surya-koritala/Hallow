import assert from 'node:assert/strict';
import test from 'node:test';
import {
  applied,
  secondsOf,
  valueAt,
  valueEdit,
  wholeAmount,
  withEdit,
  withValue,
} from '../src/edits.ts';
import { readToml } from '../src/toml.ts';

const FILE = `# Our settings
[pii]
enabled = true
detect_phone = true # asked for by legal

[logs]
quiet_after = "10m"
`;

test('a value is found, and put where nothing was', () => {
  const all = readToml(FILE);
  assert.equal(valueAt(all, ['pii', 'enabled']), true);
  assert.equal(valueAt(all, ['cold_tap', 'enabled']), undefined);
  assert.deepEqual(withValue({}, ['a', 'b'], 1), { a: { b: 1 } });
  assert.deepEqual(withValue({ a: { b: 1 } }, ['a', 'b'], undefined), { a: {} });
});

test('changes keep the comments and everything else', () => {
  const edits = [
    valueEdit('personal-data', [[['pii', 'detect_phone'], false, false]], 'Phone numbers'),
    valueEdit('sent', [[['logs', 'quiet_after'], '1h', '10m']], 'Quiet'),
  ];
  const out = applied(FILE, edits);
  assert.match(out, /# Our settings/);
  assert.match(out, /detect_phone = false # asked for by legal/);
  assert.match(out, /quiet_after = "1h"/);
});

test('a later change of the same takes the place of the first', () => {
  const quiet = (v: string) => valueEdit('sent', [[['logs', 'quiet_after'], v, '10m']], v);
  const one = withEdit(FILE, [], quiet('1h'));
  const two = withEdit(FILE, one, quiet('2h'));
  assert.deepEqual(two.map((e) => e.text), ['2h']);
  assert.deepEqual(withEdit(FILE, two, quiet('10m')), []);
});

test('what is usual is not written when nothing was set', () => {
  const on = valueEdit('personal-data', [[['pii', 'detect_email'], true, true]], 'Email');
  assert.equal(on.apply(FILE), FILE);
  assert.deepEqual(withEdit(FILE, [], on), []);
});

test('values that belong together are one change', () => {
  const edit = valueEdit(
    'full-copy',
    [
      [['cold_tap', 'enabled'], true, false],
      [['cold_tap', 'spool_dir'], '/var/lib/hallow/spool', ''],
    ],
    'Full copy on',
  );
  const all = readToml(edit.apply(FILE));
  assert.deepEqual({ ...Object(all.cold_tap) }, { enabled: true, spool_dir: '/var/lib/hallow/spool' });
  assert.equal(withEdit(FILE, [], edit).length, 1);
});

test('times are read as in the settings file', () => {
  assert.equal(secondsOf('10m'), 600);
  assert.equal(secondsOf('1h30m'), 5400);
  assert.equal(secondsOf('500ms'), 0.5);
  assert.equal(secondsOf('soon'), undefined);
  assert.equal(secondsOf(''), undefined);
});

test('an amount is written in whole numbers', () => {
  const sizes = ['KiB', 'MiB', 'GiB', 'TiB'].map((unit, i) => ({ unit, size: 1024 ** (i + 1) }));
  assert.equal(wholeAmount(1.5 * 1024 ** 3, sizes), '1536MiB');
  assert.equal(wholeAmount(1024 ** 4, sizes), '1024GiB');
  assert.equal(wholeAmount(2 * 1024 ** 3, sizes), '2GiB');
  assert.equal(wholeAmount(100, sizes), '1KiB');
  const times = [
    { unit: 'ms', size: 0.001 },
    { unit: 's', size: 1 },
    { unit: 'm', size: 60 },
  ];
  assert.equal(wholeAmount(0.1, times), '100ms');
  assert.equal(wholeAmount(90, times), '90s');
  assert.equal(wholeAmount(120, times), '2m');
});

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  USUAL,
  clickhouseTable,
  fieldPlaces,
  lookLines,
  lookOf,
  wrongLine,
  type Look,
} from '../src/shape.ts';
import { readToml } from '../src/toml.ts';

const entry = (kind: string, isJson: boolean, look: Partial<Look>) =>
  JSON.parse(JSON.stringify(readToml(lookLines(kind, isJson, { ...USUAL, ...look }).join('\n'))));

test('the usual look needs no settings', () => {
  for (const kind of ['elastic_bulk', 'loki', 'splunk_hec', 'kafka', 'clickhouse', 'slack']) {
    assert.deepEqual(lookLines(kind, true, USUAL), []);
  }
});

test('a look is the same after it was saved', () => {
  const look: Look = {
    fields: '.',
    names: 'text = message\nhost.name = host\nservice =',
    labels: '',
    source: '',
    sourcetype: '',
    resource: 'resource',
    time: 'seconds',
    isUpToToken: false,
  };
  const saved = entry('elastic_bulk', false, look);
  assert.deepEqual(saved, {
    attributes_field: '.',
    resource_field: 'resource',
    names: { text: 'message', 'host.name': 'host', service: '' },
    time_format: 'seconds',
  });
  assert.deepEqual(lookOf(saved), { ...look, names: `${look.names} ` });
  assert.deepEqual(entry('elastic_bulk', false, lookOf(saved)), saved);
});

test('each tool gets only the settings that it has', () => {
  const all = { names: 'text = m', labels: 'app = ${service}', source: 's', sourcetype: 't' };
  assert.deepEqual(entry('loki', false, all), { labels: { app: '${service}' } });
  const names = { text: 'm' };
  assert.deepEqual(entry('splunk_hec', false, all), { names, sourcetype: 't', source: 's' });
  const bare = { attributes_field: '', sourcetype: 't', source: 's' };
  assert.deepEqual(entry('splunk_hec', false, { ...all, fields: 'none' }), bare);
  assert.deepEqual(entry('kafka', false, { ...all, time: 'seconds' }), {});
  assert.equal(lookOf({ time_format: 'iso' }).time, '');
  assert.deepEqual(entry('kafka', true, all), { names });
});

test('the token of Splunk can decide', () => {
  const saved = entry('splunk_hec', false, { sourcetype: 'web', isUpToToken: true });
  assert.deepEqual(saved, { sourcetype: 'web', source: '' });
  assert.deepEqual(entry('splunk_hec', false, lookOf(saved)), saved);
  assert.deepEqual(entry('splunk_hec', false, lookOf({ sourcetype: 'web' })), { sourcetype: 'web' });
});

test('a table in ClickHouse can have a column for each field', () => {
  const own = { attributes_field: '.', names: { text: 'message' } };
  assert.deepEqual(entry('clickhouse', false, { fields: '.', names: 'text = message' }), own);
  assert.deepEqual(entry('clickhouse', false, lookOf(own as never)), own);
  const collector = { attributes_field: 'LogAttributes', resource_field: 'ResourceAttributes' };
  assert.deepEqual(entry('clickhouse', false, lookOf(collector)), collector);
  assert.deepEqual(entry('loki', false, { resource: 'x' }), {});
});

test('a place that went away with the form of the messages is not saved', () => {
  assert.deepEqual(entry('kafka', false, { fields: '.' }), {});
  assert.deepEqual(entry('kafka', true, { fields: 'none' }), { attributes_field: '' });
  assert.deepEqual(entry('clickhouse', false, { fields: 'more' }), { attributes_field: 'more' });
  assert.deepEqual(fieldPlaces('webhook', false, 'extra')[2], [
    'extra',
    'In an object called extra',
  ]);
  assert.deepEqual(fieldPlaces('sumo_logic', false, 'usual'), fieldPlaces('webhook', false, 'usual'));
});

test('a line without a name is found', () => {
  assert.equal(wrongLine('a = b\n\nc\n'), 'c');
  assert.equal(wrongLine('= b'), '= b');
  assert.equal(wrongLine('a ='), undefined);
});

test('the table for ClickHouse has a column for the fields only if they go there', () => {
  const usual = clickhouseTable('logs', USUAL);
  assert.match(usual, /^CREATE TABLE logs \(\n {2}timestamp_ns UInt64,/);
  assert.doesNotMatch(usual, /Map/);
  assert.match(clickhouseTable('logs', { ...USUAL, fields: 'attributes' }), /attributes Map\(String, String\)\n\)/);
  for (const own of [{ fields: '.' }, { names: 'text = message' }, { time: 'seconds' }]) {
    assert.equal(clickhouseTable('logs', { ...USUAL, ...own }), '');
  }
});

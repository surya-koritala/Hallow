import assert from 'node:assert/strict';
import test from 'node:test';
import { answersOf, answerTo, marked, namesIn, withAnswer, type Asked } from '../src/types.ts';

const asked: Asked = {
  service: 'edge',
  looks_like: 'fortinet-fortigate',
  logs: 3,
  bytes: 900,
  sample: 'a devid="FG100" logid="7" vd="root"',
  texts: ['logid="', 'devid="FG', 'missing'],
  fields: {},
};

test('an answer is written, read and taken back', () => {
  const yes = withAnswer([], asked, asked.looks_like);
  assert.deepEqual(yes, [{ service: 'edge', looks_like: 'fortinet-fortigate' }]);
  assert.equal(answerTo(answersOf(yes), asked)?.type, 'fortinet-fortigate');
  const no = withAnswer(answersOf(yes), asked, 'none');
  assert.deepEqual(no, [{ service: 'edge', looks_like: 'fortinet-fortigate', type: 'none' }]);
  assert.deepEqual(withAnswer(answersOf(no), asked, undefined), []);
});

test('answers about other services stay', () => {
  const others = answersOf([{ looks_like: 'nginx' }, { service: 'db', looks_like: 'mysql' }]);
  const all = withAnswer(others, asked, asked.looks_like);
  assert.equal(answersOf(all).length, 3);
  assert.equal(answerTo(answersOf(all), { ...asked, service: 'db' }), undefined);
});

test('the texts that say the type are marked in the sample', () => {
  const pieces = marked(asked.sample, asked.texts);
  assert.equal(pieces.map((p) => p.text).join(''), asked.sample);
  assert.deepEqual(
    pieces.filter((p) => p.hit).map((p) => p.text),
    ['devid="FG', 'logid="'],
  );
  assert.deepEqual(marked('abcdef', ['bcd', 'cde']).filter((p) => p.hit).map((p) => p.text), ['bcd', 'e']);
});

test('only the names are left of the texts', () => {
  assert.deepEqual(namesIn(['devid="FG', ' logid=', '"flow_id":', 'devid=', '%ASA-', '=']), [
    'devid',
    'logid',
    'flow_id',
    '%ASA-',
  ]);
});

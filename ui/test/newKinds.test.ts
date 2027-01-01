import assert from 'node:assert/strict';
import test from 'node:test';
import {
  fits,
  idOf,
  ownTypesOf,
  patternOf,
  problemWith,
  toSettings,
  wordsOf,
} from '../src/newKinds.ts';

const samples = [
  '2026-12-31 18:04:11 charge failed for ann@example.com from 10.0.0.7 after 312 ms, card declined',
  '2026-12-31 18:04:12 charge failed for bob@example.com from 10.0.0.9 after 87 ms, card expired',
];

test('the parts of a log get names', () => {
  const words = wordsOf(samples);
  assert.deepEqual(
    words.filter((w) => w.isField).map((w) => [w.value, w.looks, w.field]),
    [
      ['ann@example.com', 'Email address', 'user.email'],
      ['10.0.0.7', 'IP address', 'client.ip'],
      ['312', 'Time, in ms', 'duration_ms'],
      ['declined', 'Another word each time', 'card'],
    ],
  );
  const pattern =
    '<_> <_> charge failed for <user.email> from <client.ip> after <duration_ms:number> ms, card <card>';
  assert.equal(patternOf(words), pattern);
  assert.ok(samples.every((s) => fits(pattern, s)));
  assert.ok(!fits(pattern, samples[0].replace('312', 'many')));
  assert.ok(!fits(pattern, `${samples[0]} again`));
});

test('what stands around a value stays', () => {
  const words = wordsOf(['login user=ann, took 12ms (try 3) [REDACTED:EMAIL], a<b']);
  assert.equal(
    patternOf(words.map((w) => (w.text === 'user=ann,' ? { ...w, isField: true } : w))),
    'login user=<user>, took <duration_ms:number>ms (try <try:number>) <user.email>, a<<b',
  );
  assert.ok(fits('a<<b <x>', 'a<b c') && fits('to <user.email>', 'to [REDACTED:EMAIL]'));
});

test('two fields never get the same name', () => {
  const words = wordsOf(['moved 10.0.0.7 to 10.0.0.9 done']);
  assert.deepEqual(
    words.filter((w) => w.isField).map((w) => w.field),
    ['client.ip', 'client.ip_2'],
  );
});

test('a name is made easy to type', () => {
  assert.equal(idOf('Billing, failed charge'), 'billing-failed-charge');
  assert.equal(idOf(' Été! '), 'ete');
});

test('what is missing is said', () => {
  const words = wordsOf(samples);
  const taken = new Set(['nginx']);
  assert.equal(problemWith('Failed charge', words, taken), '');
  assert.match(problemWith('', words, taken), /Give it a name/);
  assert.match(problemWith('Nginx', words, taken), /already/);
  const renamed = (field: string) => words.map((w) => (w.field === 'card' ? { ...w, field } : w));
  assert.match(problemWith('a', renamed(''), taken), /no name/);
  assert.match(problemWith('a', renamed('b c'), taken), /cannot be/);
  assert.match(problemWith('a', renamed('client.ip'), taken), /Two fields/);
  assert.match(problemWith('a', renamed('_'), taken), /cannot be/);
  assert.match(problemWith('a', renamed('x'.repeat(101)), taken), /up to 100/);
  const numbers = wordsOf(['12 ab 7', '13 ab 8']);
  assert.match(problemWith('a', numbers, taken), /four letters/);
});

test('own types are read and written', () => {
  const types = [{ name: 'a', service: '', pattern: 'x <y>' }];
  assert.deepEqual(toSettings(types), [{ name: 'a', pattern: 'x <y>' }]);
  assert.deepEqual(ownTypesOf(toSettings(types)), types);
});

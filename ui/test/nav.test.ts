import assert from 'node:assert/strict';
import test from 'node:test';
import { addressOf, placeOf, SECTIONS } from '../src/nav.ts';

test('an address is a page and a part of it', () => {
  assert.deepEqual(placeOf('#/settings/full-copy'), { page: 'settings', sub: 'full-copy' });
  assert.deepEqual(placeOf('#/logs'), { page: 'logs', sub: '' });
  assert.equal(addressOf({ page: 'settings', sub: 'full-copy' }), '#/settings/full-copy');
  assert.equal(addressOf({ page: 'home', sub: '' }), '#/home');
});

test('addresses from before 0.31 still work', () => {
  assert.deepEqual(placeOf('#/savings'), { page: 'home', sub: '' });
  assert.deepEqual(placeOf('#/search'), { page: 'logs', sub: '' });
  assert.deepEqual(placeOf('#/packs'), { page: 'rules', sub: 'packs' });
  assert.deepEqual(placeOf('#/audit'), { page: 'settings', sub: 'history' });
  assert.deepEqual(placeOf('#/people'), { page: 'settings', sub: 'people' });
});

test('an unknown address is the first page', () => {
  assert.deepEqual(placeOf(''), { page: 'home', sub: '' });
  assert.deepEqual(placeOf('#/nothing/here'), { page: 'home', sub: '' });
});

test('each part of the settings is there once', () => {
  const ids = SECTIONS.flatMap((s) => s.items.map((i) => i.id));
  assert.equal(new Set(ids).size, ids.length);
});

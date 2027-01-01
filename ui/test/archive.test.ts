import assert from 'node:assert/strict';
import test from 'node:test';
import { addressIn, placeIn, yearCost } from '../src/archive.ts';

test('a destination is a kind of storage and a place in it', () => {
  assert.deepEqual(placeIn('s3://logs/hallow', ''), { store: 's3', path: 'logs/hallow' });
  assert.deepEqual(placeIn('s3://logs', 'https://r2.example.com'), { store: 'r2', path: 'logs' });
  assert.deepEqual(placeIn('az://logs', ''), { store: 'az', path: 'logs' });
  assert.deepEqual(placeIn('file:///var/lib/x', ''), { store: 'file', path: '/var/lib/x' });
});

test('and back, however it was typed', () => {
  assert.equal(addressIn('s3', 'logs/hallow'), 's3://logs/hallow');
  assert.equal(addressIn('s3', 's3://logs/hallow'), 's3://logs/hallow');
  assert.equal(addressIn('file', 'var/lib/x'), 'file:///var/lib/x');
  assert.equal(addressIn('file', '/var/lib/x'), 'file:///var/lib/x');
});

test('what a full year costs a month', () => {
  assert.equal(Math.round(yearCost(114e9, 's3') ?? 0), 957);
  assert.equal(yearCost(114e9, 'r2'), undefined);
});

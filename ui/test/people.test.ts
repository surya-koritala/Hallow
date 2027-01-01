import assert from 'node:assert/strict';
import { test } from 'node:test';
import { assistantSettings, groupText, isKeyExpired, signInSummary } from '../src/people.ts';

test('groupText formats wildcard and named groups', () => {
  assert.equal(groupText(['*']), 'All groups');
  assert.equal(groupText(['prod', 'staging']), 'prod, staging');
});

test('signInSummary describes local, passkey and company accounts', () => {
  assert.equal(signInSummary({ company: true }), 'Company login');
  assert.equal(signInSummary({ company: false, has_password: true }), 'Password');
  assert.equal(
    signInSummary({
      company: false,
      has_password: true,
      passkeys: [{ id: '1', name: 'Laptop', created_ns: 0, last_used_ns: 0 }],
    }),
    '1 passkey, Password',
  );
  assert.equal(
    signInSummary({
      company: false,
      has_password: false,
      passkeys: [
        { id: '1', name: 'Laptop', created_ns: 0, last_used_ns: 0 },
        { id: '2', name: 'Key', created_ns: 0, last_used_ns: 0 },
      ],
    }),
    '2 passkeys',
  );
  assert.equal(signInSummary({ company: false, has_password: false, passkeys: [] }), 'No sign-in set');
});

test('assistantSettings formats an MCP JSON snippet and expiry check works', () => {
  const parsed = JSON.parse(assistantSettings('https://hallow.example.com/', 'hk_secret'));
  assert.deepEqual(parsed, {
    mcpServers: {
      hallow: {
        type: 'http',
        url: 'https://hallow.example.com/mcp',
        headers: { Authorization: 'Bearer hk_secret' },
      },
    },
  });
  assert.equal(isKeyExpired({ expires_ns: 0 }, 10_000), false);
  assert.equal(isKeyExpired({ expires_ns: 5_000 * 1e6 }, 10_000), true);
  assert.equal(isKeyExpired({ expires_ns: 15_000 * 1e6 }, 10_000), false);
});

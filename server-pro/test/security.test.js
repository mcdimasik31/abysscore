import { test } from 'node:test';
import assert from 'node:assert/strict';
import { normalizeUsername, validUsername, validPassword, credentials, hashToken, hashPassword, verifyPassword } from '../src/security.js';
test('username normalization and password bounds', () => {
  assert.equal(normalizeUsername('  Example_12 '), 'example_12');
  assert.equal(validUsername('admin@example.com'), false);
  assert.equal(validPassword('short'), false);
  assert.equal(validPassword('😀'.repeat(65)), false);
  assert.equal(validPassword('long unique password'), true);
});
test('tokens are random and only digests are retained for persistence', () => {
  const t = credentials();
  assert.equal(t.accessToken.length,43);
  assert.notEqual(t.accessToken,t.refreshToken);
  assert.equal(t.accessHash,hashToken(t.accessToken));
  assert.notEqual(t.accessToken,credentials().accessToken);
});
test('Argon2id hash and password verification', async () => {
  const hash = await hashPassword('test passphrase 123');
  assert.match(hash,/^\$argon2id\$/);
  assert.equal(await verifyPassword(hash,'test passphrase 123'),true);
  assert.equal(await verifyPassword(hash,'different password'),false);
});

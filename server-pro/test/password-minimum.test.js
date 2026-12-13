import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validPassword } from '../src/security.js';

test('current password minimum is eight Unicode code points and at most 256 UTF-8 bytes', () => {
  assert.equal(validPassword('1234567'), false);
  assert.equal(validPassword('12345678'), true);
  assert.equal(validPassword('\u{1F600}'.repeat(7)), false);
  assert.equal(validPassword('\u{1F600}'.repeat(8)), true);
  assert.equal(validPassword('\u{1F600}'.repeat(64)), true);
  assert.equal(validPassword('\u{1F600}'.repeat(65)), false);
  assert.equal(validPassword(null), false);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { hashPassword, verifyPassword } from '../auth.js';

test('password hash verifies only the original password', async () => {
  const encoded = await hashPassword('correct-horse-battery');
  assert.equal(await verifyPassword('correct-horse-battery', encoded), true);
  assert.equal(await verifyPassword('incorrect-password', encoded), false);
});

test('password hash does not store plaintext', async () => {
  const password = 'a-long-test-password';
  const encoded = await hashPassword(password);
  assert.equal(encoded.includes(password), false);
  assert.match(encoded, /^scrypt\$16384\$/);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { PostgresStore } from '../src/store.mjs';

test('PostgreSQL: ограничения, гонки регистрации, сессии и атомарные лимиты',
  { skip: !process.env.TEST_DATABASE_URL }, async t => {
    const { default: pg } = await import('pg');
    const pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL,
      options: '-c search_path=abysscore,public', max: 5 });
    t.after(() => pool.end());
    await pool.query('CREATE SCHEMA IF NOT EXISTS abysscore');
    await pool.query(await readFile(new URL('../migrations/001_auth.sql', import.meta.url), 'utf8'));
    await pool.query('TRUNCATE sessions, users, auth_limits');
    const store = new PostgresStore(pool);
    const input = { id: randomUUID(), username: 'DbTester', email: 'db@example.com', passwordHash: 'test-hash' };
    const raced = await Promise.allSettled([
      store.createUser(input),
      store.createUser({ ...input, id: randomUUID(), username: 'dbtester', email: 'other@example.com' })
    ]);
    assert.equal(raced.filter(result => result.status === 'fulfilled').length, 1);
    assert.equal(raced.find(result => result.status === 'rejected').reason.code, '23505');
    const user = raced.find(result => result.status === 'fulfilled').value;
    await assert.rejects(() => store.createUser({ ...input, id: randomUUID(),
      username: 'AnotherUser', email: user.email.toUpperCase() }), { code: '23505' });
    assert.equal(await store.findUser("' OR 1=1 --"), undefined);
    await store.createSession('a'.repeat(64), user.id, new Date(Date.now() + 60000));
    assert.equal((await store.userForSession('a'.repeat(64))).id, user.id);
    await pool.query('UPDATE users SET active=false WHERE id=$1', [user.id]);
    assert.equal(await store.userForSession('a'.repeat(64)), undefined);
    await pool.query('UPDATE users SET active=true WHERE id=$1', [user.id]);
    await pool.query("UPDATE sessions SET expires_at=now()-interval '1 second'");
    assert.equal(await store.userForSession('a'.repeat(64)), undefined);
    await store.deleteSession('a'.repeat(64));
    const allowed = await Promise.all(Array.from({ length: 10 },
      () => store.consumeLimit('b'.repeat(64), 3, 600)));
    assert.equal(allowed.filter(Boolean).length, 3);
    await pool.query('TRUNCATE sessions, users, auth_limits');
});

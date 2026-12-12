import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createApp } from '../src/app.mjs';

class MemoryStore {
  users = []; sessions = new Map(); limits = new Map();
  async ping() {}
  async createUser(input) {
    if (this.users.some(u => u.email.toLowerCase() === input.email.toLowerCase() ||
      u.username.toLowerCase() === input.username.toLowerCase())) {
      const error = new Error('duplicate'); error.code = '23505'; throw error;
    }
    const user = { ...input, password_hash: input.passwordHash, active: true };
    this.users.push(user); return user;
  }
  async findUser(id) { return this.users.find(u => u.email.toLowerCase() === id || u.username.toLowerCase() === id); }
  async createSession(hash, id, expiry) { this.sessions.set(hash, { id, expiry }); }
  async userForSession(hash) {
    const s = this.sessions.get(hash);
    return s && s.expiry > new Date() ? this.users.find(u => u.id === s.id && u.active) : undefined;
  }
  async deleteSession(hash) { this.sessions.delete(hash); }
  async consumeLimit(key, limit) { const hits = (this.limits.get(key) ?? 0) + 1; this.limits.set(key, hits); return hits <= limit; }
}
test('регистрация, вход, защищённый профиль и отзыв сессии через HTTP', async t => {
  const store = new MemoryStore();
  const server = createServer(await createApp(store));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port;
  const request = (route, body, token) => fetch(base + route, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const credentials = { email: 'Tester@Example.com', username: 'Tester123', password: 'a long test-only password' };
  let token;
  await t.test('сервер отклоняет невалидный email и короткий пароль', async () => {
    for (const body of [{ ...credentials, email: 'invalid' }, { ...credentials, password: '1234567' }]) {
      assert.equal((await request('/v1/auth/register', body)).status, 400);
    }
    assert.equal(store.users.length, 0);
  });
  await t.test('пароль хешируется с солью и не возвращается клиенту', async () => {
    const response = await request('/v1/auth/register', credentials);
    assert.equal(response.status, 201);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    const body = await response.json();
    assert.equal(body.user.email, 'tester@example.com');
    assert.equal(body.user.username, credentials.username);
    assert.equal(body.user.password_hash, undefined);
    assert.ok(store.users[0].password_hash.startsWith('scrypt$131072$'));
    assert.ok(!store.users[0].password_hash.includes(credentials.password));
  });
  await t.test('коллизии логина без учёта регистра не создают второй аккаунт', async () => {
    const response = await request('/v1/auth/register', { ...credentials, username: 'tester123', email: 'other@example.com' });
    assert.equal(response.status, 409);
    assert.equal(store.users.length, 1);
  });
  await t.test('неверный пароль и неизвестный пользователь получают одинаковую ошибку', async () => {
    const one = await request('/v1/auth/login', { identifier: 'tester123', password: 'wrong-password' });
    const two = await request('/v1/auth/login', { identifier: 'absent', password: 'wrong-password' });
    assert.equal(one.status, 401); assert.equal(two.status, 401);
    assert.deepEqual(await one.json(), await two.json());
  });
  await t.test('вход по email создаёт токен, в хранилище только его хеш', async () => {
    const response = await request('/v1/auth/login', { identifier: 'TESTER@EXAMPLE.COM', password: credentials.password });
    assert.equal(response.status, 200);
    token = (await response.json()).token;
    assert.equal(token.length, 43);
    assert.ok(!store.sessions.has(token));
    assert.equal((await request('/v1/me', undefined, token)).status, 200);
    assert.equal((await request('/v1/me')).status, 401);
  });
  await t.test('истёкшие сессии и заблокированные аккаунты не принимаются', async () => {
    const saved = [...store.sessions.values()][0];
    const expiry = saved.expiry;
    saved.expiry = new Date(0);
    assert.equal((await request('/v1/me', undefined, token)).status, 401);
    saved.expiry = expiry;
    store.users[0].active = false;
    assert.equal((await request('/v1/me', undefined, token)).status, 401);
    store.users[0].active = true;
  });
  await t.test('выход отзывает токен', async () => {
    assert.equal((await request('/v1/auth/logout', {}, token)).status, 204);
    assert.equal((await request('/v1/me', undefined, token)).status, 401);
  });
  await t.test('SQL-инъекция не превращается в успешный вход', async () => {
    assert.equal((await request('/v1/auth/login', { identifier: "' OR 1=1 --", password: 'anything' })).status, 401);
  });
  await t.test('сервер ограничивает большой JSON и частоту входов', async () => {
    assert.equal((await request('/v1/auth/register', { x: 'x'.repeat(5000) })).status, 413);
    let response;
    for (let i=0; i<11; i++) response = await request('/v1/auth/login', { identifier: 'ratetest', password: '' });
    assert.equal(response.status, 429);
    assert.equal(response.headers.get('retry-after'), '600');
  });
});

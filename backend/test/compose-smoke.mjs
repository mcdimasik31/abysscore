import pg from 'pg';
import { hashPassword } from './src/security.mjs';
import { PostgresStore } from './src/store.mjs';
import { randomBytes, randomUUID } from 'node:crypto';
const base = 'http://127.0.0.1:8080';
const password = 'compose-test-password-only';
const send = async (route, body, token) => fetch(base + route, {
  method: body === undefined ? 'GET' : 'POST',
  headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
  ...(body === undefined ? {} : { body: JSON.stringify(body) })
});
const assertStatus = (response, expected) => {
  if (response.status !== expected) throw new Error('HTTP ' + response.status + ', expected ' + expected);
};
assertStatus(await send('/health'), 200);
// SMTP is deliberately unconfigured in Compose CI; registration must fail closed.
assertStatus(await send('/v1/auth/register', {email:'compose@example.com',username:'ComposeUser',password}),503);
const seedPool=new pg.Pool({options:'-c search_path=abysscore,public'});
try {
  await seedPool.query('SELECT 1 FROM pending_registrations LIMIT 0');
  await new PostgresStore(seedPool).createUser({id:randomUUID(),email:'compose@example.com',username:'ComposeUser',passwordHash:await hashPassword(password)});
} finally {await seedPool.end();}
const login = await send('/v1/auth/login', { identifier: 'COMPOSEUSER', password });
assertStatus(login, 200);
const { token, user } = await login.json();
const catalogue = await send('/v1/plans');
assertStatus(catalogue, 200);
if ((await catalogue.json()).plans[0].deviceLimit !== 5) throw new Error('Plan catalogue is missing');
const device = { installationId: randomUUID(), name: 'CI Android', platform: 'android', publicKey: randomBytes(32).toString('base64') };
const grant = { ownerId: user.id, plan: 'STANDART', durationDays: 7, requestId: randomUUID(), reason: 'CI smoke', device };
assertStatus(await send('/v1/admin/subscriptions', grant, token), 403);
const pool = new pg.Pool({ options: '-c search_path=abysscore,public' });
try {
  await pool.query("SELECT 1 FROM subscription_devices LIMIT 0");
  await pool.query("INSERT INTO user_roles(user_id,role) VALUES($1,'admin')", [user.id]);
} finally { await pool.end(); }
const issued = await send('/v1/admin/subscriptions', grant, token);
assertStatus(issued, 201);
const subscription = await issued.json();
if (!/^[A-Z0-9]{24}$/.test(subscription.subscriptionKey)) throw new Error('Access key is invalid');
assertStatus(await send('/v1/subscriptions', undefined, token), 200);
assertStatus(await send('/v1/subscriptions/' + subscription.subscription.id + '/invites', {}, token), 201);
assertStatus(await send('/v1/me', undefined, token), 200);
assertStatus(await send('/v1/auth/logout', {}, token), 204);
assertStatus(await send('/v1/me', undefined, token), 401);
console.log('Production Compose bootstrap and restricted database role: OK');

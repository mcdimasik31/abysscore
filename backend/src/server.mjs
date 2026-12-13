import { createServer } from 'node:http';
import pg from 'pg';
import { createApp } from './app.mjs';
import { PostgresStore } from './store.mjs';

const pool = new pg.Pool({ max: 5, options: '-c search_path=abysscore,public',
  connectionTimeoutMillis: 5000, idleTimeoutMillis: 30000 });
pool.on('error', () => console.error('Соединение с базой прервано.'));
await pool.query('SELECT 1 FROM users LIMIT 0');
const store = new PostgresStore(pool);
await store.expireSubscriptions();
const expiryTimer = setInterval(() => {
  store.expireSubscriptions().catch(() => console.error('Не удалось обработать истечение подписок.'));
}, 60000);
expiryTimer.unref();
const server = createServer(await createApp(store,
  { trustProxy: process.env.TRUST_PROXY === '1' }));
server.requestTimeout = 15000;
server.headersTimeout = 10000;
server.listen(8080, '0.0.0.0', () => console.log('ABYSSCORE API запущен.'));
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => {
  clearInterval(expiryTimer);
  server.close(async () => { await pool.end(); process.exit(0); });
  setTimeout(() => process.exit(1), 10000).unref();
});

import { SubscriptionStore } from './subscription-store.mjs';

export class PostgresStore extends SubscriptionStore {
  constructor(pool) { super(pool); }
  async ping() { await this.pool.query('SELECT 1 FROM users LIMIT 0'); }
  async createUser(user) {
    const result = await this.pool.query(
      'INSERT INTO users (id,email,username,password_hash) VALUES ($1,$2,$3,$4) RETURNING *',
      [user.id, user.email, user.username, user.passwordHash]);
    return result.rows[0];
  }
  async findUser(identifier) {
    return (await this.pool.query(
      'SELECT * FROM users WHERE lower(email)=$1 OR lower(username)=$1 LIMIT 1', [identifier])).rows[0];
  }
  async createSession(hash, userId, expiry) {
    await this.pool.query('DELETE FROM sessions WHERE expires_at <= now()');
    await this.pool.query('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES ($1,$2,$3)', [hash, userId, expiry]);
  }
  async userForSession(hash) {
    return (await this.pool.query(
      'SELECT u.* FROM users u JOIN sessions s ON s.user_id=u.id WHERE s.token_hash=$1 AND s.expires_at>now() AND u.active',
      [hash])).rows[0];
  }
  async deleteSession(hash) { await this.pool.query('DELETE FROM sessions WHERE token_hash=$1', [hash]); }
  async consumeLimit(key, limit, seconds) {
    await this.pool.query('DELETE FROM auth_limits WHERE expires_at <= now()');
    const result = await this.pool.query(
      `INSERT INTO auth_limits(key_hash,hits,expires_at) VALUES ($1,1,now()+($2 * interval '1 second'))
       ON CONFLICT (key_hash) DO UPDATE SET hits=auth_limits.hits+1
       RETURNING hits`, [key, seconds]);
    return result.rows[0].hits <= limit;
  }
}

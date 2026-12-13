import { timingSafeEqual } from 'node:crypto';
import { randomUUID } from 'node:crypto';
import { SubscriptionStore } from './subscription-store.mjs';

export class PostgresStore extends SubscriptionStore {
  constructor(pool) { super(pool); }
  async ping() { await this.pool.query('SELECT 1 FROM users LIMIT 0'); }
  async createUser(user) {
    const result = await this.pool.query(
      'INSERT INTO users (id,email,username,password_hash,email_verified_at) VALUES ($1,$2,$3,$4,clock_timestamp()) RETURNING *',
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
      'SELECT u.* FROM users u JOIN sessions s ON s.user_id=u.id WHERE s.token_hash=$1 AND s.expires_at>now() AND u.active AND u.email_verified_at IS NOT NULL',
      [hash])).rows[0];
  }
  async deleteSession(hash) { await this.pool.query('DELETE FROM sessions WHERE token_hash=$1', [hash]); }
  async expirePending() { await this.pool.query('DELETE FROM pending_registrations WHERE expires_at<=clock_timestamp()'); }
  async createPending(p) {
    await this.pool.query('DELETE FROM pending_registrations WHERE expires_at<=clock_timestamp()');
    return (await this.pool.query(
      `INSERT INTO pending_registrations(id_hash,email,username,password_hash,code_hash,existing_user_id,expires_at)
       VALUES($1,$2,$3,$4,$5,$6,clock_timestamp()+interval '15 minutes')
       RETURNING expires_at,clock_timestamp() AS server_now`,
      [p.idHash,p.email,p.username,p.passwordHash,p.codeHash,p.existingUserId ?? null])).rows[0];
  }
  async pendingForResend(hash) {
    return (await this.pool.query(
      `SELECT email,code_hash,expires_at,attempts,
        expires_at>clock_timestamp() AS valid,
        expires_at<=clock_timestamp()+interval '14 minutes' AS ready
       FROM pending_registrations WHERE id_hash=$1`,[hash])).rows[0];
  }
  async rotatePendingCode(hash,oldHash,newHash) {
    return (await this.pool.query(
      `UPDATE pending_registrations SET code_hash=$3,expires_at=clock_timestamp()+interval '15 minutes'
       WHERE id_hash=$1 AND code_hash=$2 AND attempts<5
       AND expires_at>clock_timestamp() AND expires_at<=clock_timestamp()+interval '14 minutes'
       RETURNING expires_at,clock_timestamp() AS server_now`,[hash,oldHash,newHash])).rows[0];
  }
  async restorePendingCode(hash,newHash,oldHash,oldExpiry) {
    await this.pool.query(
      'UPDATE pending_registrations SET code_hash=$3,expires_at=$4 WHERE id_hash=$1 AND code_hash=$2',
      [hash,newHash,oldHash,oldExpiry]);
  }
  async cancelPending(hash) {
    await this.pool.query('DELETE FROM pending_registrations WHERE id_hash=$1',[hash]);
  }
  async completePending(idHash,codeHash,sessionHash,sessionExpiry) {
    const db=await this.pool.connect();
    try {
      await db.query('BEGIN');
      const p=(await db.query('SELECT *,expires_at>clock_timestamp() AS valid FROM pending_registrations WHERE id_hash=$1 FOR UPDATE',[idHash])).rows[0];
      // Re-read the clock after acquiring the row lock: waiting never extends the 15-minute TTL.
      const valid=p && (await db.query('SELECT $1::timestamptz>clock_timestamp() AS valid',[p.expires_at])).rows[0].valid;
      let state='expired',user;
      if(p && valid && p.attempts<5) {
        if(!timingSafeEqual(Buffer.from(p.code_hash,'hex'),Buffer.from(codeHash,'hex'))) {
          await db.query('UPDATE pending_registrations SET attempts=attempts+1 WHERE id_hash=$1',[idHash]);
          state=p.attempts===4?'locked':'invalid';
        } else {
          await db.query('SAVEPOINT account_creation');
          try {
            if(p.existing_user_id) {
              user=(await db.query(`UPDATE users SET email_verified_at=clock_timestamp()
                WHERE id=$1 AND active AND email_verified_at IS NULL AND lower(email)=$2
                AND lower(username)=$3 RETURNING *`,[p.existing_user_id,p.email,p.username.toLowerCase()])).rows[0];
            } else {
              user=(await db.query(`INSERT INTO users(id,email,username,password_hash,email_verified_at)
                VALUES($1,$2,$3,$4,clock_timestamp()) RETURNING *`,
                [randomUUID(),p.email,p.username,p.password_hash])).rows[0];
            }
            if(user) {
              await db.query('INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,$3)',[sessionHash,user.id,sessionExpiry]);
              state='ok';
            } else state='conflict';
          } catch(error) {
            if(error.code!=='23505')throw error;
            await db.query('ROLLBACK TO SAVEPOINT account_creation');state='conflict';
          }
          await db.query('DELETE FROM pending_registrations WHERE id_hash=$1',[idHash]);
        }
      } else if(p) await db.query('DELETE FROM pending_registrations WHERE id_hash=$1',[idHash]);
      await db.query('COMMIT');return {state,user};
    } catch(error) { await db.query('ROLLBACK');throw error; }
    finally { db.release(); }
  }
  async consumeLimit(key, limit, seconds) {
    await this.pool.query('DELETE FROM auth_limits WHERE expires_at <= now()');
    const result = await this.pool.query(
      `INSERT INTO auth_limits(key_hash,hits,expires_at) VALUES ($1,1,now()+($2 * interval '1 second'))
       ON CONFLICT (key_hash) DO UPDATE SET hits=auth_limits.hits+1
       RETURNING hits`, [key, seconds]);
    return result.rows[0].hits <= limit;
  }
}

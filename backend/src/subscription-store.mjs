import { randomUUID } from 'node:crypto';
import { ApiError, digest } from './security.mjs';
import { planFor, offerFor, newAccessKey, accessKey, uuid, deviceInput } from './catalog.mjs';

const subscriptionView = s => ({ id: s.id, ownerId: s.owner_user_id, plan: s.plan,
  deviceLimit: s.device_limit, keySuffix: s.key_suffix, lifetime: s.lifetime,
  startsAt: s.starts_at, expiresAt: s.expires_at, revokedAt: s.revoked_at,
  ...(s.device_count === undefined ? {} : { deviceCount: Number(s.device_count) }) });
const unavailable = () => new ApiError(409, 'Подписка неактивна или срок истёк.');
export class SubscriptionStore {
  constructor(pool) { this.pool = pool; }
  async transaction(work) {
    const client = await this.pool.connect();
    try { await client.query('BEGIN'); const result = await work(client);
      await client.query('COMMIT'); return result;
    } catch (error) {
      await client.query('ROLLBACK');
      if (error.code === '23505') throw new ApiError(409, 'Устройство, публичный ключ или запрос уже использованы.');
      throw error;
    } finally { client.release(); }
  }
  async requireAdmin(client, actorId) {
    const result = await client.query(
      "SELECT r.user_id FROM user_roles r JOIN users u ON u.id=r.user_id WHERE r.user_id=$1 AND r.role='admin' AND u.active FOR SHARE OF r,u", [actorId]);
    if (!result.rowCount) throw new ApiError(403, 'Требуются права администратора.');
  }
  async code(client, kind) {
    for (let attempt=0; attempt<8; attempt++) {
      const key = newAccessKey(), hash = digest(key);
      const result = await client.query(
        'INSERT INTO access_keys(key_hash,kind,suffix) VALUES($1,$2,$3) ON CONFLICT DO NOTHING RETURNING key_hash',
        [hash, kind, key.slice(-4)]);
      if (result.rowCount) return { key, hash };
    }
    throw new ApiError(503, 'Не удалось создать ключ. Повторите попытку.');
  }
  async locked(client, id, ownerId = null, active = true) {
    const { rows } = await client.query(
      `SELECT s.*,k.suffix AS key_suffix,u.active AS owner_active
       FROM subscriptions s JOIN users u ON u.id=s.owner_user_id JOIN access_keys k ON k.key_hash=s.key_hash
       WHERE s.id=$1 FOR UPDATE OF s`, [uuid(id)]);
    const s = rows[0];
    if (!s || (ownerId && s.owner_user_id !== ownerId)) throw new ApiError(404, 'Подписка не найдена.');
    const now = (await client.query('SELECT clock_timestamp() AS now')).rows[0].now;
    if (active && (s.revoked_at || !s.owner_active || (!s.lifetime && s.expires_at <= now))) throw unavailable();
    return s;
  }
  async seat(client, s, userId, device, inviteId = null) {
    const count = Number((await client.query(
      'SELECT count(*) FROM subscription_devices WHERE subscription_id=$1 AND revoked_at IS NULL', [s.id])).rows[0].count);
    if (count >= s.device_limit) throw new ApiError(409, 'В подписке нет свободных мест.');
    const id = randomUUID();
    await client.query(
      `INSERT INTO subscription_devices(id,subscription_id,user_id,installation_id,name,platform,public_key,invite_id)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
      [id, s.id, userId, device.installationId, device.name, device.platform, device.publicKey, inviteId]);
    await client.query("INSERT INTO vpn_access_outbox(device_id,operation) VALUES($1,'provision')", [id]);
    return { id, subscriptionId: s.id, userId, ...device, vpnReady: false };
  }
  async replay(client, requestId, hash) {
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1::text,0))', [requestId]);
    const old = (await client.query('SELECT * FROM subscription_grants WHERE request_id=$1', [requestId])).rows[0];
    if (!old) return null;
    if (old.request_hash !== hash) throw new ApiError(409, 'Идентификатор запроса уже использован для другой операции.');
    return { subscription: subscriptionView(await this.locked(client, old.subscription_id, null, false)), replayed: true };
  }
  grantSubscription(actorId, body) {
    const ownerId = uuid(body.ownerId), requestId = uuid(body.requestId);
    const plan = planFor(body.plan), lifetime = body.lifetime === true;
    if (body.lifetime !== undefined && typeof body.lifetime !== 'boolean') throw new ApiError(400, 'Некорректный срок.');
    if (lifetime && body.durationDays != null) throw new ApiError(400, 'Для бессрочной подписки срок не задаётся.');
    const offer = lifetime ? { durationDays: null, amountKopecks: 0 } : offerFor(body.plan, body.durationDays);
    const device = deviceInput(body.device ?? {});
    const reason = typeof body.reason === 'string' ? body.reason.trim() : '';
    if (!reason || reason.length > 200) throw new ApiError(400, 'Укажите основание выдачи.');
    const hash = digest(JSON.stringify({ operation: 'grant', ownerId, plan: plan.code, lifetime, offer, device, reason }));
    return this.transaction(async client => {
      await this.requireAdmin(client, actorId);
      const prior = await this.replay(client, requestId, hash); if (prior) return prior;
      const owner = (await client.query(
        `SELECT u.id FROM users u WHERE u.id=$1 AND u.active FOR SHARE OF u`, [ownerId])).rows[0];
      if (!owner) throw new ApiError(404, 'Аккаунт владельца не найден.');
      const code = await this.code(client, 'subscription'), id = randomUUID();
      const s = (await client.query(
        `INSERT INTO subscriptions(id,owner_user_id,plan,device_limit,key_hash,lifetime,expires_at)
         VALUES($1,$2,$3,$4,$5,$6,CASE WHEN $6 THEN NULL ELSE clock_timestamp()+($7 * interval '24 hours') END)
         RETURNING *`, [id, ownerId, plan.code, plan.deviceLimit, code.hash, lifetime, offer.durationDays])).rows[0];
      await client.query(
        `INSERT INTO subscription_grants(id,subscription_id,actor_user_id,request_id,request_hash,duration_days,amount_kopecks,reason)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
        [randomUUID(), id, actorId, requestId, hash, offer.durationDays, offer.amountKopecks, reason]);
      const enrollment = await this.seat(client, s, ownerId, device);
      return { subscription: subscriptionView({ ...s, key_suffix: code.key.slice(-4), device_count: 1 }),
        subscriptionKey: code.key, device: enrollment };
    });
  }
  renewSubscription(actorId, id, body) {
    uuid(id); const requestId = uuid(body.requestId);
    if (!Number.isInteger(body.durationDays)) throw new ApiError(400, 'Укажите допустимый срок.');
    const reason = typeof body.reason === 'string' ? body.reason.trim() : '';
    if (!reason || reason.length > 200) throw new ApiError(400, 'Укажите основание продления.');
    const hash = digest(JSON.stringify({ operation: 'renew', id, days: body.durationDays, reason }));
    return this.transaction(async client => {
      await this.requireAdmin(client, actorId);
      const prior = await this.replay(client, requestId, hash); if (prior) return prior;
      const s = await this.locked(client, id, null, false);
      if (s.revoked_at || !s.owner_active || s.lifetime) throw new ApiError(409, 'Эту подписку нельзя продлить.');
      const offer = offerFor(s.plan, body.durationDays);
      const renewed = (await client.query(
        `UPDATE subscriptions SET expires_at=greatest(expires_at,clock_timestamp())+($2 * interval '24 hours'),
         expiry_queued_at=NULL WHERE id=$1 RETURNING *`, [id, offer.durationDays])).rows[0];
      await client.query(
        `INSERT INTO subscription_grants(id,subscription_id,actor_user_id,request_id,request_hash,duration_days,amount_kopecks,reason)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
        [randomUUID(), id, actorId, requestId, hash, offer.durationDays, offer.amountKopecks, reason]);
      return { subscription: subscriptionView({ ...renewed, key_suffix: s.key_suffix }) };
    });
  }
  async listSubscriptions(userId) {
    const result = await this.pool.query(
      `SELECT s.*,k.suffix AS key_suffix,
       (SELECT count(*) FROM subscription_devices d WHERE d.subscription_id=s.id AND d.revoked_at IS NULL) AS device_count
       FROM subscriptions s JOIN access_keys k ON k.key_hash=s.key_hash WHERE s.owner_user_id=$1 OR EXISTS
       (SELECT 1 FROM subscription_devices d WHERE d.subscription_id=s.id AND d.user_id=$1 AND d.revoked_at IS NULL)
       ORDER BY s.starts_at,s.id`, [userId]);
    return result.rows.map(s => ({ ...subscriptionView(s), owner: s.owner_user_id === userId }));
  }
  async homeState(userId, installationId) {
    uuid(installationId);
    const result = await this.pool.query(
      `SELECT s.*,k.suffix AS key_suffix,d.id AS device_id,d.public_key AS device_public_key,
       EXISTS(SELECT 1 FROM vpn_access_outbox o WHERE o.device_id=d.id AND o.operation='provision'
         AND o.applied_at IS NOT NULL) AS provisioned
       FROM subscriptions s JOIN users owner ON owner.id=s.owner_user_id
       JOIN access_keys k ON k.key_hash=s.key_hash
       LEFT JOIN subscription_devices d ON d.subscription_id=s.id AND d.user_id=$1
         AND d.installation_id=$2 AND d.revoked_at IS NULL
       WHERE owner.active AND s.revoked_at IS NULL AND (s.lifetime OR s.expires_at>clock_timestamp())
         AND (s.owner_user_id=$1 OR EXISTS(SELECT 1 FROM subscription_devices member
           WHERE member.subscription_id=s.id AND member.user_id=$1 AND member.revoked_at IS NULL))
       ORDER BY (d.id IS NOT NULL) DESC,s.starts_at DESC,s.id LIMIT 1`, [userId,installationId]);
    let s = result.rows[0];
    const now = (await this.pool.query('SELECT clock_timestamp() AS now')).rows[0].now;
    if (s && !s.lifetime && s.expires_at <= now) s = undefined;
    return { serverNow: now.toISOString(),
      validUntil: new Date(Math.min(now.getTime()+60000,s?.expires_at?.getTime() ?? Infinity)).toISOString(),
      server: { id: 'fornex-de-1', countryCode: 'DE', countryName: 'Германия', protocol: 'AmneziaWG' },
      subscription: s ? subscriptionView(s) : null,
      device: s?.device_id ? { id: s.device_id, publicKey: s.device_public_key,
        entitled: true, vpnReady: s.provisioned } : null };
  }
  async listDevices(ownerId, id) {
    return this.transaction(async client => {
      await this.locked(client, id, ownerId, false);
      const result = await client.query(
        `SELECT d.*,u.username,k.suffix AS invitation_suffix,
         EXISTS(SELECT 1 FROM vpn_access_outbox o WHERE o.device_id=d.id AND o.operation='provision' AND o.applied_at IS NOT NULL) AS provisioned,
         EXISTS(SELECT 1 FROM vpn_access_outbox o WHERE o.device_id=d.id AND o.operation='revoke' AND o.applied_at IS NULL) AS revoke_pending
         FROM subscription_devices d JOIN users u ON u.id=d.user_id
         LEFT JOIN device_invites i ON i.id=d.invite_id LEFT JOIN access_keys k ON k.key_hash=i.key_hash
         WHERE d.subscription_id=$1 ORDER BY d.joined_at,d.id`, [id]);
      return result.rows.map(d => ({ id: d.id, userId: d.user_id, username: d.username, name: d.name,
        platform: d.platform, joinedAt: d.joined_at, revokedAt: d.revoked_at, inviteId: d.invite_id,
        activationKeySuffix: d.invitation_suffix, provisioningState: d.revoked_at
          ? (d.revoke_pending ? 'revocation_pending' : 'revoked') : d.provisioned ? 'provisioned' : 'pending' }));
    });
  }
  addOwnerDevice(ownerId, id, body) {
    const device = deviceInput(body);
    return this.transaction(async client => this.seat(client, await this.locked(client, id, ownerId), ownerId, device));
  }
  createInvite(ownerId, id) {
    return this.transaction(async client => {
      const s = await this.locked(client, id, ownerId);
      const count = Number((await client.query(
        'SELECT count(*) FROM subscription_devices WHERE subscription_id=$1 AND revoked_at IS NULL', [id])).rows[0].count);
      if (count >= s.device_limit) throw new ApiError(409, 'В подписке нет свободных мест.');
      await client.query(
        'UPDATE device_invites SET revoked_at=clock_timestamp() WHERE subscription_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL', [id]);
      const code = await this.code(client, 'invite');
      const invitation = (await client.query(
        `INSERT INTO device_invites(id,subscription_id,key_hash,expires_at)
         VALUES($1,$2,$3,least(clock_timestamp()+interval '24 hours',$4::timestamptz))
         RETURNING id,expires_at`, [randomUUID(), id, code.hash, s.expires_at])).rows[0];
      return { id: invitation.id, key: code.key, expiresAt: invitation.expires_at };
    });
  }
  async redeemInvite(userId, body) {
    const keyHash = digest(accessKey(body.key)), device = deviceInput(body.device ?? {});
    return this.transaction(async client => {
      // Parent row first, consistently with creation, rotation, expiry and device removal.
      const invitation = (await client.query('SELECT * FROM device_invites WHERE key_hash=$1', [keyHash])).rows[0];
      if (!invitation) throw new ApiError(409, 'Приглашение недействительно или уже использовано.');
      const s = await this.locked(client, invitation.subscription_id);
      const invite = (await client.query(
        `SELECT * FROM device_invites WHERE id=$1 AND consumed_at IS NULL AND revoked_at IS NULL
         AND expires_at>clock_timestamp() FOR UPDATE`, [invitation.id])).rows[0];
      if (!invite) throw new ApiError(409, 'Приглашение недействительно или уже использовано.');
      const enrollment = await this.seat(client, s, userId, device, invite.id);
      await client.query('UPDATE device_invites SET consumed_at=clock_timestamp() WHERE id=$1', [invite.id]);
      return { device: enrollment, subscription: subscriptionView(s) };
    });
  }
  removeDevice(ownerId, id, deviceId) {
    uuid(deviceId);
    return this.transaction(async client => {
      await this.locked(client, id, ownerId, false);
      const device = (await client.query('SELECT * FROM subscription_devices WHERE id=$1 AND subscription_id=$2', [deviceId,id])).rows[0];
      if (!device) throw new ApiError(404, 'Устройство не найдено.');
      if (device.revoked_at) return { removed: true, revocationPending: true };
      await client.query("UPDATE subscription_devices SET revoked_at=clock_timestamp(),revoke_reason='owner' WHERE id=$1", [deviceId]);
      await client.query("INSERT INTO vpn_access_outbox(device_id,operation) VALUES($1,'revoke') ON CONFLICT DO NOTHING", [deviceId]);
      return { removed: true, revocationPending: true };
    });
  }
  rotateSubscriptionKey(ownerId, id) {
    return this.transaction(async client => {
      await this.locked(client, id, ownerId, false);
      const code = await this.code(client, 'subscription');
      await client.query('UPDATE subscriptions SET key_hash=$2 WHERE id=$1', [id,code.hash]);
      return { subscriptionKey: code.key };
    });
  }
  async deviceAccess(userId, deviceId) {
    uuid(deviceId);
    const result = await this.pool.query(
      `SELECT d.id,d.revoked_at,s.revoked_at AS subscription_revoked,s.expires_at,s.lifetime,
       owner.active AS owner_active,
       EXISTS(SELECT 1 FROM vpn_access_outbox o WHERE o.device_id=d.id AND o.operation='provision' AND o.applied_at IS NOT NULL) AS provisioned,
       clock_timestamp() AS db_now FROM subscription_devices d JOIN subscriptions s ON s.id=d.subscription_id
       JOIN users owner ON owner.id=s.owner_user_id WHERE d.id=$1 AND d.user_id=$2`, [deviceId,userId]);
    const row = result.rows[0];
    if (!row) throw new ApiError(404, 'Устройство не найдено.');
    const entitled = !row.revoked_at && !row.subscription_revoked && row.owner_active &&
      (row.lifetime || row.expires_at > row.db_now);
    return { deviceId, entitled, vpnReady: entitled && row.provisioned, expiresAt: row.expires_at };
  }
  async expireSubscriptions() {
    return this.transaction(async client => {
      const { rows } = await client.query(
        `SELECT s.id FROM subscriptions s JOIN users u ON u.id=s.owner_user_id
         WHERE s.expiry_queued_at IS NULL AND (s.revoked_at IS NOT NULL OR NOT u.active OR
         (NOT s.lifetime AND s.expires_at<=clock_timestamp()))
         ORDER BY s.id LIMIT 100 FOR UPDATE OF s SKIP LOCKED`);
      for (const { id } of rows) {
        await client.query(`INSERT INTO vpn_access_outbox(device_id,operation)
          SELECT id,'revoke' FROM subscription_devices WHERE subscription_id=$1 AND revoked_at IS NULL
          ON CONFLICT DO NOTHING`, [id]);
        await client.query("UPDATE subscription_devices SET revoked_at=clock_timestamp(),revoke_reason='expired' WHERE subscription_id=$1 AND revoked_at IS NULL", [id]);
        await client.query('UPDATE device_invites SET revoked_at=clock_timestamp() WHERE subscription_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL', [id]);
        await client.query('UPDATE subscriptions SET expiry_queued_at=clock_timestamp() WHERE id=$1', [id]);
      }
      return rows.length;
    });
  }
}

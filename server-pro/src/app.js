import { registrationEnabled, createRegistrationMailer, registerEmailRoutes, normalizeEmail, validEmail } from './email-registration.js';
import {startAlertCollector} from './server-alerts.js';
import Fastify from 'fastify';
import { AttemptBudget,SecurityJournal } from './api-security.js';
import { subscriptionCenter } from './subscription-center.js';
import { databaseReady,transientDatabaseError } from './runtime.js';
import { proxyPolicy } from './proxy-policy.js';
import { passwordOnlyMode, mfaSetupAllowed } from './auth-policy.js';
import { registerAccessRoutes,activeDevice } from './access-routes.js';
import { registerInvitationRoutes } from './invitation-routes.js';
import { registerPromoRoutes } from './promo-routes.js';
import { registerOrderRoutes } from './order-routes.js';
import { registerAdminWeb } from './admin-web.js';
import { registerAgentRoutes } from './agent-routes.js';
import { registerProvisionRoutes } from './provision-routes.js';
import { connectionParameters } from './connection-parameters.js';
import { rankCatalog } from './server-catalog.js';
import { registerAdminRoutes } from './admin-routes.js';
import rateLimit from '@fastify/rate-limit';
import { randomUUID, randomBytes } from 'node:crypto';
import { base32, generateSecret, matchCounter, configuredKey, seal, unseal } from './totp.js';
import { normalizeUsername, validUsername, validPassword, hashPassword, verifyPassword,
  validToken, hashToken, newToken, credentials, accessSeconds, refreshSeconds } from './security.js';

const string = (maxLength, minLength = 1) => ({ type: 'string', minLength, maxLength });
const object = (properties, required = Object.keys(properties)) => ({ type: 'object', additionalProperties: false, properties, required });
const accountBody = object({ username: string(32, 3), password: string(256), deviceName: string(80), otp: {type:'string',pattern:'^[0-9]{6}$'} }, ['username','password']);
const tokenBody = object({ refreshToken: string(43, 43) });
const authError = { error: 'invalid_credentials' };
const serializeAccount = (row,passwordOnly,setupAllowed) => ({ id: row.id, username: row.username, role: row.role, createdAt: row.created_at, mfaEnabled: Boolean(row.mfa_secret || row.mfa_enabled), mfaSetupAllowed:setupAllowed, adminMfaRequired:!passwordOnly });
const loginBody = object({ username: string(32,3), identifier: string(254,3), password: string(256), deviceName: string(80), otp: {type:'string',pattern:'^[0-9]{6}$'} }, ['password']);
const publicTokens = tokens => ({ accessToken: tokens.accessToken, refreshToken: tokens.refreshToken, tokenType: 'Bearer', expiresIn: accessSeconds });
const nvlAddress = (prefix,slot) => prefix+'.'+slot+'/32';
const limited = max => ({ rateLimit: { max, timeWindow: '1 minute' } });

export async function makeApp(pool, options = {}) {
  const passwordOnly=passwordOnlyMode();
  const setupAllowed=mfaSetupAllowed();
  const emailEnabled=options.emailRegistration ?? registrationEnabled();
  const mailer=emailEnabled ? (Object.hasOwn(options,'registrationMailer') ? options.registrationMailer : await createRegistrationMailer()) : null;
  const {emailRegistration: _emailRegistration, registrationMailer: _registrationMailer, ...fastifyOptions}=options;
  const publicAccount=row=>({...serializeAccount(row,passwordOnly,setupAllowed),...(emailEnabled?{email:row.email??null,emailVerified:Boolean(row.email_verified_at)}:{})});
  const app = Fastify({ logger: false, trustProxy: false, bodyLimit: 8192,
    ajv: { customOptions: { removeAdditional: false, coerceTypes: false } }, ...fastifyOptions });
  const securityJournal=new SecurityJournal();
  const loginBudget=new AttemptBudget({limit:12,windowMs:300000});
  const recoveryBudget=new AttemptBudget({limit:8,windowMs:300000});
  const activationBudget=new AttemptBudget({limit:40,windowMs:60000});
  // Shared home/mobile NAT must not starve a 20-device family subscription.
  // Admit only an authenticated installation ID to this second bounded budget.
  const authorizationBudget=new AttemptBudget({limit:10,windowMs:60000});
  const proxy=proxyPolicy();
  await app.register(rateLimit, { global: true, max: 120, timeWindow: '1 minute',keyGenerator:proxy.key });
  app.addHook('onResponse',async(request,reply)=>{securityJournal.record(request.routeOptions.url,reply.statusCode);});
  function enforceBudget(budget,identity,reply){
    const result=budget.admit(hashToken(identity));
    if(result.allowed)return true;
    reply.header('Retry-After',String(result.retryAfter)).code(429).send({error:'rate_limited'});return false;
  }
  app.addHook('onRequest', async (_, reply) => {
    reply.header('Cache-Control', 'no-store').header('X-Content-Type-Options', 'nosniff').header('Referrer-Policy','no-referrer');
  });
  app.setErrorHandler((error, request, reply) => {
    if (error.statusCode === 429) return reply.code(429).send({ error: 'rate_limited' });
    if (error.validation || error.statusCode === 400) return reply.code(400).send({ error: 'invalid_request' });
    if (error.statusCode === 413) return reply.code(413).send({ error: 'request_too_large' });
    if (transientDatabaseError(error)) return reply.header('Retry-After','5').code(503).send({error:'service_unavailable'});
    return reply.code(500).send({ error: 'internal_error' });
  });

  // Bound memory-hard password operations per process, in addition to IP limits.
  let activeHashes = 0;
  async function passwordWork(fn) {
    if (activeHashes >= 4) return { saturated: true };
    activeHashes++;
    try { return { value: await fn() }; }
    finally { activeHashes--; }
  }
  const dummyHash = await hashPassword(newToken());
  async function event(client, accountId, kind, deviceName = '') {
    await client.query('INSERT INTO account_events(account_id,event_type,device_name) VALUES($1,$2,$3)',[accountId,kind,deviceName]);
    await client.query('DELETE FROM account_events WHERE account_id=$1 AND id IN (SELECT id FROM account_events WHERE account_id=$1 ORDER BY id DESC OFFSET 100)',[accountId]);
  }

  // Check that the reauthenticated session still exists inside the account transaction.
  async function lockActive(client, request, oldHash) {
    const locked = await client.query('SELECT id FROM accounts WHERE id=$1 AND NOT disabled AND password_hash=$2 FOR UPDATE',[request.account.id,oldHash]);
    if (!locked.rowCount) return false;
    const active = await client.query('SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND access_hash=$3 AND access_expires_at>now() AND refresh_expires_at>now() FOR UPDATE',
      [request.account.session_id,request.account.id,hashToken(request.headers.authorization.slice(7))]);
    return active.rowCount > 0;
  }
  async function factor(client, id, otp) {
    const {rows:[row]} = await client.query('SELECT mfa_secret,mfa_last_step,mfa_failures,mfa_blocked_until FROM accounts WHERE id=$1',[id]);
    if (!row?.mfa_secret) return null;
    const key=configuredKey();
    if (!key) return {status:503,error:'mfa_unavailable'};
    if (row.mfa_blocked_until && new Date(row.mfa_blocked_until).getTime()>Date.now()) return {status:429,error:'rate_limited'};
    if (!otp) return {status:403,error:'otp_required'};
    const secret=unseal(row.mfa_secret,key,id);
    let step;
    try { step=matchCounter(secret,otp,row.mfa_last_step); } finally { secret.fill(0); }
    if (step===null) {
      const failures=(row.mfa_blocked_until ? 0 : row.mfa_failures)+1;
      await client.query("UPDATE accounts SET mfa_failures=$1,mfa_blocked_until=CASE WHEN $1::int>=5 THEN now()+interval '5 minutes' ELSE NULL END WHERE id=$2",[failures,id]);
      return {status:403,error:'invalid_otp'};
    }
    await client.query('UPDATE accounts SET mfa_last_step=$1,mfa_failures=0,mfa_blocked_until=NULL WHERE id=$2',[step,id]);
    return null;
  }

  async function issue(client, accountId, deviceName) {
    const t = credentials();
    const id = randomUUID();
    await client.query(
      'INSERT INTO sessions(id,account_id,device_name,access_hash,refresh_hash,access_expires_at,refresh_expires_at) VALUES($1,$2,$3,$4,$5,now()+($6::int * interval \'1 second\'),now()+($7::int * interval \'1 second\'))',
      [id,accountId,deviceName,t.accessHash,t.refreshHash,accessSeconds,refreshSeconds]);
    return { ...publicTokens(t), sessionId: id };
  }

  async function authenticate(request, reply) {
    const token = request.headers.authorization?.match(/^Bearer ([A-Za-z0-9_-]{43})$/)?.[1];
    if (!token) return reply.code(401).send(authError);
    const { rows } = await pool.query(
      `SELECT a.id,a.username,a.role,a.created_at,${emailEnabled?'a.email,a.email_verified_at,':''}(a.mfa_secret IS NOT NULL) AS mfa_enabled,s.id AS session_id FROM sessions s JOIN accounts a ON a.id=s.account_id WHERE s.access_hash=$1 AND s.access_expires_at>now() AND s.refresh_expires_at>now() AND NOT a.disabled`,
      [hashToken(token)]);
    if (!rows[0]) return reply.code(401).send(authError);
    request.account = rows[0];
  }
  app.decorateRequest('account', null);
  registerAdminRoutes(app,pool,{authenticate,passwordWork,factor,securityJournal,proxyEnabled:proxy.enabled,passwordOnly});

  app.get('/live', {config:limited(60)},async()=>({status:'ok'}));
  app.get('/health', {config:limited(60)},async (_, reply) => {
    if(await databaseReady(pool))return {status:'ok'};
    return reply.code(503).send({status:'unavailable'});
  });

  if(emailEnabled)registerEmailRoutes(app,pool,{mailer,hashToken,newToken,validUsername,normalizeUsername,validPassword,hashPassword,passwordWork,issue,event,publicAccount,ipKey:proxy.key,object,string,limited});
  else app.post('/v1/auth/register', { schema: { body: accountBody }, config: limited(5) }, async (request, reply) => {
    const username = normalizeUsername(request.body.username);
    const { password, deviceName = 'Android' } = request.body;
    if (!validUsername(username) || !validPassword(password)) return reply.code(400).send({ error: 'invalid_registration' });
    const result = await passwordWork(() => hashPassword(password));
    if (result.saturated) return reply.code(503).send({ error: 'try_again' });
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const { rows } = await client.query(
        'INSERT INTO accounts(id,username,password_hash) VALUES($1,$2,$3) ON CONFLICT(username) DO NOTHING RETURNING id,username,role,created_at',
        [randomUUID(),username,result.value]);
      if (!rows[0]) { await client.query('ROLLBACK'); return reply.code(409).send({ error: 'registration_unavailable' }); }
      const tokens = await issue(client, rows[0].id, deviceName.trim() || 'Android');
      await event(client,rows[0].id,'register',deviceName.trim() || 'Android');
      await client.query('COMMIT');
      return reply.code(201).send({ account: publicAccount(rows[0]), ...tokens });
    } catch (e) { await client.query('ROLLBACK'); throw e; }
    finally { client.release(); }
  });

  app.post('/v1/auth/login', { schema: { body: emailEnabled?loginBody:accountBody }, config: limited(8) }, async (request, reply) => {
    const { password, deviceName = 'Android' } = request.body;
    if(emailEnabled && Boolean(request.body.username)===Boolean(request.body.identifier))return reply.code(400).send({error:'invalid_request'});
    const username=normalizeUsername(request.body.username??request.body.identifier);
    const byEmail=emailEnabled&&Boolean(request.body.identifier)&&validEmail(normalizeEmail(request.body.identifier));
    if ((!byEmail&&!validUsername(username)) || !validPassword(password)) return reply.code(401).send(authError);
    if(!enforceBudget(loginBudget,username,reply))return;
    const { rows } = await pool.query(byEmail?'SELECT * FROM accounts WHERE lower(email)=$1 AND email_verified_at IS NOT NULL':'SELECT * FROM accounts WHERE username=$1', [username]);
    const user = rows[0];
    const result = await passwordWork(() => verifyPassword(user?.password_hash ?? dummyHash, password));
    if (result.saturated) return reply.code(503).send({ error: 'try_again' });
    if (!user || user.disabled || !result.value) return reply.code(401).send(authError);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const locked = await client.query('SELECT id FROM accounts WHERE id=$1 AND NOT disabled AND password_hash=$2 FOR UPDATE', [user.id,user.password_hash]);
      if (!locked.rowCount) { await client.query('ROLLBACK'); return reply.code(401).send(authError); }
      const flag = await client.query('SELECT (mfa_secret IS NOT NULL) AS mfa_enabled FROM accounts WHERE id=$1',[user.id]);
      const failure = await factor(client,user.id,request.body.otp);
      if (failure) { await client.query('COMMIT'); return reply.code(failure.status).send({error:failure.error}); }
      await client.query('DELETE FROM sessions WHERE account_id=$1 AND refresh_expires_at<=now()', [user.id]);
      const count = await client.query('SELECT count(*)::int AS n FROM sessions WHERE account_id=$1', [user.id]);
      if (count.rows[0].n >= 20) { await client.query('ROLLBACK'); return reply.code(409).send({ error: 'session_limit' }); }
      const tokens = await issue(client, user.id, deviceName.trim() || 'Android');
      await event(client,user.id,'login',deviceName.trim() || 'Android');
      await client.query('COMMIT');
      return { account: publicAccount({...user,mfa_secret:null,mfa_enabled:flag.rows[0].mfa_enabled}), ...tokens };
    } catch (e) { await client.query('ROLLBACK'); throw e; }
    finally { client.release(); }
  });

  app.post('/v1/auth/refresh', { schema: { body: tokenBody }, config: limited(20) }, async (request, reply) => {
    if (!validToken(request.body.refreshToken)) return reply.code(401).send(authError);
    const t = credentials();
    // A single atomic update makes the old refresh token unusable, even with concurrent requests.
    const { rows } = await pool.query(
      'UPDATE sessions s SET access_hash=$1,refresh_hash=$2,access_expires_at=now()+($3::int * interval \'1 second\') FROM accounts a WHERE s.account_id=a.id AND NOT a.disabled AND s.refresh_hash=$4 AND s.refresh_expires_at>now() RETURNING s.id',
      [t.accessHash,t.refreshHash,accessSeconds,hashToken(request.body.refreshToken)]);
    if (!rows[0]) return reply.code(401).send(authError);
    return { ...publicTokens(t), sessionId: rows[0].id };
  });

  app.get('/v1/me', { preHandler: authenticate }, async request => ({ account: publicAccount(request.account), sessionId: request.account.session_id }));

  app.get('/v1/sessions', { preHandler: authenticate }, async request => {
    const { rows } = await pool.query('SELECT id,device_name,created_at,refresh_expires_at FROM sessions WHERE account_id=$1 AND refresh_expires_at>now() ORDER BY created_at DESC', [request.account.id]);
    return { sessions: rows.map(s => ({ id:s.id, deviceName:s.device_name, createdAt:s.created_at, expiresAt:s.refresh_expires_at, current:s.id===request.account.session_id })) };
  });

  app.delete('/v1/sessions/:id', { preHandler: authenticate, schema: { params: object({ id: { type:'string', pattern:'^[0-9a-fA-F-]{36}$' } }) } }, async (request, reply) => {
    // Match canonical UUID before casting in PostgreSQL.
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(request.params.id)) return reply.code(400).send({ error:'invalid_request' });
    await pool.query('DELETE FROM sessions WHERE id=$1 AND account_id=$2', [request.params.id,request.account.id]);
    return reply.code(204).send();
  });

  app.post('/v1/auth/password', { preHandler: authenticate, config: limited(5),
    schema: { body: object({ currentPassword: string(256), newPassword: string(256), otp: {type:'string',pattern:'^[0-9]{6}$'} },['currentPassword','newPassword']) } }, async (request, reply) => {
    const { currentPassword, newPassword } = request.body;
    if (!validPassword(currentPassword) || !validPassword(newPassword)) return reply.code(400).send({ error: 'invalid_request' });
    if (currentPassword === newPassword) return reply.code(400).send({ error: 'password_unchanged' });
    const accountId = request.account.id;
    const initial = await pool.query('SELECT password_hash FROM accounts WHERE id=$1 AND NOT disabled',[accountId]);
    const oldHash = initial.rows[0]?.password_hash;
    if (!oldHash) return reply.code(401).send(authError);
    const result = await passwordWork(async () => {
      if (!await verifyPassword(oldHash,currentPassword)) return null;
      return hashPassword(newPassword);
    });
    if (result.saturated) return reply.code(503).send({ error: 'try_again' });
    if (!result.value) return reply.code(403).send({ error: 'invalid_current_password' });
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const locked = await client.query('SELECT id FROM accounts WHERE id=$1 AND NOT disabled AND password_hash=$2 FOR UPDATE',[accountId,oldHash]);
      if (!locked.rowCount) { await client.query('ROLLBACK'); return reply.code(401).send(authError); }
      const active = await client.query('SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND access_hash=$3 AND access_expires_at>now() AND refresh_expires_at>now() FOR UPDATE',
        [request.account.session_id,accountId,hashToken(request.headers.authorization.slice(7))]);
      if (!active.rowCount) { await client.query('ROLLBACK'); return reply.code(401).send(authError); }
      const failure = await factor(client,accountId,request.body.otp);
      if (failure) { await client.query('COMMIT'); return reply.code(failure.status).send({error:failure.error}); }
      await client.query('UPDATE accounts SET password_hash=$1 WHERE id=$2',[result.value,accountId]);
      await client.query('DELETE FROM recovery_codes WHERE account_id=$1',[accountId]);
      await event(client,accountId,'password_change');
      await client.query('DELETE FROM sessions WHERE account_id=$1',[accountId]);
      await client.query('COMMIT');
      return reply.code(204).send();
    } catch (e) { await client.query('ROLLBACK'); throw e; }
    finally { client.release(); }
  });

  app.get('/v1/security/history', { preHandler: authenticate }, async request => {
    const { rows } = await pool.query('SELECT event_type,device_name,created_at FROM account_events WHERE account_id=$1 ORDER BY id DESC LIMIT 50',[request.account.id]);
    return { events: rows.map(row => ({ type:row.event_type,deviceName:row.device_name,createdAt:row.created_at })) };
  });

  app.get('/v1/security/recovery', { preHandler: authenticate }, async request => {
    const { rows } = await pool.query('SELECT count(*)::int AS count FROM recovery_codes WHERE account_id=$1',[request.account.id]);
    return { count: rows[0].count };
  });

  app.post('/v1/security/recovery', { preHandler: authenticate, config: limited(3),
    schema: { body: object({ currentPassword: string(256), otp: {type:'string',pattern:'^[0-9]{6}$'} },['currentPassword']) } }, async (request,reply) => {
    const accountId = request.account.id;
    const currentPassword = request.body.currentPassword;
    if (!validPassword(currentPassword)) return reply.code(400).send({error:'invalid_request'});
    const { rows } = await pool.query('SELECT password_hash FROM accounts WHERE id=$1 AND NOT disabled',[accountId]);
    const oldHash = rows[0]?.password_hash;
    if (!oldHash) return reply.code(401).send(authError);
    const result = await passwordWork(() => verifyPassword(oldHash,currentPassword));
    if (result.saturated) return reply.code(503).send({error:'try_again'});
    if (!result.value) return reply.code(403).send({error:'invalid_current_password'});
    const codes = Array.from({length:8},() => randomBytes(16).toString('hex'));
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      if (!await lockActive(client,request,oldHash)) { await client.query('ROLLBACK'); return reply.code(401).send(authError); }
      const failure = await factor(client,accountId,request.body.otp);
      if (failure) { await client.query('COMMIT'); return reply.code(failure.status).send({error:failure.error}); }
      await client.query('DELETE FROM recovery_codes WHERE account_id=$1',[accountId]);
      for (const code of codes) await client.query('INSERT INTO recovery_codes(account_id,code_hash) VALUES($1,$2)',[accountId,hashToken(code)]);
      await event(client,accountId,'codes_created');
      await client.query('COMMIT');
      return {codes};
    } catch (e) { await client.query('ROLLBACK'); throw e; }
    finally { client.release(); }
  });

  app.post('/v1/auth/recover', { config: limited(5),
    schema: { body: object({ username: string(32,3), code: string(32,32), newPassword: string(256) }) } }, async (request,reply) => {
    const username = normalizeUsername(request.body.username);
    const code = request.body.code.toLowerCase();
    const { newPassword } = request.body;
    if (!validUsername(username) || !/^[0-9a-f]{32}$/.test(code) || !validPassword(newPassword)) return reply.code(400).send({error:'invalid_request'});
    if(!enforceBudget(recoveryBudget,username,reply))return;
    const digest = hashToken(code);
    const initial = await pool.query('SELECT a.id,a.password_hash FROM accounts a JOIN recovery_codes r ON r.account_id=a.id WHERE a.username=$1 AND NOT a.disabled AND r.code_hash=$2',[username,digest]);
    const account = initial.rows[0];
    if (!account) return reply.code(401).send(authError);
    const result = await passwordWork(() => hashPassword(newPassword));
    if (result.saturated) return reply.code(503).send({error:'try_again'});
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const locked = await client.query('SELECT id FROM accounts WHERE id=$1 AND NOT disabled AND password_hash=$2 FOR UPDATE',[account.id,account.password_hash]);
      if (!locked.rowCount) { await client.query('ROLLBACK'); return reply.code(401).send(authError); }
      const used = await client.query('DELETE FROM recovery_codes WHERE account_id=$1 AND code_hash=$2 RETURNING account_id',[account.id,digest]);
      if (!used.rowCount) { await client.query('ROLLBACK'); return reply.code(401).send(authError); }
      await client.query('UPDATE accounts SET password_hash=$1,mfa_secret=NULL,mfa_last_step=-1,mfa_failures=0,mfa_blocked_until=NULL WHERE id=$2',[result.value,account.id]);
      await client.query('DELETE FROM mfa_pending WHERE account_id=$1',[account.id]);
      await client.query('DELETE FROM recovery_codes WHERE account_id=$1',[account.id]);
      await client.query('DELETE FROM sessions WHERE account_id=$1',[account.id]);
      await event(client,account.id,'recovery');
      await client.query('COMMIT');
      return reply.code(204).send();
    } catch (e) { await client.query('ROLLBACK'); throw e; }
    finally { client.release(); }
  });

  app.post('/v1/account/delete', { preHandler: authenticate, config: limited(3),
    schema: { body: object({ currentPassword: string(256), confirmation: {type:'string',const:'DELETE'}, otp: {type:'string',pattern:'^[0-9]{6}$'} },['currentPassword','confirmation']) } }, async (request,reply) => {
    const id = request.account.id;
    const { rows } = await pool.query('SELECT password_hash FROM accounts WHERE id=$1 AND NOT disabled',[id]);
    const hash = rows[0]?.password_hash;
    if (!hash) return reply.code(401).send(authError);
    if (!validPassword(request.body.currentPassword)) return reply.code(400).send({error:'invalid_request'});
    const result = await passwordWork(() => verifyPassword(hash,request.body.currentPassword));
    if (result.saturated) return reply.code(503).send({error:'try_again'});
    if (!result.value) return reply.code(403).send({error:'invalid_current_password'});
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      if (!await lockActive(client,request,hash)) { await client.query('ROLLBACK'); return reply.code(401).send(authError); }
      const failure = await factor(client,id,request.body.otp);
      if (failure) { await client.query('COMMIT'); return reply.code(failure.status).send({error:failure.error}); }
      // Privileged account removal needs a separate administrative policy.
      const deleted = await client.query("DELETE FROM accounts WHERE id=$1 AND role='user' RETURNING id",[id]);
      if (!deleted.rowCount) { await client.query('ROLLBACK'); return reply.code(403).send({error:'privileged_account'}); }
      await client.query('COMMIT');
      return reply.code(204).send();
    } catch (e) { await client.query('ROLLBACK'); throw e; }
    finally { client.release(); }
  });

  app.post('/v1/security/mfa/setup', {preHandler:authenticate,config:limited(3),schema:{body:object({currentPassword:string(256)})}}, async(request,reply)=>{
    if(!setupAllowed)return reply.code(403).send({error:'mfa_setup_disabled'});
    const key=configuredKey();
    if(!key) return reply.code(503).send({error:'mfa_unavailable'});
    const id=request.account.id;
    const {rows:[user]}=await pool.query('SELECT password_hash FROM accounts WHERE id=$1 AND NOT disabled',[id]);
    if(!user || !validPassword(request.body.currentPassword)) return reply.code(400).send({error:'invalid_request'});
    const verified=await passwordWork(()=>verifyPassword(user.password_hash,request.body.currentPassword));
    if(verified.saturated) return reply.code(503).send({error:'try_again'});
    if(!verified.value) return reply.code(403).send({error:'invalid_current_password'});
    const client=await pool.connect();
    try{
      await client.query('BEGIN');
      if(!await lockActive(client,request,user.password_hash)){await client.query('ROLLBACK');return reply.code(401).send(authError);}
      const {rows:[row]}=await client.query('SELECT mfa_secret FROM accounts WHERE id=$1',[id]);
      if(row.mfa_secret){await client.query('ROLLBACK');return reply.code(409).send({error:'mfa_already_enabled'});}
      const secret=generateSecret();
      const encoded=base32(secret);
      const encrypted=seal(secret,key,id);secret.fill(0);
      await client.query("INSERT INTO mfa_pending(account_id,session_id,encrypted_secret,expires_at,failures) VALUES($1,$2,$3,now()+interval '10 minutes',0) ON CONFLICT(account_id) DO UPDATE SET session_id=EXCLUDED.session_id,encrypted_secret=EXCLUDED.encrypted_secret,expires_at=EXCLUDED.expires_at,failures=0",[id,request.account.session_id,encrypted]);
      await client.query('COMMIT');
      return {secret:encoded,expiresIn:600};
    }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
  });

  app.post('/v1/security/mfa/confirm', {preHandler:authenticate,config:limited(8),schema:{body:object({otp:{type:'string',pattern:'^[0-9]{6}$'}})}}, async(request,reply)=>{
    if(!setupAllowed)return reply.code(403).send({error:'mfa_setup_disabled'});
    const key=configuredKey();
    if(!key) return reply.code(503).send({error:'mfa_unavailable'});
    const id=request.account.id,client=await pool.connect();
    try{
      await client.query('BEGIN');
      const {rows:[account]}=await client.query('SELECT password_hash,mfa_secret FROM accounts WHERE id=$1 AND NOT disabled FOR UPDATE',[id]);
      if(!account || !await lockActive(client,request,account.password_hash)){await client.query('ROLLBACK');return reply.code(401).send(authError);}
      if(account.mfa_secret){await client.query('ROLLBACK');return reply.code(409).send({error:'mfa_already_enabled'});}
      const {rows:[pending]}=await client.query('SELECT encrypted_secret,failures FROM mfa_pending WHERE account_id=$1 AND session_id=$2 AND expires_at>now() FOR UPDATE',[id,request.account.session_id]);
      if(!pending){await client.query('ROLLBACK');return reply.code(409).send({error:'mfa_setup_expired'});}
      const secret=unseal(pending.encrypted_secret,key,id);
      let step;try{step=matchCounter(secret,request.body.otp);}finally{secret.fill(0);}
      if(step===null){
        if(pending.failures>=4) await client.query('DELETE FROM mfa_pending WHERE account_id=$1',[id]);
        else await client.query('UPDATE mfa_pending SET failures=failures+1 WHERE account_id=$1',[id]);
        await client.query('COMMIT');return reply.code(403).send({error:'invalid_otp'});
      }
      const codes=Array.from({length:8},()=>randomBytes(16).toString('hex'));
      await client.query('UPDATE accounts SET mfa_secret=$1,mfa_last_step=$2,mfa_failures=0,mfa_blocked_until=NULL WHERE id=$3',[pending.encrypted_secret,step,id]);
      await client.query('DELETE FROM mfa_pending WHERE account_id=$1',[id]);
      await client.query('DELETE FROM recovery_codes WHERE account_id=$1',[id]);
      for(const code of codes) await client.query('INSERT INTO recovery_codes(account_id,code_hash) VALUES($1,$2)',[id,hashToken(code)]);
      await client.query('DELETE FROM sessions WHERE account_id=$1 AND id<>$2',[id,request.account.session_id]);
      await event(client,id,'mfa_enabled');
      await client.query('COMMIT');return {codes};
    }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
  });

  app.post('/v1/security/mfa/disable', {preHandler:authenticate,config:limited(3),schema:{body:object({currentPassword:string(256),otp:{type:'string',pattern:'^[0-9]{6}$'}})}}, async(request,reply)=>{
    const id=request.account.id;
    const {rows:[user]}=await pool.query('SELECT password_hash FROM accounts WHERE id=$1 AND NOT disabled',[id]);
    if(!user || !validPassword(request.body.currentPassword)) return reply.code(400).send({error:'invalid_request'});
    const verified=await passwordWork(()=>verifyPassword(user.password_hash,request.body.currentPassword));
    if(verified.saturated) return reply.code(503).send({error:'try_again'});
    if(!verified.value) return reply.code(403).send({error:'invalid_current_password'});
    const client=await pool.connect();
    try{
      await client.query('BEGIN');
      if(!await lockActive(client,request,user.password_hash)){await client.query('ROLLBACK');return reply.code(401).send(authError);}
      const failure=await factor(client,id,request.body.otp);
      if(failure){await client.query('COMMIT');return reply.code(failure.status).send({error:failure.error});}
      await client.query('UPDATE accounts SET mfa_secret=NULL,mfa_last_step=-1,mfa_failures=0,mfa_blocked_until=NULL WHERE id=$1',[id]);
      await client.query('DELETE FROM mfa_pending WHERE account_id=$1',[id]);
      await client.query('DELETE FROM recovery_codes WHERE account_id=$1',[id]);
      await client.query('DELETE FROM sessions WHERE account_id=$1 AND id<>$2',[id,request.account.session_id]);
      await event(client,id,'mfa_disabled');
      await client.query('COMMIT');return reply.code(204).send();
    }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
  });

  registerAgentRoutes(app,pool);
  registerProvisionRoutes(app,pool);

  registerAccessRoutes(app,pool,{authenticate,passwordWork,factor,lockActive,activationBudget:(key,reply)=>enforceBudget(activationBudget,key,reply)});
  registerInvitationRoutes(app,pool,{authenticate,activationBudget:(key,reply)=>enforceBudget(activationBudget,key,reply)});
  registerPromoRoutes(app,pool,{authenticate});
  registerOrderRoutes(app,pool,{authenticate});
  async function authenticateVpn(request,reply){
    const secret=request.headers.authorization?.match(/^Device ([A-Za-z0-9_-]{43})$/)?.[1];
    if(!secret)return authenticate(request,reply);
    const device=await activeDevice(pool,secret);
    if(!device)return reply.code(401).send({error:'device_revoked'});
    request.account={id:device.account_id};request.accessDevice=device;
  }
  app.get('/v1/subscription/center',{preHandler:authenticate,config:limited(20)},async(request,reply)=>{
    const data=await subscriptionCenter(pool,request.account.id);
    if(!data)return reply.code(401).send(authError);
    return data;
  });
  app.get('/v1/plans',{preHandler:authenticate},async()=>{
    const {rows}=await pool.query("SELECT code,title,key_limit,price_minor,currency FROM vpn_plans WHERE enabled AND code IN ('standard','family') ORDER BY key_limit,code");
    return {plans:rows.map(x=>({code:x.code,title:x.title,keyLimit:x.key_limit,priceMinor:x.price_minor,currency:x.currency}))};
  });
  app.get('/v1/subscription',{preHandler:authenticate},async(request,reply)=>{
    const {rows:[row]}=await pool.query('SELECT e.plan_code,e.expires_at,e.effective_limit,a.vpn_key_limit,(SELECT count(*)::int FROM vpn_access_devices d WHERE d.account_id=a.id) AS used FROM vpn_entitlements e JOIN accounts a ON a.id=e.account_id WHERE e.account_id=$1 AND NOT a.disabled',[request.account.id]);
    if(!row)return reply.code(401).send(authError);
    return {planCode:row.plan_code,expiresAt:row.expires_at,lifetime:row.plan_code!=='none'&&row.expires_at===null,effectiveLimit:row.effective_limit,accountLimit:row.effective_limit,used:row.used,daysRemaining:row.expires_at?Math.max(0,Math.ceil((new Date(row.expires_at).getTime()-Date.now())/86400000)):row.plan_code==='none'?0:null};
  });
  app.get('/v1/subscription/history',{preHandler:authenticate},async request=>{
    const {rows}=await pool.query('SELECT id::text,kind,previous_plan,plan_code,previous_expires_at,expires_at,added_days,source,created_at,previous_lifetime,lifetime FROM vpn_subscription_events WHERE account_id=$1 ORDER BY vpn_subscription_events.id DESC LIMIT 50',[request.account.id]);
    return {events:rows.map(x=>({id:x.id,kind:x.kind,previousPlan:x.previous_plan,planCode:x.plan_code,previousExpiresAt:x.previous_expires_at,expiresAt:x.expires_at,addedDays:x.added_days,source:x.source,createdAt:x.created_at,previousLifetime:x.previous_lifetime,lifetime:x.lifetime}))};
  });
  app.get('/v1/vpn/servers',{preHandler:authenticateVpn},async()=>{
    const {rows}=await pool.query(
      "SELECT s.id,s.name,s.country_code,s.city,s.protocol,CASE WHEN s.health_checked_at>now()-interval '2 minutes' THEN s.health ELSE 'unknown' END AS health,s.health_checked_at,s.accepting_requests,n.capacity,n.provision_enabled,n.awg_profile_ciphertext,n.awg_profile_hash,n.awg_confirmed_profile_hash,n.endpoint_ipv4,n.endpoint_port,n.dns_ipv4,COALESCE(used.n,0) AS occupied,COALESCE(waiting.n,0) AS pending FROM vpn_servers s LEFT JOIN vpn_nodes n ON n.server_id=s.id LEFT JOIN LATERAL (SELECT count(*)::int AS n FROM (SELECT slot FROM vpn_address_reservations WHERE server_id=s.id UNION SELECT slot FROM vpn_managed_peers WHERE server_id=s.id) slots WHERE slot BETWEEN 2 AND n.capacity+1) used ON true LEFT JOIN LATERAL (SELECT count(*)::int AS n FROM vpn_enrollment_requests r JOIN accounts a ON a.id=r.account_id WHERE r.server_id=s.id AND NOT a.disabled AND NOT EXISTS (SELECT 1 FROM vpn_address_reservations v WHERE v.request_id=r.id)) waiting ON true WHERE s.enabled");
    return {servers:rankCatalog(rows)};
  });

  // Enrollment is a request only; never claim it has configured the live node.
  app.post('/v1/vpn/requests',{preHandler:authenticateVpn,config:limited(5),
    schema:{body:object({serverId:{type:'string',pattern:'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'},publicKey:string(44,44),deviceName:string(80)})}},async(request,reply)=>{
    const {serverId,publicKey,deviceName}=request.body;
    const bytes=Buffer.from(publicKey,'base64');
    if(bytes.length!==32||bytes.toString('base64')!==publicKey||bytes.every(x=>x===0)||!deviceName.trim()) return reply.code(400).send({error:'invalid_request'});
    const client=await pool.connect();
    try{
      await client.query('BEGIN');
      const active=await client.query('SELECT id,vpn_key_limit FROM accounts WHERE id=$1 AND NOT disabled FOR UPDATE',[request.account.id]);
      if(!active.rowCount){await client.query('ROLLBACK');return reply.code(401).send(authError);}
      const device=request.accessDevice;
      const {rows:[ent]}=await client.query('SELECT plan_code,effective_limit FROM vpn_entitlements WHERE account_id=$1',[request.account.id]);
      if(device){
        const current=await activeDevice(client,request.headers.authorization.slice(7));
        if(!current||current.id!==device.id){await client.query('ROLLBACK');return reply.code(401).send({error:'device_revoked'});}
      }else{
        const session=await client.query('SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND access_hash=$3 AND access_expires_at>now() AND refresh_expires_at>now() FOR UPDATE',[request.account.session_id,request.account.id,hashToken(request.headers.authorization.slice(7))]);
        if(!session.rowCount){await client.query('ROLLBACK');return reply.code(401).send(authError);}
        if(!ent||!['pro','premium'].includes(ent.plan_code)){await client.query('ROLLBACK');return reply.code(409).send({error:'access_key_required'});}
      }
      // Tombstones prohibit reuse of a previously revoked managed public key.
      const retired=await client.query('SELECT id FROM vpn_managed_peers WHERE server_id=$1 AND public_key=$2 AND (revoked OR request_id IS NULL)',[serverId,publicKey]);
      if(retired.rowCount){await client.query('ROLLBACK');return reply.code(409).send({error:'key_retired'});}
      // Retry the same public key for the same account without creating a second reservation.
      const prior=await client.query('SELECT id,account_id,access_device_id FROM vpn_enrollment_requests WHERE server_id=$1 AND public_key=$2',[serverId,publicKey]);
      if(prior.rowCount){
        if(prior.rows[0].account_id!==request.account.id||prior.rows[0].access_device_id!==(device?.id??null)){await client.query('ROLLBACK');return reply.code(409).send({error:'request_conflict'});}
        await client.query('COMMIT');return reply.code(200).send({id:prior.rows[0].id,status:'existing'});
      }
      const server=await client.query('SELECT id,protocol FROM vpn_servers WHERE id=$1 AND enabled AND accepting_requests FOR SHARE',[serverId]);
      if(!server.rowCount){await client.query('ROLLBACK');return reply.code(409).send({error:'server_unavailable'});}
      if(server.rows[0].protocol==='AmneziaWG'&&!device){await client.query('ROLLBACK');return reply.code(403).send({error:'device_authorization_required'});}
      const count=await client.query('SELECT count(*)::int AS n FROM vpn_enrollment_requests WHERE account_id=$1 AND access_device_id IS NOT DISTINCT FROM $2::uuid',[request.account.id,device?.id??null]);
      if(!ent||count.rows[0].n>=(device?1:ent.effective_limit)){await client.query('ROLLBACK');return reply.code(409).send({error:'request_limit'});}
      const id=randomUUID();
      const inserted=await client.query('INSERT INTO vpn_enrollment_requests(id,account_id,server_id,public_key,device_name,access_device_id) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING RETURNING id',[id,request.account.id,serverId,publicKey,device?device.name:deviceName.trim(),device?.id??null]);
      if(!inserted.rowCount){await client.query('ROLLBACK');return reply.code(409).send({error:'request_conflict'});}
      await client.query('COMMIT');return reply.code(201).send({id,status:'pending'});
    }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
  });
  app.get('/v1/vpn/requests',{preHandler:authenticateVpn},async request=>{
    const {rows}=await pool.query('SELECT r.id,r.server_id,r.public_key,r.device_name,r.created_at,s.name,v.slot,n.pool_prefix,m.confirmed_state,m.confirmed_at,m.revoked,s.enabled,a.disabled FROM vpn_enrollment_requests r JOIN vpn_servers s ON s.id=r.server_id LEFT JOIN vpn_address_reservations v ON v.request_id=r.id LEFT JOIN vpn_nodes n ON n.server_id=v.server_id LEFT JOIN vpn_managed_peers m ON m.id=r.id JOIN accounts a ON a.id=r.account_id WHERE r.account_id=$1 AND ($2::uuid IS NULL OR r.access_device_id=$2) ORDER BY r.created_at DESC',[request.account.id,request.accessDevice?.id??null]);
    return {requests:rows.map(x=>({id:x.id,serverId:x.server_id,publicKey:x.public_key,serverName:x.name,deviceName:x.device_name,createdAt:x.created_at,status:x.revoked||!x.enabled||x.disabled?'revoked':x.confirmed_state==='present'&&x.confirmed_at&&Date.now()-new Date(x.confirmed_at).getTime()<120000?'provisioned':x.slot?'reserved':'pending',address:x.slot?nvlAddress(x.pool_prefix,x.slot):null}))};
  });
  // This is an entitlement check, not a tunnel health or internet-reachability probe.
  app.get('/v1/vpn/requests/:id/authorization',{preHandler:authenticateVpn,config:limited(120),
    schema:{params:object({id:{type:'string',pattern:'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'}})}},async(request,reply)=>{
    if(!request.accessDevice)return reply.code(403).send({error:'device_authorization_required'});
    if(!enforceBudget(authorizationBudget,request.accessDevice.id,reply))return;
    const {rows:[row]}=await pool.query(
      "SELECT r.id,CASE WHEN e.plan_code<>'none' AND e.expires_at IS NULL THEN LEAST(120,GREATEST(0,floor(extract(epoch FROM(m.confirmed_at+interval '2 minutes'-now())))),GREATEST(0,floor(extract(epoch FROM(s.health_checked_at+interval '2 minutes'-now())))))::int ELSE LEAST(120,GREATEST(0,floor(extract(epoch FROM(e.expires_at-now())))),GREATEST(0,floor(extract(epoch FROM(m.confirmed_at+interval '2 minutes'-now())))),GREATEST(0,floor(extract(epoch FROM(s.health_checked_at+interval '2 minutes'-now())))))::int END AS remaining_seconds FROM vpn_enrollment_requests r JOIN vpn_entitlements e ON e.account_id=r.account_id JOIN accounts a ON a.id=r.account_id JOIN vpn_access_devices d ON d.id=r.access_device_id AND d.account_id=r.account_id JOIN vpn_servers s ON s.id=r.server_id JOIN vpn_nodes n ON n.server_id=s.id JOIN vpn_managed_peers m ON m.request_id=r.id AND m.server_id=s.id AND m.public_key=r.public_key WHERE r.id=$1 AND r.account_id=$2 AND d.id=$3 AND d.token_hash=$4 AND NOT a.disabled AND s.enabled AND n.provision_enabled AND s.health='online' AND s.health_checked_at>now()-interval '2 minutes' AND m.confirmed_at>now()-interval '2 minutes' AND (s.protocol='WireGuard' OR (s.protocol='AmneziaWG' AND n.awg_profile_ciphertext IS NOT NULL AND n.awg_profile_hash IS NOT NULL AND n.awg_confirmed_profile_hash=n.awg_profile_hash)) AND NOT m.revoked AND m.confirmed_state='present' AND EXISTS (SELECT 1 FROM vpn_eligible_requests x WHERE x.id=r.id)",
      [request.params.id,request.account.id,request.accessDevice.id,hashToken(request.headers.authorization.slice(7))]);
    if(!row||row.remaining_seconds<1)return reply.code(403).send({error:'vpn_access_denied'});
    return {requestId:row.id,remainingSeconds:row.remaining_seconds};
  });

  app.get('/v1/vpn/requests/:id/connection',{preHandler:authenticateVpn,config:limited(20),
    schema:{params:object({id:{type:'string',pattern:'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'}})}},async(request,reply)=>{
    const {rows:[row]}=await pool.query(
      'SELECT r.id,r.server_id,r.public_key,s.protocol,s.enabled,s.health,s.health_checked_at,n.provision_enabled,n.server_public_key,n.pool_prefix,n.endpoint_ipv4,n.endpoint_port,n.dns_ipv4,n.awg_profile_ciphertext,n.awg_profile_hash,n.awg_confirmed_profile_hash,m.slot,m.revoked,m.confirmed_state,m.confirmed_at FROM vpn_enrollment_requests r JOIN accounts a ON a.id=r.account_id JOIN vpn_servers s ON s.id=r.server_id JOIN vpn_nodes n ON n.server_id=s.id JOIN vpn_managed_peers m ON m.request_id=r.id AND m.server_id=s.id AND m.public_key=r.public_key JOIN vpn_address_reservations v ON v.request_id=r.id AND v.server_id=s.id AND v.slot=m.slot WHERE r.id=$1 AND r.account_id=$2 AND NOT a.disabled AND EXISTS (SELECT 1 FROM vpn_eligible_requests e WHERE e.id=r.id) AND r.access_device_id IS NOT DISTINCT FROM $3::uuid',
      [request.params.id,request.account.id,request.accessDevice?.id??null]);
    const result=row?.protocol==='AmneziaWG'&&!request.accessDevice?null:connectionParameters(row);
    if(!result)return reply.code(409).send({error:'connection_unavailable'});
    return result;
  });

  app.delete('/v1/vpn/requests/:id',{preHandler:authenticateVpn,schema:{params:object({id:{type:'string',pattern:'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'}})}},async(request,reply)=>{
    await pool.query('DELETE FROM vpn_enrollment_requests WHERE id=$1 AND account_id=$2 AND ($3::uuid IS NULL OR access_device_id=$3)',[request.params.id,request.account.id,request.accessDevice?.id??null]);
    return reply.code(204).send();
  });

  app.post('/v1/auth/logout', { preHandler: authenticate }, async (request, reply) => {
    await pool.query('DELETE FROM sessions WHERE id=$1 AND account_id=$2', [request.account.session_id,request.account.id]);
    return reply.code(204).send();
  });
  if(process.env.ABYSSCORE_ADMIN_WEB==='true')await registerAdminWeb(app);
  let stopAlerts;
  app.addHook('onListen',async()=>{if(!stopAlerts)stopAlerts=startAlertCollector(pool,securityJournal);});
  app.addHook('onClose',async()=>{if(stopAlerts)await stopAlerts();});
  return app;
}

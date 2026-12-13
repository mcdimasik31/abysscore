import { beginVerification, resendVerification, verificationInput, codeDigest } from './email-verification.mjs';
import { ApiError, digest, hashPassword, verifyPassword, newToken, registrationInput } from './security.mjs';

import { subscriptionRoute } from './subscription-routes.mjs';

const publicUser = user => ({ id: user.id, email: user.email, username: user.username });
async function readJson(req) {
  if (!/^application\/json(?:;|$)/i.test(req.headers['content-type'] ?? ''))
    throw new ApiError(415, 'Ожидается JSON.');
  return new Promise((resolve, reject) => {
    let size = 0, tooLarge = false;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > 4096) { tooLarge = true; chunks.length = 0; return; }
      if (!tooLarge) chunks.push(chunk);
    });
    req.on('error', reject);
    req.on('end', () => {
      if (tooLarge) { reject(new ApiError(413, 'Слишком большой запрос.')); return; }
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error();
        resolve(body);
      } catch { reject(new ApiError(400, 'Некорректный запрос.')); }
    });
  });
}
export async function createApp(store, { trustProxy = false, mailer = null, codeSecret = '' } = {}) {
  const dummyHash = await hashPassword(newToken());
  let activeHashes = 0;
  async function expensive(work) {
    if (activeHashes >= 2) throw new ApiError(503, 'Сервис занят. Повторите попытку позже.');
    activeHashes++;
    try { return await work(); } finally { activeHashes--; }
  }
  async function session(req) {
    const header = req.headers.authorization ?? '';
    if (!/^Bearer [A-Za-z0-9_-]{43}$/.test(header)) throw new ApiError(401, 'Войдите в аккаунт.');
    const tokenHash = digest(header.slice(7));
    const user = await store.userForSession(tokenHash);
    if (!user) throw new ApiError(401, 'Войдите в аккаунт.');
    return { user, tokenHash };
  }
  return async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    function send(status, body) {
      res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(body === undefined ? undefined : JSON.stringify(body));
    }
    try {
      const route = new URL(req.url, 'http://localhost').pathname;
      if (req.method === 'GET' && route === '/health') {
        await store.ping(); send(200, { status: 'ok' }); return;
      }
      if (req.method === 'GET' && route === '/v1/me') {
        send(200, { user: publicUser((await session(req)).user) }); return;
      }
      if (req.method === 'POST' && route === '/v1/auth/logout') {
        await store.deleteSession((await session(req)).tokenHash); send(204); return;
      }
      if (await subscriptionRoute({ req, route, send, session, readJson, store, trustProxy })) return;
      if (req.method !== 'POST' || !['/v1/auth/register', '/v1/auth/login', '/v1/auth/verify-email', '/v1/auth/cancel-registration', '/v1/auth/resend-email'].includes(route))
        throw new ApiError(404, 'Не найдено.');
      const ip = trustProxy ? String(req.headers['x-forwarded-for'] ?? req.socket.remoteAddress).split(',')[0].trim()
        : req.socket.remoteAddress;
      if (!await store.consumeLimit(digest('ip:' + ip), 30, 600))
        throw new ApiError(429, 'Слишком много попыток. Попробуйте позже.');
      const body = await readJson(req);
      if (route.endsWith('/cancel-registration')) {
        const {verificationId}=verificationInput(body,false);
        await store.cancelPending(digest(verificationId));send(204);return;
      }
      if (route.endsWith('/resend-email')) {
        const {verificationId}=verificationInput(body,false);
        send(202,await resendVerification(store,verificationId,ip,mailer,codeSecret));return;
      }
      if (route.endsWith('/verify-email')) {
        const {verificationId,code}=verificationInput(body);
        if (!codeSecret || Buffer.byteLength(codeSecret)<32) throw new ApiError(503,'Сервис временно недоступен.');
        const token=newToken(),expiresAt=new Date(Date.now()+24*60*60*1000);
        const result=await store.completePending(digest(verificationId),codeDigest(codeSecret,verificationId,code),digest(token),expiresAt);
        if(result.state==='invalid')throw new ApiError(400,'Неверный код. Проверьте письмо.');
        if(result.state==='locked')throw new ApiError(410,'Попытки закончились. Отмените и повторите регистрацию.');
        if(result.state==='expired')throw new ApiError(410,'Код истёк или уже использован. Повторите регистрацию.');
        if(result.state==='conflict')throw new ApiError(409,'Email или логин уже заняты. Повторите регистрацию.');
        send(200,{token,expiresAt:expiresAt.toISOString(),user:publicUser(result.user)});return;
      }
      if (route.endsWith('/register')) {
        const input = registrationInput(body);
        if(!mailer || Buffer.byteLength(codeSecret)<32)
          throw new ApiError(503,'Отправка писем пока недоступна. Попробуйте позже.');
        if (!await store.consumeLimit(digest('register-ip:'+ip),6,3600) ||
            !await store.consumeLimit(digest('register-email:'+input.email),3,3600))
          throw new ApiError(429,'Слишком много писем. Попробуйте позже.');
        const existing=await store.findUser(input.email) ?? await store.findUser(input.username.toLowerCase());
        let passwordHash;
        if(existing) {
          const same=existing.email.toLowerCase()===input.email && existing.username.toLowerCase()===input.username.toLowerCase();
          const valid=await expensive(()=>verifyPassword(input.password,existing.password_hash));
          if(!same || !valid || !existing.active || existing.email_verified_at)
            throw new ApiError(409,'Email или логин уже заняты.');
          passwordHash=existing.password_hash;
        } else passwordHash=await expensive(()=>hashPassword(input.password));
        send(202,await beginVerification(store,input,passwordHash,existing?.id,mailer,codeSecret));return;
      }
      const identifier = String(body.identifier ?? '').trim().toLowerCase();
      const password = body.password;
      if (!identifier || identifier.length > 254 || typeof password !== 'string' ||
          Array.from(password).length > 128) throw new ApiError(400, 'Проверьте логин и пароль.');
      if (!await store.consumeLimit(digest('login:' + identifier), 10, 600))
        throw new ApiError(429, 'Слишком много попыток. Попробуйте позже.');
      const user = await store.findUser(identifier);
      const valid = await expensive(() => verifyPassword(password, user?.password_hash ?? dummyHash));
      if (!user || !valid || !user.active) throw new ApiError(401, 'Неверный логин или пароль.');
      if(!user.email_verified_at)throw new ApiError(403,'Подтвердите почту: повторите регистрацию с теми же данными.');
      const token = newToken();
      const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
      await store.createSession(digest(token), user.id, expiresAt);
      send(200, { token, expiresAt: expiresAt.toISOString(), user: publicUser(user) });
    } catch (error) {
      const status = error instanceof ApiError ? error.status : 503;
      if (status === 429) res.setHeader('Retry-After', '600');
      send(status, { message: error instanceof ApiError ? error.message : 'Сервис временно недоступен.' });
    }
  };
}

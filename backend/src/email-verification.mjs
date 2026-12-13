import { randomInt, createHmac } from 'node:crypto';
import { ApiError, digest, newToken } from './security.mjs';

export const codeDigest = (secret, id, code) =>
  createHmac('sha256', secret).update(id + ':' + code).digest('hex');
export async function beginVerification(store, input, passwordHash, existingUserId, mailer, secret) {
  if (!mailer || typeof secret !== 'string' || Buffer.byteLength(secret) < 32)
    throw new ApiError(503, 'Отправка писем пока недоступна. Попробуйте позже.');
  const id = newToken(), code = String(randomInt(1000000)).padStart(6, '0');
  const pending = await store.createPending({ idHash:digest(id), email:input.email,
    username:input.username, passwordHash, existingUserId,
    codeHash:codeDigest(secret,id,code) });
  try { await mailer.sendCode(input.email,code); }
  catch {
    await store.cancelPending(digest(id));
    throw new ApiError(503, 'Не удалось отправить письмо. Повторите регистрацию позже.');
  }
  return { verificationId:id, expiresAt:pending.expires_at.toISOString(), serverNow:pending.server_now.toISOString() };
}
export function verificationInput(body, needsCode=true) {
  if (typeof body.verificationId !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(body.verificationId) ||
      (needsCode && (typeof body.code !== 'string' || !/^[0-9]{6}$/.test(body.code))))
    throw new ApiError(400, 'Введите код из 6 цифр.');
  return body;
}

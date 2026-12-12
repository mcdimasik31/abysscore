import { randomBytes, scrypt as derive, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(derive);
const options = { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };
export async function hashPassword(password) {
  const salt = randomBytes(16);
  const key = await scrypt(password, salt, 32, options);
  return ['scrypt', options.N, options.r, options.p, salt.toString('hex'), key.toString('hex')].join('$');
}
export async function verifyPassword(password, encoded) {
  const [algorithm, n, r, p, salt, hash] = encoded.split('$');
  if (algorithm !== 'scrypt' || Number(n) !== options.N || Number(r) !== 8 ||
      Number(p) !== 1 || !/^[a-f0-9]{32}$/.test(salt) || !/^[a-f0-9]{64}$/.test(hash)) return false;
  const key = await scrypt(password, Buffer.from(salt, 'hex'), 32, options);
  return timingSafeEqual(key, Buffer.from(hash, 'hex'));
}
export const digest = value => createHash('sha256').update(value).digest('hex');
export const newToken = () => randomBytes(32).toString('base64url');

export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
export function registrationInput(body) {
  const email = String(body.email ?? '').trim().toLowerCase();
  const username = String(body.username ?? '').trim();
  const password = body.password;
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    throw new ApiError(400, 'Укажите корректный email.');
  if (!/^[A-Za-z0-9]{4,24}$/.test(username))
    throw new ApiError(400, 'Логин: от 4 до 24 латинских букв или цифр.');
  if (typeof password !== 'string' || Array.from(password).length < 8 || Array.from(password).length > 128)
    throw new ApiError(400, 'Пароль: от 8 до 128 символов.');
  return { email, username, password };
}

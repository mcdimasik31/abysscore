import argon2 from 'argon2';
import { createHash, randomBytes } from 'node:crypto';

export const normalizeUsername = value => String(value).trim().toLowerCase();
export const validUsername = value => /^[a-z0-9_]{3,32}$/.test(value);
export const validPassword = value => typeof value === 'string' && Array.from(value).length >= 8 && Buffer.byteLength(value, 'utf8') <= 256;
export const hashPassword = value => argon2.hash(value, {
  type: argon2.argon2id, memoryCost: 65536, timeCost: 3, parallelism: 1
});
export const verifyPassword = (hash, value) => argon2.verify(hash, value);
export const newToken = () => randomBytes(32).toString('base64url');
export const validToken = value => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value);
export const hashToken = token => createHash('sha256').update(token).digest('hex');
export const accessSeconds = 15 * 60;
export const refreshSeconds = 30 * 24 * 60 * 60;
export function credentials() {
  const accessToken = newToken(), refreshToken = newToken();
  return { accessToken, refreshToken, accessHash: hashToken(accessToken), refreshHash: hashToken(refreshToken) };
}

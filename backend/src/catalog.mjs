import { randomInt } from 'node:crypto';
import { ApiError } from './security.mjs';

const days = [7, 14, 30, 60, 90, 180, 360];
const makePlan = (code, deviceLimit, prices) => Object.freeze({ code, deviceLimit,
  offers: Object.freeze(days.map((durationDays, i) => Object.freeze({ durationDays,
    amountKopecks: prices[i] * 100, currency: 'RUB' }))) });
export const PLANS = Object.freeze([
  makePlan('STANDART', 5, [90, 150, 290, 490, 690, 1190, 2290]),
  makePlan('FAMILY', 10, [180, 300, 490, 690, 890, 1590, 2990])
]);
export function offerFor(code, durationDays) {
  const plan = PLANS.find(p => p.code === code);
  const offer = plan?.offers.find(o => o.durationDays === durationDays);
  if (!offer) throw new ApiError(400, 'Выберите тариф и допустимый срок подписки.');
  return { ...offer, plan: plan.code, deviceLimit: plan.deviceLimit };
}
export function planFor(code) {
  const plan = PLANS.find(p => p.code === code);
  if (!plan) throw new ApiError(400, 'Неизвестный тариф.');
  return plan;
}
export function newAccessKey() {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  return Array.from({ length: 24 }, () => alphabet[randomInt(alphabet.length)]).join('');
}
export function accessKey(value) {
  if (typeof value !== 'string' || !/^[A-Z0-9]{24}$/.test(value))
    throw new ApiError(400, 'Ключ должен состоять из 24 заглавных латинских букв и цифр.');
  return value;
}
export function uuid(value) {
  if (typeof value !== 'string' || !/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(value))
    throw new ApiError(400, 'Некорректный идентификатор.');
  return value.toLowerCase();
}
export function deviceInput(body) {
  const installationId = uuid(body.installationId);
  const rawName = typeof body.name === 'string' ? body.name : '';
  const name = rawName.trim();
  if (!name || Array.from(name).length > 80 || /[\x00-\x1f\x7f]/.test(rawName) ||
      !['android', 'ios'].includes(body.platform))
    throw new ApiError(400, 'Укажите название устройства и платформу android или ios.');
  const publicKey = body.publicKey;
  if (typeof publicKey !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(publicKey) ||
      Buffer.from(publicKey, 'base64').length !== 32 ||
      Buffer.from(publicKey, 'base64').toString('base64') !== publicKey ||
      Buffer.from(publicKey, 'base64').every(byte => byte === 0))
    throw new ApiError(400, 'Нужен публичный ключ устройства AmneziaWG.');
  return { installationId, name, platform: body.platform, publicKey };
}

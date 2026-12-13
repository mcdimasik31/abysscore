import { PLANS } from './catalog.mjs';
import { ApiError, digest } from './security.mjs';

export async function subscriptionRoute({ req, route, send, session, readJson, store, trustProxy }) {
  if (req.method === 'GET' && route === '/v1/plans') {
    send(200, { plans: PLANS, lifetime: { issuedByAdminOnly: true, purchasable: false } }); return true;
  }
  if (!/^\/v1\/(?:home$|subscriptions(?:\/|$)|device-invites\/redeem$|devices\/[^/]+\/access$|admin\/subscriptions(?:\/|$))/.test(route))
    return false;
  const { user } = await session(req);
  if (!await store.consumeLimit(digest('subscriptions:' + user.id), 90, 60))
    throw new ApiError(429, 'Слишком много запросов. Попробуйте позже.');
  if (req.method === 'POST' && route === '/v1/home') {
    const body = await readJson(req);
    send(200, await store.homeState(user.id, body.installationId)); return true;
  }
  if (req.method === 'GET' && route === '/v1/subscriptions') {
    send(200, { subscriptions: await store.listSubscriptions(user.id) }); return true;
  }
  if (req.method === 'POST' && route === '/v1/device-invites/redeem') {
    const ip = trustProxy ? String(req.headers['x-forwarded-for'] ?? req.socket.remoteAddress).split(',')[0].trim() : req.socket.remoteAddress;
    if (!await store.consumeLimit(digest('invite-user:' + user.id), 10, 600) ||
        !await store.consumeLimit(digest('invite-ip:' + ip), 30, 600))
      throw new ApiError(429, 'Слишком много попыток активации. Попробуйте позже.');
    send(201, await store.redeemInvite(user.id, await readJson(req))); return true;
  }
  if (req.method === 'POST' && route === '/v1/admin/subscriptions') {
    send(201, await store.grantSubscription(user.id, await readJson(req))); return true;
  }
  let match = route.match(/^\/v1\/admin\/subscriptions\/([^/]+)\/renew$/);
  if (match && req.method === 'POST') {
    send(200, await store.renewSubscription(user.id, match[1], await readJson(req))); return true;
  }
  match = route.match(/^\/v1\/subscriptions\/([^/]+)\/devices$/);
  if (match && req.method === 'GET') {
    send(200, { devices: await store.listDevices(user.id, match[1]) }); return true;
  }
  if (match && req.method === 'POST') {
    send(201, { device: await store.addOwnerDevice(user.id, match[1], await readJson(req)) }); return true;
  }
  match = route.match(/^\/v1\/subscriptions\/([^/]+)\/invites$/);
  if (match && req.method === 'POST') {
    await readJson(req);
    send(201, await store.createInvite(user.id, match[1])); return true;
  }
  match = route.match(/^\/v1\/subscriptions\/([^/]+)\/key\/rotate$/);
  if (match && req.method === 'POST') {
    await readJson(req);
    send(200, await store.rotateSubscriptionKey(user.id, match[1])); return true;
  }
  match = route.match(/^\/v1\/subscriptions\/([^/]+)\/devices\/([^/]+)$/);
  if (match && req.method === 'DELETE') {
    send(200, await store.removeDevice(user.id, match[1], match[2])); return true;
  }
  match = route.match(/^\/v1\/devices\/([^/]+)\/access$/);
  if (match && req.method === 'GET') {
    send(200, await store.deviceAccess(user.id, match[1])); return true;
  }
  throw new ApiError(404, 'Не найдено.');
}

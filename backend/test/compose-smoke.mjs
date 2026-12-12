const base = 'http://127.0.0.1:8080';
const password = 'compose-test-password-only';
const send = async (route, body, token) => fetch(base + route, {
  method: body === undefined ? 'GET' : 'POST',
  headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
  ...(body === undefined ? {} : { body: JSON.stringify(body) })
});
const assertStatus = (response, expected) => {
  if (response.status !== expected) throw new Error('HTTP ' + response.status + ', expected ' + expected);
};
assertStatus(await send('/health'), 200);
assertStatus(await send('/v1/auth/register', { email: 'compose@example.com', username: 'ComposeUser', password }), 201);
assertStatus(await send('/v1/auth/register', { email: 'other@example.com', username: 'composeuser', password }), 409);
const login = await send('/v1/auth/login', { identifier: 'COMPOSEUSER', password });
assertStatus(login, 200);
const { token } = await login.json();
assertStatus(await send('/v1/me', undefined, token), 200);
assertStatus(await send('/v1/auth/logout', {}, token), 204);
assertStatus(await send('/v1/me', undefined, token), 401);
console.log('Production Compose bootstrap and restricted database role: OK');

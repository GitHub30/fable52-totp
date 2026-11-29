import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../worker/src/index.js';

// --- Minimal in-memory D1 for the four statements the worker uses ---
function fakeDB() {
  const rows = new Map();
  const gens = new Map();
  return {
    rows,
    prepare(sql) {
      let args = [];
      const users = sql.includes(' users');
      const stmt = {
        bind: (...a) => { args = a; return stmt; },
        async first() {
          if (users) return gens.has(args[0]) ? { gen: gens.get(args[0]) } : null;
          const r = rows.get(args[0]);
          return r ? { ...r } : null;
        },
        async run() {
          let changes = 0;
          if (users) { gens.set(args[0], (gens.get(args[0]) || 0) + 1); changes = 1; }
          else if (sql.startsWith('INSERT')) {
            if (!rows.has(args[0])) { rows.set(args[0], { version: 1, data: args[1] }); changes = 1; }
          } else if (sql.startsWith('UPDATE')) {
            const [data, , sub, version] = args;
            const r = rows.get(sub);
            if (r && r.version === version) { r.version++; r.data = data; changes = 1; }
          } else if (sql.startsWith('DELETE')) changes = rows.delete(args[0]) ? 1 : 0;
          return { meta: { changes } };
        },
      };
      return stmt;
    },
  };
}

// --- Fake Google: our own RSA key served as the JWKS ---
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
const jwk = { ...(await crypto.subtle.exportKey('jwk', pair.publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };
const realFetch = globalThis.fetch;
globalThis.fetch = async (url) => {
  if (String(url).includes('googleapis.com/oauth2/v3/certs')) return new Response(JSON.stringify({ keys: [jwk] }), { headers: { 'cache-control': 'max-age=3600' } });
  return realFetch(url);
};
async function idToken(claims, key = pair.privateKey, header = { alg: 'RS256', kid: 'k1', typ: 'JWT' }) {
  const head = b64u(JSON.stringify(header)) + '.' + b64u(JSON.stringify(claims));
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(head));
  return head + '.' + b64u(sig);
}

const ORIGIN = 'https://app.example';
const env = () => ({ DB: fakeDB(), ALLOWED_ORIGINS: ORIGIN, GOOGLE_CLIENT_ID: 'client-1', SESSION_SECRET: 's'.repeat(40), VAULT_KEY: 'v'.repeat(40) });
const call = (e, path, { method = 'GET', body, token, origin = ORIGIN } = {}) =>
  worker.fetch(new Request('https://api.example' + path, {
    method,
    headers: { ...(origin ? { origin } : {}), ...(body ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  }), e);
const now = () => Math.floor(Date.now() / 1000);
const good = (over = {}) => ({ iss: 'https://accounts.google.com', aud: 'client-1', sub: 'user-1', email: 'u@example.com', exp: now() + 600, ...over });
const acc = { id: 'a1', name: 'A', issuer: '', secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 6, period: 30, createdAt: 1, updatedAt: 1, lastUsedAt: 0, useCount: 0 };

test('auth rejects forged, expired and wrong-audience tokens', async () => {
  const e = env();
  assert.equal((await call(e, '/auth', { method: 'POST', body: { credential: 'a.b.c' } })).status, 401);
  assert.equal((await call(e, '/auth', { method: 'POST', body: { credential: await idToken(good({ aud: 'other' })) } })).status, 401);
  assert.equal((await call(e, '/auth', { method: 'POST', body: { credential: await idToken(good({ exp: now() - 5 })) } })).status, 401);
  assert.equal((await call(e, '/auth', { method: 'POST', body: { credential: await idToken(good({ iss: 'https://evil.example' })) } })).status, 401);
  const other = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  assert.equal((await call(e, '/auth', { method: 'POST', body: { credential: await idToken(good(), other.privateKey) } })).status, 401);
  // "alg: none" / HS256 confusion
  const none = b64u(JSON.stringify({ alg: 'none', kid: 'k1' })) + '.' + b64u(JSON.stringify(good())) + '.';
  assert.equal((await call(e, '/auth', { method: 'POST', body: { credential: none } })).status, 401);
});

test('malformed input is a 4xx, missing secrets fail closed', async () => {
  const e = env();
  const raw = (body) => worker.fetch(new Request('https://api.example/auth', { method: 'POST', headers: { origin: ORIGIN, 'content-type': 'application/json' }, body }), e);
  assert.equal((await raw('null')).status, 400);
  assert.equal((await raw('[1]')).status, 400);
  assert.equal((await raw('{')).status, 400);
  assert.equal((await raw(JSON.stringify({ credential: 'bnVsbA.bnVsbA.!!!' }))).status, 401);
  assert.equal((await raw(JSON.stringify({ credential: 'bnVsbA.bnVsbA.AAAA' }))).status, 401);
  assert.equal((await raw(JSON.stringify({ pad: 'x'.repeat(600 * 1024) }))).status, 413);
  assert.equal((await call({ ...env(), VAULT_KEY: '' }, '/auth', { method: 'POST', body: { credential: await idToken(good()) } })).status, 503);
  assert.equal((await call({ ...env(), SESSION_SECRET: undefined }, '/vault')).status, 503);
});

test('origin allow-list and unauthenticated access', async () => {
  const e = env();
  assert.equal((await call(e, '/vault', { origin: 'https://evil.example' })).status, 403);
  // Same-origin calls (no Origin header, or our own origin) only need a valid session.
  assert.equal((await call(e, '/api/vault', { origin: null })).status, 401);
  assert.equal((await call(e, '/api/vault', { origin: 'https://api.example' })).status, 401);
  assert.equal((await call(e, '/api/auth', { method: 'POST', origin: 'https://evil.example', body: { credential: 'a.b.c' } })).status, 403);
  assert.equal((await call(e, '/api/nope')).status, 404);
  assert.equal((await call(e, '/vault')).status, 401);
  assert.equal((await call(e, '/vault', { token: 'abc.def' })).status, 401);
  const pre = await worker.fetch(new Request('https://api.example/vault', { method: 'OPTIONS', headers: { origin: ORIGIN } }), e);
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get('access-control-allow-origin'), ORIGIN);
});

test('vault round trip, encryption at rest, optimistic concurrency, isolation', async () => {
  const e = env();
  const login = async (sub) => (await (await call(e, '/api/auth', { method: 'POST', body: { credential: await idToken(good({ sub })) } })).json()).token;
  const t1 = await login('user-1'), t2 = await login('user-2');

  assert.deepEqual(await (await call(e, '/vault', { token: t1 })).json(), { version: 0, data: null });
  assert.deepEqual(await (await call(e, '/vault', { method: 'PUT', token: t1, body: { version: 0, data: { accounts: [acc] } } })).json(), { version: 1 });
  // Stored blob must not contain the secret in clear text.
  assert.ok(!e.DB.rows.get('user-1').data.includes('JBSWY3DPEHPK3PXP'));
  assert.deepEqual(await (await call(e, '/vault', { token: t1 })).json(), { version: 1, data: { accounts: [acc] } });
  // Stale writers get a conflict instead of silently overwriting.
  assert.equal((await call(e, '/vault', { method: 'PUT', token: t1, body: { version: 0, data: { accounts: [] } } })).status, 409);
  assert.equal((await call(e, '/vault', { method: 'PUT', token: t1, body: { version: 7, data: { accounts: [] } } })).status, 409);
  assert.equal((await call(e, '/vault', { method: 'PUT', token: t1, body: { version: 1, data: { accounts: [acc, { id: 'gone', deletedAt: 5, updatedAt: 5 }] } } })).status, 200);
  // Another user sees nothing, and cannot decrypt user-1's row even if it is moved under their id.
  assert.deepEqual(await (await call(e, '/vault', { token: t2 })).json(), { version: 0, data: null });
  e.DB.rows.set('user-2', { ...e.DB.rows.get('user-1') });
  assert.equal((await call(e, '/vault', { token: t2 })).status, 500);
  // Validation
  assert.equal((await call(e, '/vault', { method: 'PUT', token: t1, body: { version: 2, data: { accounts: [{ id: 'x', name: 'n', secret: 'not base32!' }] } } })).status, 400);
  assert.equal((await call(e, '/vault', { method: 'PUT', token: t1, body: { version: 2, data: 'nope' } })).status, 400);
  for (const bad of [{ digits: 5e8 }, { period: 1e-300 }, { secret: 'A'.repeat(1025) }, { useCount: -1 }, { algo: 'MD5' }]) {
    assert.equal((await call(e, '/vault', { method: 'PUT', token: t1, body: { version: 2, data: { accounts: [{ ...acc, ...bad }] } } })).status, 400, JSON.stringify(bad));
  }
  assert.equal((await call(e, '/vault', { method: 'PUT', token: t1, body: { version: 2, data: { accounts: [acc, acc] } } })).status, 400);
  // Archived accounts keep their archive time through sync.
  assert.equal((await call(e, '/vault', { method: 'PUT', token: t1, body: { version: 2, data: { accounts: [{ ...acc, archivedAt: 123 }] } } })).status, 200);
  assert.equal((await (await call(e, '/vault', { token: t1 })).json()).data.accounts[0].archivedAt, 123);
  assert.equal((await call(e, '/vault', { method: 'PUT', token: t1, body: { version: 3, data: { accounts: [{ ...acc, archivedAt: 'x' }] } } })).status, 400);
  // Unknown fields are dropped rather than stored.
  assert.equal((await call(e, '/vault', { method: 'PUT', token: t1, body: { version: 3, data: { accounts: [{ ...acc, evil: { nested: 1 } }] } } })).status, 200);
  assert.deepEqual((await (await call(e, '/vault', { token: t1 })).json()).data, { accounts: [acc] });
  // Tampered session token
  const [p, s] = t1.split('.');
  const forged = b64u(JSON.stringify({ sub: 'user-2', exp: now() + 999 })) + '.' + s;
  assert.equal((await call(e, '/vault', { token: forged })).status, 401);
  assert.equal((await call(e, '/vault', { token: p + '.' + s.slice(0, -2) + 'AA' })).status, 401);
  // Delete revokes every existing session, so another device cannot silently re-upload.
  const t1b = await login('user-1');
  assert.equal((await call(e, '/vault', { method: 'DELETE', token: t1 })).status, 200);
  assert.equal((await call(e, '/vault', { token: t1 })).status, 401);
  assert.equal((await call(e, '/vault', { method: 'PUT', token: t1b, body: { version: 0, data: { accounts: [acc] } } })).status, 401);
  const t1c = await login('user-1');
  assert.deepEqual(await (await call(e, '/vault', { token: t1c })).json(), { version: 0, data: null });
  // Sign-out revokes too.
  assert.equal((await call(e, '/signout', { method: 'POST', token: t1c })).status, 200);
  assert.equal((await call(e, '/vault', { token: t1c })).status, 401);
});

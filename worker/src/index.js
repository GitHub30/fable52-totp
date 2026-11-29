// TOTP vault sync API (Cloudflare Worker + D1), mounted under /api of the Worker
// that also serves the static app (see wrangler.toml [assets]).
//   POST   /auth   {credential: <Google ID token>} -> {token, exp, sub, email, name}
//   GET    /vault  -> {version, data}
//   PUT    /vault  {version, data} -> {version} | 409 {version}
//   DELETE /vault  (also revokes every session of the account)
//   POST   /signout (revokes every session of the account)
// Vaults are encrypted at rest with AES-256-GCM using a per-user key derived
// (HKDF) from the VAULT_KEY secret, so a D1 dump alone reveals nothing.
const SESSION_TTL = 30 * 86400;
const MAX_BODY = 512 * 1024;
const GOOGLE_ISS = ['accounts.google.com', 'https://accounts.google.com'];
const enc = new TextEncoder();
const dec = new TextDecoder();

const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
function b64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

// ---------- CORS ----------
// The app is served from this same Worker, so normal calls are same-origin (browsers
// then send no Origin header on GET). A request that does carry an Origin must be our
// own, or one explicitly listed in ALLOWED_ORIGINS (optional, for local development).
// Returns {ok, cors}: `cors` is the origin to echo in CORS headers, if any.
function checkOrigin(req, env) {
  const origin = req.headers.get('origin');
  if (!origin || origin === new URL(req.url).origin) return { ok: true, cors: null };
  const list = (env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
  return list.includes(origin) ? { ok: true, cors: origin } : { ok: false, cors: null };
}
function cors(origin) {
  return origin
    ? {
        'access-control-allow-origin': origin,
        'access-control-allow-methods': 'GET, PUT, POST, DELETE, OPTIONS',
        'access-control-allow-headers': 'authorization, content-type',
        'access-control-max-age': '86400',
        vary: 'origin',
      }
    : { vary: 'origin' };
}
function json(body, status, origin) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      ...cors(origin),
    },
  });
}

// ---------- Google ID token ----------
let jwks = { keys: [], exp: 0, fetched: 0 };
async function googleKey(kid) {
  const now = Date.now();
  // Unknown key ids trigger at most one refetch a minute (they are attacker-controlled input).
  if (now > jwks.exp || (!jwks.keys.some((k) => k.kid === kid) && now - jwks.fetched > 60_000)) {
    jwks.fetched = now;
    const res = await fetch('https://www.googleapis.com/oauth2/v3/certs');
    if (!res.ok) throw new HttpError(503, 'jwks unavailable');
    const maxAge = Number(/max-age=(\d+)/.exec(res.headers.get('cache-control') || '')?.[1] || 3600);
    jwks = { keys: (await res.json()).keys || [], exp: now + Math.min(maxAge, 86400) * 1000, fetched: now };
  }
  const jwk = jwks.keys.find((k) => k.kid === kid);
  if (!jwk) throw new HttpError(401, 'unknown key');
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
}

async function verifyGoogleToken(token, env) {
  if (!env.GOOGLE_CLIENT_ID) throw new HttpError(503, 'sign-in is not configured');
  const parts = String(token || '').split('.');
  if (parts.length !== 3 || token.length > 8192) throw new HttpError(401, 'bad token');
  let header, claims, sig;
  try {
    header = JSON.parse(dec.decode(unb64u(parts[0])));
    claims = JSON.parse(dec.decode(unb64u(parts[1])));
    sig = unb64u(parts[2]);
  } catch { throw new HttpError(401, 'bad token'); }
  if (!header || !claims || typeof header !== 'object' || typeof claims !== 'object') throw new HttpError(401, 'bad token');
  if (header.alg !== 'RS256' || typeof header.kid !== 'string') throw new HttpError(401, 'bad token');
  const key = await googleKey(header.kid);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sig, enc.encode(parts[0] + '.' + parts[1]));
  const now = Date.now() / 1000;
  if (
    !ok ||
    !GOOGLE_ISS.includes(claims.iss) ||
    claims.aud !== env.GOOGLE_CLIENT_ID ||
    typeof claims.sub !== 'string' || !claims.sub ||
    !(claims.exp > now) ||
    (claims.nbf && claims.nbf > now + 300)
  ) throw new HttpError(401, 'bad token');
  return claims;
}

// ---------- Sessions (stateless, HMAC-signed) ----------
const hmacKey = (env) =>
  crypto.subtle.importKey('raw', enc.encode(env.SESSION_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);

// Sessions carry the account's "generation"; bumping it (sign-out, cloud deletion)
// revokes every token issued before.
async function generation(sub, env) {
  return (await env.DB.prepare('SELECT gen FROM users WHERE sub = ?').bind(sub).first())?.gen ?? 0;
}
const bumpGeneration = (sub, env) =>
  env.DB.prepare('INSERT INTO users (sub, gen) VALUES (?, 1) ON CONFLICT(sub) DO UPDATE SET gen = gen + 1').bind(sub).run();

async function issueSession(sub, env) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL;
  const payload = b64u(enc.encode(JSON.stringify({ sub, exp, gen: await generation(sub, env) })));
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(env), enc.encode(payload));
  return { token: payload + '.' + b64u(sig), exp };
}

async function requireSession(req, env) {
  const m = /^Bearer ([\w-]+)\.([\w-]+)$/.exec(req.headers.get('authorization') || '');
  if (!m) throw new HttpError(401, 'unauthorized');
  let ok = false, claims;
  try {
    ok = await crypto.subtle.verify('HMAC', await hmacKey(env), unb64u(m[2]), enc.encode(m[1]));
    claims = JSON.parse(dec.decode(unb64u(m[1])));
  } catch { ok = false; }
  if (!ok || typeof claims?.sub !== 'string' || !(claims.exp > Date.now() / 1000)) throw new HttpError(401, 'unauthorized');
  if (claims.gen !== (await generation(claims.sub, env))) throw new HttpError(401, 'unauthorized');
  return claims.sub;
}

// ---------- Encryption at rest ----------
async function vaultKey(sub, env) {
  const base = await crypto.subtle.importKey('raw', enc.encode(env.VAULT_KEY), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: enc.encode('totp-vault-v1'), info: enc.encode(sub) },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}
async function seal(sub, obj, env) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(sub) }, await vaultKey(sub, env), enc.encode(JSON.stringify(obj))));
  return b64(iv) + '.' + b64(ct);
}
async function open(sub, sealed, env) {
  const [iv, ct] = sealed.split('.');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv), additionalData: enc.encode(sub) }, await vaultKey(sub, env), unb64(ct));
  return JSON.parse(dec.decode(pt));
}

// ---------- Request helpers ----------
async function readJson(req) {
  if (!(req.headers.get('content-type') || '').toLowerCase().startsWith('application/json')) throw new HttpError(415, 'json required');
  if (Number(req.headers.get('content-length') || 0) > MAX_BODY) throw new HttpError(413, 'too large');
  // Stream with a byte cap: content-length is absent on chunked uploads.
  const chunks = [];
  let size = 0;
  if (req.body) {
    const reader = req.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BODY) {
        await reader.cancel();
        throw new HttpError(413, 'too large');
      }
      chunks.push(value);
    }
  }
  const bytes = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) { bytes.set(c, at); at += c.byteLength; }
  let body;
  try { body = JSON.parse(dec.decode(bytes)); } catch { throw new HttpError(400, 'bad json'); }
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new HttpError(400, 'bad json');
  return body;
}

const STR = (v, max) => typeof v === 'string' && v.length <= max;
const TIME = (v) => Number.isInteger(v) && v >= 0 && v <= 1e14;
const INT = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;

/** Validates the vault and rebuilds it from known fields only. Returns null when invalid. */
function cleanVault(data) {
  if (!data || typeof data !== 'object' || !Array.isArray(data.accounts) || data.accounts.length > 2000) return null;
  const ids = new Set();
  const out = [];
  for (const a of data.accounts) {
    if (!a || typeof a !== 'object' || !STR(a.id, 64) || !a.id || ids.has(a.id) || !TIME(a.updatedAt)) return null;
    ids.add(a.id);
    if (a.deletedAt) {
      if (!TIME(a.deletedAt)) return null;
      out.push({ id: a.id, deletedAt: a.deletedAt, updatedAt: a.updatedAt });
      continue;
    }
    const algo = a.algo ?? 'SHA1', digits = a.digits ?? 6, period = a.period ?? 30;
    const issuer = a.issuer ?? '', lastUsedAt = a.lastUsedAt ?? 0, useCount = a.useCount ?? 0;
    const archivedAt = a.archivedAt ?? 0;
    if (
      !STR(a.name, 200) || !STR(issuer, 200) || !STR(a.secret, 1024) || !/^[A-Z2-7]+$/.test(a.secret) ||
      !['SHA1', 'SHA256', 'SHA512'].includes(algo) || !INT(digits, 6, 8) || !INT(period, 1, 3600) ||
      !TIME(a.createdAt) || !TIME(lastUsedAt) || !INT(useCount, 0, 1e9) || !TIME(archivedAt)
    ) return null;
    out.push({ id: a.id, name: a.name, issuer, secret: a.secret, algo, digits, period, createdAt: a.createdAt, updatedAt: a.updatedAt, lastUsedAt, useCount, ...(archivedAt ? { archivedAt } : {}) });
  }
  return { accounts: out };
}

// ---------- Routes ----------
async function handle(req, env, origin, allowed) {
  // Mounted under /api next to the static app.
  const pathname = new URL(req.url).pathname.replace(/^\/api(?=\/|$)/, '') || '/';

  if (pathname === '/' && req.method === 'GET') return json({ ok: true, service: 'totp-sync' }, 200, origin);

  // Other sites may not call the API from a browser. (Bearer tokens, not cookies, are
  // used for auth, so this is defence in depth rather than CSRF protection.)
  if (!allowed) throw new HttpError(403, 'origin not allowed');
  // Fail closed when the deployment is missing its secrets (an empty key would still "encrypt").
  if (!(env.SESSION_SECRET?.length >= 32) || !(env.VAULT_KEY?.length >= 32)) throw new HttpError(503, 'server is not configured');

  if (pathname === '/auth' && req.method === 'POST') {
    const body = await readJson(req);
    const claims = await verifyGoogleToken(body.credential, env);
    const s = await issueSession(claims.sub, env);
    return json({ ...s, sub: claims.sub, email: String(claims.email || ''), name: String(claims.name || '') }, 200, origin);
  }

  if (pathname === '/signout' && req.method === 'POST') {
    await bumpGeneration(await requireSession(req, env), env);
    return json({ ok: true }, 200, origin);
  }

  if (pathname === '/vault') {
    const sub = await requireSession(req, env);
    if (req.method === 'GET') {
      const row = await env.DB.prepare('SELECT version, data FROM vaults WHERE sub = ?').bind(sub).first();
      if (!row) return json({ version: 0, data: null }, 200, origin);
      return json({ version: row.version, data: await open(sub, row.data, env) }, 200, origin);
    }
    if (req.method === 'PUT') {
      const body = await readJson(req);
      const vault = cleanVault(body.data);
      if (!Number.isInteger(body.version) || body.version < 0 || !vault) throw new HttpError(400, 'bad vault');
      const sealed = await seal(sub, vault, env);
      if (sealed.length > 1_500_000) throw new HttpError(413, 'too large');
      const now = Date.now();
      // Optimistic concurrency: the write only lands if the client saw the latest version.
      const res = body.version === 0
        ? await env.DB.prepare('INSERT INTO vaults (sub, version, data, updated_at) VALUES (?, 1, ?, ?) ON CONFLICT(sub) DO NOTHING').bind(sub, sealed, now).run()
        : await env.DB.prepare('UPDATE vaults SET version = version + 1, data = ?, updated_at = ? WHERE sub = ? AND version = ?').bind(sealed, now, sub, body.version).run();
      if (!res.meta.changes) {
        const row = await env.DB.prepare('SELECT version FROM vaults WHERE sub = ?').bind(sub).first();
        return json({ error: 'conflict', version: row?.version ?? 0 }, 409, origin);
      }
      return json({ version: body.version + 1 }, 200, origin);
    }
    if (req.method === 'DELETE') {
      // Revoke first: other signed-in devices must not silently re-upload the vault.
      await bumpGeneration(sub, env);
      await env.DB.prepare('DELETE FROM vaults WHERE sub = ?').bind(sub).run();
      return json({ ok: true }, 200, origin);
    }
    throw new HttpError(405, 'method not allowed');
  }

  throw new HttpError(404, 'not found');
}

export default {
  async fetch(req, env) {
    const { ok, cors: origin } = checkOrigin(req, env);
    if (req.method === 'OPTIONS') return new Response(null, { status: origin ? 204 : 403, headers: cors(origin) });
    try {
      return await handle(req, env, origin, ok);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status, origin);
      console.error(e);
      return json({ error: 'internal error' }, 500, origin);
    }
  },
};

// TOTP vault sync API (Cloudflare Worker + D1).
//   POST   /auth   {credential: <Google ID token>} -> {token, exp, email, name, picture}
//   GET    /vault  -> {version, data}
//   PUT    /vault  {version, data} -> {version} | 409 {version}
//   DELETE /vault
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
function allowedOrigin(req, env) {
  const origin = req.headers.get('origin');
  const list = (env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
  return origin && list.includes(origin) ? origin : null;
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
let jwks = { keys: [], exp: 0 };
async function googleKey(kid) {
  const now = Date.now();
  if (now > jwks.exp || !jwks.keys.some((k) => k.kid === kid)) {
    const res = await fetch('https://www.googleapis.com/oauth2/v3/certs');
    if (!res.ok) throw new HttpError(503, 'jwks unavailable');
    const maxAge = Number(/max-age=(\d+)/.exec(res.headers.get('cache-control') || '')?.[1] || 3600);
    jwks = { keys: (await res.json()).keys || [], exp: now + Math.min(maxAge, 86400) * 1000 };
  }
  const jwk = jwks.keys.find((k) => k.kid === kid);
  if (!jwk) throw new HttpError(401, 'unknown key');
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
}

async function verifyGoogleToken(token, env) {
  if (!env.GOOGLE_CLIENT_ID) throw new HttpError(503, 'sign-in is not configured');
  const parts = String(token || '').split('.');
  if (parts.length !== 3 || token.length > 8192) throw new HttpError(401, 'bad token');
  let header, claims;
  try {
    header = JSON.parse(dec.decode(unb64u(parts[0])));
    claims = JSON.parse(dec.decode(unb64u(parts[1])));
  } catch { throw new HttpError(401, 'bad token'); }
  if (header.alg !== 'RS256' || typeof header.kid !== 'string') throw new HttpError(401, 'bad token');
  const key = await googleKey(header.kid);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, unb64u(parts[2]), enc.encode(parts[0] + '.' + parts[1]));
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

async function issueSession(sub, env) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL;
  const payload = b64u(enc.encode(JSON.stringify({ sub, exp })));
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
  const text = await req.text();
  if (text.length > MAX_BODY) throw new HttpError(413, 'too large');
  try { return JSON.parse(text); } catch { throw new HttpError(400, 'bad json'); }
}

const STR = (v, max) => typeof v === 'string' && v.length <= max;
const NUM = (v) => v === undefined || (typeof v === 'number' && Number.isFinite(v) && v >= 0);
function validVault(data) {
  if (!data || typeof data !== 'object' || !Array.isArray(data.accounts) || data.accounts.length > 2000) return false;
  return data.accounts.every((a) => {
    if (!a || typeof a !== 'object' || !STR(a.id, 64) || !a.id) return false;
    if (![a.createdAt, a.updatedAt, a.deletedAt, a.lastUsedAt, a.useCount, a.digits, a.period].every(NUM)) return false;
    if (a.deletedAt) return true;
    return STR(a.name, 200) && (a.issuer === undefined || STR(a.issuer, 200)) && STR(a.secret, 1024) && /^[A-Z2-7]+$/.test(a.secret) &&
      (a.algo === undefined || ['SHA1', 'SHA256', 'SHA512'].includes(a.algo));
  });
}

// ---------- Routes ----------
async function handle(req, env, origin) {
  const { pathname } = new URL(req.url);

  if (pathname === '/' && req.method === 'GET') return json({ ok: true, service: 'totp-sync' }, 200, origin);

  // Browsers must come from an allowed origin. (Bearer tokens, not cookies, are
  // used for auth, so this is defence in depth rather than CSRF protection.)
  if (!origin) throw new HttpError(403, 'origin not allowed');

  if (pathname === '/auth' && req.method === 'POST') {
    const body = await readJson(req);
    const claims = await verifyGoogleToken(body.credential, env);
    const s = await issueSession(claims.sub, env);
    return json({ ...s, email: claims.email || '', name: claims.name || '', picture: claims.picture || '' }, 200, origin);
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
      if (!Number.isInteger(body.version) || body.version < 0 || !validVault(body.data)) throw new HttpError(400, 'bad vault');
      const sealed = await seal(sub, { accounts: body.data.accounts }, env);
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
      await env.DB.prepare('DELETE FROM vaults WHERE sub = ?').bind(sub).run();
      return json({ ok: true }, 200, origin);
    }
    throw new HttpError(405, 'method not allowed');
  }

  throw new HttpError(404, 'not found');
}

export default {
  async fetch(req, env) {
    const origin = allowedOrigin(req, env);
    if (req.method === 'OPTIONS') return new Response(null, { status: origin ? 204 : 403, headers: cors(origin) });
    try {
      return await handle(req, env, origin);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status, origin);
      console.error(e);
      return json({ error: 'internal error' }, 500, origin);
    }
  },
};

// Turns anything a user can throw at the app (otpauth:// URL, Google Authenticator
// export URL, our own export file, a bare Base32 key) into account drafts.
import { base32Encode, isBase32, isValidKey, normalizeSecret } from './totp.js';

const ALGOS = ['SHA1', 'SHA256', 'SHA512'];
const MAX_NAME = 120;
const MAX_SECRET = 256; // Base32 chars (160 bytes); the sync API rejects anything longer than 1024
const MAX_IMPORT = 500;

function clean(s) {
  // Strip control characters; names are rendered as text only, but keep them tidy.
  return String(s ?? '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, MAX_NAME);
}

function splitLabel(label, issuer, split) {
  let name = clean(label);
  let iss = clean(issuer);
  const i = name.indexOf(':');
  if (split && iss && name.toLowerCase().startsWith(iss.toLowerCase() + ':')) name = name.slice(iss.length + 1).trim();
  else if (split && !iss && i > 0) {
    const prefix = name.slice(0, i).trim();
    const rest = name.slice(i + 1).trim();
    if (!iss) iss = prefix;
    if (prefix.toLowerCase() === iss.toLowerCase()) name = rest;
  }
  return { name, issuer: iss };
}

function intIn(v, def, min, max) {
  if (v == null || v === '') return def;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new Error('invalid-url');
  return n;
}

/** @param split parse "Issuer:account" labels (otpauth URLs); off for our own lossless JSON export. */
export function draft(d, split = true) {
  if (!d || typeof d !== 'object') throw new Error('invalid-url');
  const secret = normalizeSecret(d.secret);
  if (!isBase32(secret) || secret.length > MAX_SECRET) throw new Error('invalid-key');
  const algo = String(d.algo || 'SHA1').toUpperCase().replace('-', '');
  if (!ALGOS.includes(algo)) throw new Error('invalid-url');
  const { name, issuer } = splitLabel(d.name, d.issuer, split);
  return {
    name: name || issuer || 'Account',
    issuer: name ? issuer : '',
    secret,
    algo,
    digits: intIn(d.digits, 6, 6, 8),
    period: intIn(d.period, 30, 5, 600),
  };
}

export function parseOtpauth(text) {
  let u;
  try { u = new URL(text.trim()); } catch { throw new Error('invalid-url'); }
  if (u.protocol !== 'otpauth:') throw new Error('invalid-url');
  // Chrome/Firefox/Safari/Node all expose "totp" as the host of a non-special URL.
  const type = (u.host || u.pathname.replace(/^\/+/, '').split('/')[0]).toLowerCase();
  if (type === 'hotp') throw new Error('hotp');
  if (type !== 'totp') throw new Error('invalid-url');
  let label = u.host ? u.pathname.replace(/^\/+/, '') : u.pathname.replace(/^\/+/, '').split('/').slice(1).join('/');
  try { label = decodeURIComponent(label); } catch { /* keep raw */ }
  const p = u.searchParams;
  if (!p.get('secret')) throw new Error('invalid-key');
  return draft({
    name: label,
    issuer: p.get('issuer'),
    secret: p.get('secret'),
    algo: p.get('algorithm'),
    digits: p.get('digits'),
    period: p.get('period'),
  });
}

export function toOtpauth(a) {
  const label = encodeURIComponent(a.issuer ? `${a.issuer}:${a.name}` : a.name);
  const q = new URLSearchParams({ secret: a.secret });
  if (a.issuer) q.set('issuer', a.issuer);
  if (a.algo && a.algo !== 'SHA1') q.set('algorithm', a.algo);
  if (a.digits && a.digits !== 6) q.set('digits', a.digits);
  if (a.period && a.period !== 30) q.set('period', a.period);
  return `otpauth://totp/${label}?${q}`;
}

// --- Google Authenticator "Transfer accounts" QR (otpauth-migration://) ---
function readProto(buf) {
  const fields = [];
  let i = 0;
  const varint = () => {
    let v = 0, mul = 1;
    for (;;) {
      if (i >= buf.length) throw new Error('invalid-url');
      const b = buf[i++];
      v += (b & 0x7f) * mul;
      if (!(b & 0x80)) return v;
      mul *= 128;
      if (mul > 2 ** 56) throw new Error('invalid-url');
    }
  };
  while (i < buf.length) {
    const tag = varint();
    const wire = tag & 7, no = Math.floor(tag / 8);
    if (wire === 0) fields.push([no, varint()]);
    else if (wire === 2) {
      const len = varint();
      if (i + len > buf.length) throw new Error('invalid-url');
      fields.push([no, buf.subarray(i, i + len)]);
      i += len;
    } else if (wire === 1) i += 8;
    else if (wire === 5) i += 4;
    else throw new Error('invalid-url');
  }
  return fields;
}

export function parseMigration(text) {
  let data;
  try {
    const u = new URL(text.trim());
    if (u.protocol !== 'otpauth-migration:') throw 0;
    const b64 = (u.searchParams.get('data') || '').replace(/ /g, '+').replace(/-/g, '+').replace(/_/g, '/');
    data = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  } catch { throw new Error('invalid-url'); }
  const utf8 = new TextDecoder();
  const out = { accounts: [], hotp: 0, invalid: 0 };
  for (const [no, val] of readProto(data)) {
    if (no !== 1 || !(val instanceof Uint8Array)) continue;
    try {
      const o = {};
      for (const [f, v] of readProto(val)) o[f] = v;
      if (o[6] === 1) { out.hotp++; continue; }
      // Unknown algorithms (e.g. MD5) or digit counts would silently produce wrong codes.
      if (![undefined, 0, 1, 2, 3].includes(o[4]) || ![undefined, 0, 1, 2].includes(o[5])) throw 0;
      if (!(o[1] instanceof Uint8Array) || !o[1].length) throw 0;
      out.accounts.push(draft({
        secret: base32Encode(o[1]),
        name: o[2] ? utf8.decode(o[2]) : '',
        issuer: o[3] ? utf8.decode(o[3]) : '',
        algo: { 2: 'SHA256', 3: 'SHA512' }[o[4]] || 'SHA1',
        digits: o[5] === 2 ? 8 : 6,
      }));
    } catch { out.invalid++; }
  }
  return out;
}

/**
 * @returns {{accounts: object[], key: string|null, hotp: number, invalid: number}}
 * `key` is set when the text is nothing but a bare setup key (needs a name).
 */
export function parseInput(raw) {
  const out = { accounts: [], key: null, hotp: 0, invalid: 0 };
  const text = String(raw || '').trim();
  if (!text || text.length > 2_000_000) return out;

  if (text[0] === '{' || text[0] === '[') {
    try {
      const j = JSON.parse(text);
      const list = Array.isArray(j) ? j : j.accounts;
      if (Array.isArray(list)) {
        for (const a of list) {
          try {
            if (out.accounts.length >= MAX_IMPORT) throw 0;
            out.accounts.push(draft(a, false));
          } catch { out.invalid++; }
        }
        return out;
      }
    } catch { /* not JSON, fall through */ }
  }

  const rest = [];
  for (const line of text.split(/\r?\n/)) {
    const s = line.trim();
    if (!s) continue;
    const lower = s.slice(0, 20).toLowerCase();
    try {
      if (lower.startsWith('otpauth-migration:')) {
        const m = parseMigration(s);
        out.accounts.push(...m.accounts);
        out.hotp += m.hotp;
        out.invalid += m.invalid;
      } else if (lower.startsWith('otpauth:')) {
        out.accounts.push(parseOtpauth(s));
      } else rest.push(s);
    } catch (e) {
      if (e.message === 'hotp') out.hotp++; else out.invalid++;
    }
  }
  if (out.accounts.length > MAX_IMPORT) {
    out.invalid += out.accounts.length - MAX_IMPORT;
    out.accounts.length = MAX_IMPORT;
  }
  if (!out.accounts.length && !out.hotp && !out.invalid && rest.length) {
    // A bare key is one token, or groups of four ("abcd efgh ..."), not ordinary prose.
    const one = rest.join(' ');
    const shaped = /^[A-Za-z2-7]+=*$/.test(one) || /^(?:[A-Za-z2-7]{4}[\s-]+)+[A-Za-z2-7]{1,4}=*$/.test(one);
    if (shaped && isValidKey(one)) out.key = normalizeSecret(one);
  }
  return out;
}

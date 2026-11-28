// RFC 4648 Base32 + RFC 6238 TOTP (WebCrypto). No dependencies.
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export const MIN_KEY_CHARS = 16;

export function normalizeSecret(s) {
  return String(s || '').replace(/[\s\-_]/g, '').replace(/=+$/, '').toUpperCase();
}

export function base32Decode(input) {
  const s = normalizeSecret(input);
  const out = new Uint8Array(Math.floor((s.length * 5) / 8));
  let bits = 0, value = 0, i = 0;
  for (const ch of s) {
    const v = B32.indexOf(ch);
    if (v < 0) throw new Error('invalid-key');
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[i++] = (value >>> bits) & 0xff;
    }
  }
  return out;
}

export function base32Encode(bytes) {
  let bits = 0, value = 0, out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32[(value >>> bits) & 31];
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

/** True when `s` is a Base32 string that decodes to at least one byte. */
export function isBase32(s) {
  const n = normalizeSecret(s);
  if (n.length < 2) return false;
  for (const ch of n) if (B32.indexOf(ch) < 0) return false;
  return true;
}

/** Stricter check used for manually typed / pasted bare keys. */
export function isValidKey(s) {
  return isBase32(s) && normalizeSecret(s).length >= MIN_KEY_CHARS;
}

const HASH = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };
const keyCache = new Map();

function importKey(secret, algo) {
  const id = algo + ':' + secret;
  let k = keyCache.get(id);
  if (!k) {
    k = crypto.subtle.importKey('raw', base32Decode(secret), { name: 'HMAC', hash: HASH[algo] || 'SHA-1' }, false, ['sign']);
    keyCache.set(id, k);
    k.catch(() => keyCache.delete(id));
  }
  return k;
}

export async function hotp(secret, counter, digits = 6, algo = 'SHA1') {
  const key = await importKey(secret, algo);
  const msg = new DataView(new ArrayBuffer(8));
  msg.setUint32(0, Math.floor(counter / 2 ** 32));
  msg.setUint32(4, counter >>> 0);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
  const off = mac[mac.length - 1] & 15;
  const bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

export function totp(acc, nowMs = Date.now()) {
  // Clamp: synced or imported records are untrusted input.
  const period = acc.period >= 1 && acc.period <= 3600 ? acc.period : 30;
  const digits = acc.digits >= 6 && acc.digits <= 8 ? Math.floor(acc.digits) : 6;
  return hotp(acc.secret, Math.floor(nowMs / 1000 / period), digits, acc.algo || 'SHA1');
}

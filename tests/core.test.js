import test from 'node:test';
import assert from 'node:assert/strict';
import { base32Decode, base32Encode, hotp, isValidKey, normalizeSecret, totp } from '../js/totp.js';
import { parseInput, parseMigration, parseOtpauth, toOtpauth } from '../js/parse.js';
import { canonical, mergeVaults, SORTS, tombstone } from '../js/store.js';

const enc = (s) => base32Encode(new TextEncoder().encode(s));

test('base32 round trip and normalisation', () => {
  assert.equal(enc('foobar'), 'MZXW6YTBOI');
  assert.equal(new TextDecoder().decode(base32Decode('mzxw 6ytb-oi==')), 'foobar');
  assert.equal(normalizeSecret('jbsw y3dp ehpk 3pxp'), 'JBSWY3DPEHPK3PXP');
  assert.throws(() => base32Decode('ABC1'));
  assert.equal(isValidKey('ababababaadm'), false); // too short, like the reference screenshot
  assert.equal(isValidKey('JBSWY3DPEHPK3PXP'), true);
  assert.equal(isValidKey('JBSWY3DPEHPK3PX!'), false);
});

test('RFC 4226 HOTP vectors', async () => {
  const secret = enc('12345678901234567890');
  const expected = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
  for (let i = 0; i < expected.length; i++) assert.equal(await hotp(secret, i), expected[i]);
});

test('RFC 6238 TOTP vectors (SHA1/SHA256/SHA512, 8 digits)', async () => {
  const keys = {
    SHA1: enc('12345678901234567890'),
    SHA256: enc('12345678901234567890123456789012'),
    SHA512: enc('1234567890123456789012345678901234567890123456789012345678901234'),
  };
  const vectors = [
    [59, '94287082', '46119246', '90693936'],
    [1111111109, '07081804', '68084774', '25091201'],
    [1234567890, '89005924', '91819424', '93441116'],
    [20000000000, '65353130', '77737706', '47863826'],
  ];
  for (const [time, s1, s256, s512] of vectors) {
    assert.equal(await totp({ secret: keys.SHA1, digits: 8, algo: 'SHA1' }, time * 1000), s1);
    assert.equal(await totp({ secret: keys.SHA256, digits: 8, algo: 'SHA256' }, time * 1000), s256);
    assert.equal(await totp({ secret: keys.SHA512, digits: 8, algo: 'SHA512' }, time * 1000), s512);
  }
});

test('otpauth parsing', () => {
  const a = parseOtpauth('otpauth://totp/Example%20Co:alice@example.com?secret=jbswy3dpehpk3pxp&issuer=Example%20Co&algorithm=SHA256&digits=8&period=60');
  assert.deepEqual(a, { name: 'alice@example.com', issuer: 'Example Co', secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA256', digits: 8, period: 60 });
  assert.deepEqual(parseOtpauth(toOtpauth(a)), a);
  assert.equal(parseOtpauth('otpauth://totp/GitHub:bob?secret=JBSWY3DPEHPK3PXP').issuer, 'GitHub');
  assert.equal(parseOtpauth('otpauth://totp/?secret=JBSWY3DPEHPK3PXP&issuer=Only').name, 'Only');
  assert.throws(() => parseOtpauth('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1'), /hotp/);
  assert.throws(() => parseOtpauth('otpauth://totp/x?secret=not*base32'));
  assert.throws(() => parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=99'));
  assert.throws(() => parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0'));
  assert.throws(() => parseOtpauth('https://example.com/?secret=JBSWY3DPEHPK3PXP'));
});

test('parseInput: bare keys, lists, export JSON, junk', () => {
  assert.equal(parseInput('jbsw y3dp ehpk 3pxp').key, 'JBSWY3DPEHPK3PXP');
  assert.equal(parseInput('hello world').key, null);
  assert.equal(parseInput('').accounts.length, 0);
  const many = parseInput('otpauth://totp/A?secret=JBSWY3DPEHPK3PXP\n\notpauth://totp/B?secret=JBSWY3DPEHPK3PXQ\notpauth://hotp/C?secret=JBSWY3DPEHPK3PXP\notpauth://totp/D');
  assert.equal(many.accounts.length, 2);
  assert.equal(many.hotp, 1);
  assert.equal(many.invalid, 1);
  const j = parseInput(JSON.stringify({ accounts: [{ name: 'x', secret: 'JBSWY3DPEHPK3PXP' }, { name: 'bad' }] }));
  assert.equal(j.accounts.length, 1);
  assert.equal(j.invalid, 1);
  // Our own JSON export round-trips names containing ":" unchanged; oversized keys are refused.
  assert.deepEqual(parseInput(JSON.stringify({ accounts: [{ name: 'user:x', issuer: '', secret: 'JBSWY3DPEHPK3PXP' }] })).accounts[0].name, 'user:x');
  assert.equal(parseInput('otpauth://totp/x?secret=' + 'A'.repeat(257)).invalid, 1);
  // Markup in names is kept as inert text and control characters are stripped.
  assert.equal(parseInput('otpauth://totp/%3Cimg%20src=x%20onerror=alert(1)%3E%00?secret=JBSWY3DPEHPK3PXP').accounts[0].name, '<img src=x onerror=alert(1)>');
});

test('Google Authenticator migration payload', () => {
  // MigrationPayload{ otp_parameters{ secret="Hello!\xDE\xAD\xBE\xEF", name="alice", issuer="Example", SHA1, SIX, TOTP } , HOTP entry }
  const secret = [0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef];
  const str = (s) => [...new TextEncoder().encode(s)];
  const field = (no, bytes) => [(no << 3) | 2, bytes.length, ...bytes];
  const p1 = [...field(1, secret), ...field(2, str('Example:alice')), ...field(3, str('Example')), 0x20, 1, 0x28, 1, 0x30, 2];
  const p2 = [...field(1, secret), ...field(2, str('counter')), 0x30, 1];
  const payload = [...field(1, p1), ...field(1, p2), 0x10, 1];
  const url = 'otpauth-migration://offline?data=' + encodeURIComponent(Buffer.from(payload).toString('base64'));
  const r = parseMigration(url);
  assert.equal(r.hotp, 1);
  assert.deepEqual(r.accounts, [{ name: 'alice', issuer: 'Example', secret: base32Encode(Uint8Array.from(secret)), algo: 'SHA1', digits: 6, period: 30 }]);
  assert.equal(parseInput(url).accounts.length, 1);
  assert.throws(() => parseMigration('otpauth-migration://offline?data=%%%'));
  // One corrupt entry must not discard the others; MD5 entries are rejected, not mislabelled as SHA1.
  const md5 = [...field(1, secret), ...field(2, str('md5')), 0x20, 4, 0x30, 2];
  const broken = [0x0f, 0x01];
  const mixed = parseMigration('otpauth-migration://offline?data=' + encodeURIComponent(Buffer.from([...field(1, p1), ...field(1, broken), ...field(1, md5)]).toString('base64')));
  assert.equal(mixed.accounts.length, 1);
  assert.equal(mixed.invalid, 2);
});

test('vault merge is commutative, idempotent and honours tombstones', () => {
  const A = { id: 'a', name: 'A', issuer: '', secret: 'JBSWY3DPEHPK3PXP', createdAt: 1, updatedAt: 5, lastUsedAt: 10, useCount: 3 };
  const A2 = { ...A, name: 'A renamed', updatedAt: 9, lastUsedAt: 4, useCount: 1 };
  const B = { id: 'b', name: 'B', issuer: '', secret: 'JBSWY3DPEHPK3PXQ', createdAt: 2, updatedAt: 2, lastUsedAt: 0, useCount: 0 };
  const Bdead = { id: 'b', deletedAt: 50, updatedAt: 50 };
  const now = 1000;
  const m1 = mergeVaults([A, B], [A2, Bdead], now);
  const m2 = mergeVaults([A2, Bdead], [A, B], now);
  assert.equal(canonical(m1), canonical(m2));
  assert.equal(canonical(mergeVaults(m1, m1, now)), canonical(m1));
  const a = m1.find((r) => r.id === 'a');
  assert.equal(a.name, 'A renamed');
  assert.equal(a.lastUsedAt, 10);
  assert.equal(a.useCount, 3);
  assert.ok(m1.find((r) => r.id === 'b').deletedAt);
  // Same key added on two devices collapses to the older record on both sides.
  const dup = { ...A, id: 'z', createdAt: 7, updatedAt: 7, useCount: 9 };
  const d1 = mergeVaults([A], [dup], now), d2 = mergeVaults([dup], [A], now);
  assert.equal(canonical(d1), canonical(d2));
  assert.equal(d1.filter((r) => !r.deletedAt).length, 1);
  assert.equal(d1.find((r) => r.id === 'a').useCount, 9);
  // Old tombstones are eventually dropped.
  assert.equal(mergeVaults([Bdead], [], 50 + 181 * 864e5).length, 1);
  assert.equal(mergeVaults([Bdead], [], 50 + 6 * 365 * 864e5).length, 0);
  // A delete always beats the record it replaces, even if this device's clock is behind.
  const future = { ...A, updatedAt: 9_000_000 };
  const dead = tombstone(future, 5_000);
  assert.ok(mergeVaults([future], [dead], now).find((r) => r.id === 'a').deletedAt);
  // Equal timestamps with different content still converge regardless of order.
  const x = { ...A, name: 'x' }, y = { ...A, name: 'y' };
  assert.equal(canonical(mergeVaults([x], [y], now)), canonical(mergeVaults([y], [x], now)));
});

test('sort orders', () => {
  const list = [
    { id: '1', createdAt: 1, lastUsedAt: 100, useCount: 1 },
    { id: '2', createdAt: 2, lastUsedAt: 50, useCount: 9 },
    { id: '3', createdAt: 200, lastUsedAt: 0, useCount: 0 },
  ];
  const ids = (k) => [...list].sort(SORTS[k]).map((a) => a.id).join('');
  assert.equal(ids('recent'), '312'); // just-added counts as recent
  assert.equal(ids('frequent'), '213');
  assert.equal(ids('added'), '123');
});

test('every language has every UI string', async () => {
  const { dict } = await import('../js/i18n.js');
  const base = Object.keys(dict.en).sort();
  for (const [code, d] of Object.entries(dict)) {
    assert.deepEqual(Object.keys(d).sort(), base, `language "${code}" is missing or has extra keys`);
    for (const [k, v] of Object.entries(d)) {
      // Placeholders must survive translation.
      assert.deepEqual((v.match(/\{\w+\}/g) || []).sort(), (dict.en[k].match(/\{\w+\}/g) || []).sort(), `${code}.${k}`);
    }
  }
});

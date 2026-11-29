// Local persistence (localStorage) + pure merge logic shared with cloud sync.
const K_VAULT = 'totp.vault.v1';
const K_HISTORY = 'totp.history.v1';
const K_PREFS = 'totp.prefs.v1';
const K_SESSION = 'totp.session.v1';
const HISTORY_MAX = { use: 1000, other: 500 }; // separate caps: copies must not evict setup-key history
const K_OWNER = 'totp.owner.v1';
const K_NOAUTO = 'totp.noauto.v1';
// Tombstones are tiny; keep them for years so a long-offline device cannot resurrect a deleted account.
const TOMBSTONE_TTL = 5 * 365 * 864e5;

function read(key, fallback) {
  try {
    const v = JSON.parse(localStorage.getItem(key));
    return v ?? fallback;
  } catch { return fallback; }
}
function write(key, value) {
  try {
    if (value == null) localStorage.removeItem(key);
    else localStorage.setItem(key, JSON.stringify(value));
    return true;
  } catch { return false; }
}

export const uid = () => crypto.randomUUID();

/** All records, including tombstones ({id, deletedAt, updatedAt}). */
export function loadVault() {
  const v = read(K_VAULT, []);
  if (!Array.isArray(v)) return [];
  // Storage is untrusted (hand edits, old versions, sync): drop records the UI could choke on.
  return v
    .filter((a) => a && typeof a.id === 'string' && (a.deletedAt || (typeof a.name === 'string' && typeof a.secret === 'string')))
    .map((a) => (a.deletedAt || typeof a.issuer === 'string' ? a : { ...a, issuer: '' }));
}
export const saveVault = (list) => write(K_VAULT, list);
export const live = (list) => list.filter((a) => !a.deletedAt);
/** Shown in the code list. Archived accounts are kept (and synced) but hidden. */
export const active = (list) => live(list).filter((a) => !a.archivedAt);
export const archived = (list) => live(list).filter((a) => a.archivedAt);

export const loadHistory = () => {
  const h = read(K_HISTORY, []);
  return Array.isArray(h) ? h : [];
};
export function logEvent(type, acc) {
  const h = loadHistory().filter((e) => e && typeof e.t === 'number');
  h.push({ t: Date.now(), type, id: acc.id, label: label(acc) });
  const uses = h.filter((e) => e.type === 'use').slice(-HISTORY_MAX.use);
  const other = h.filter((e) => e.type !== 'use').slice(-HISTORY_MAX.other);
  write(K_HISTORY, [...uses, ...other].sort((a, b) => a.t - b.t));
}
export const clearHistory = () => write(K_HISTORY, null);

export const loadPrefs = () => ({ sort: 'recent', theme: 'auto', lang: '', ...read(K_PREFS, {}) });
export const savePrefs = (p) => write(K_PREFS, p);
export const loadSession = () => read(K_SESSION, null);
export const saveSession = (s) => write(K_SESSION, s);
/** Google subject id of the account this device's vault was last synced with. */
export const loadOwner = () => read(K_OWNER, null);
export const saveOwner = (sub) => write(K_OWNER, sub);
export const loadNoAuto = () => !!read(K_NOAUTO, false);
export const saveNoAuto = (v) => write(K_NOAUTO, v ? true : null);

export const label = (a) => (a.issuer ? `${a.issuer}: ${a.name}` : a.name);

export function newAccount(d, now = Date.now()) {
  return { id: uid(), ...d, createdAt: now, updatedAt: now, lastUsedAt: 0, useCount: 0 };
}
/** Always newer than the record it replaces, even when this device's clock is behind. */
export function tombstone(a, now = Date.now()) {
  const at = Math.max(now, (a.updatedAt || 0) + 1);
  return { id: a.id, deletedAt: at, updatedAt: at };
}

const sameKey = (a) => `${a.secret}|${(a.issuer || '').toLowerCase()}|${(a.name || '').toLowerCase()}`;
export const findDuplicate = (list, d) => live(list).find((a) => sameKey(a) === sameKey(d));

export const SORTS = {
  // A freshly added account counts as "just used": its first code is needed right away.
  recent: (a, b) => Math.max(b.lastUsedAt || 0, b.createdAt) - Math.max(a.lastUsedAt || 0, a.createdAt) || (a.id < b.id ? -1 : 1),
  frequent: (a, b) => (b.useCount || 0) - (a.useCount || 0) || (b.lastUsedAt || 0) - (a.lastUsedAt || 0) || a.createdAt - b.createdAt,
  added: (a, b) => a.createdAt - b.createdAt || (a.id < b.id ? -1 : 1),
};

/**
 * Last-writer-wins per record (by updatedAt), usage counters merged by max.
 * Deterministic and commutative, so every device converges on the same vault.
 */
export function mergeVaults(a, b, now = Date.now()) {
  const map = new Map();
  for (const rec of [...a, ...b]) {
    if (!rec || typeof rec.id !== 'string') continue;
    const cur = map.get(rec.id);
    if (!cur) { map.set(rec.id, { ...rec }); continue; }
    const dt = (rec.updatedAt || 0) - (cur.updatedAt || 0);
    // Ties: deletion wins, then a content comparison so the result never depends on argument order.
    const recWins = dt !== 0 ? dt > 0
      : !!rec.deletedAt !== !!cur.deletedAt ? !!rec.deletedAt
      : JSON.stringify(sortKeys(rec)) > JSON.stringify(sortKeys(cur));
    const newer = recWins ? rec : cur;
    const m = { ...newer };
    if (!m.deletedAt) {
      m.lastUsedAt = Math.max(cur.lastUsedAt || 0, rec.lastUsedAt || 0);
      m.useCount = Math.max(cur.useCount || 0, rec.useCount || 0);
    }
    map.set(rec.id, m);
  }
  // The same key added independently on two devices: keep the oldest record.
  const seen = new Map();
  const ordered = [...map.values()].sort((x, y) => (x.createdAt || 0) - (y.createdAt || 0) || (x.id < y.id ? -1 : 1));
  for (const rec of ordered) {
    if (rec.deletedAt) continue;
    const k = sameKey(rec);
    const first = seen.get(k);
    if (!first) { seen.set(k, rec); continue; }
    first.lastUsedAt = Math.max(first.lastUsedAt || 0, rec.lastUsedAt || 0);
    first.useCount = Math.max(first.useCount || 0, rec.useCount || 0);
    // Deterministic tombstone time so both devices produce the identical record.
    const at = Math.max(first.updatedAt || 0, rec.updatedAt || 0) + 1;
    map.set(rec.id, { id: rec.id, deletedAt: at, updatedAt: at });
  }
  return [...map.values()]
    .filter((r) => !r.deletedAt || now - r.deletedAt < TOMBSTONE_TTL)
    .sort((x, y) => (x.id < y.id ? -1 : 1));
}

const sortKeys = (r) => Object.keys(r).sort().map((k) => [k, r[k]]);

/** Stable serialisation for change detection. */
export const canonical = (list) =>
  JSON.stringify([...list].sort((x, y) => (x.id < y.id ? -1 : 1)).map((r) => Object.keys(r).sort().map((k) => [k, r[k]])));

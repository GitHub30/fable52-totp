// Google One Tap sign-in + vault sync against the Cloudflare Worker.
import { CONFIG } from './config.js';
import { canonical, live, loadNoAuto, loadOwner, loadSession, loadVault, mergeVaults, saveNoAuto, saveOwner, saveSession, saveVault } from './store.js';
import { locale, t } from './i18n.js';

export const syncEnabled = !!(CONFIG.googleClientId && CONFIG.syncUrl);

const valid = (s) => (s && typeof s.token === 'string' && s.exp * 1000 > Date.now() ? s : null);
let session = valid(loadSession());
let state = 'idle'; // idle | syncing | ok | error | offline
const listeners = new Set();
let onVaultChanged = () => {};

export const getSession = () => session;
export const getState = () => (session ? state : 'off');
export const onSyncChange = (fn) => listeners.add(fn);
export const setVaultListener = (fn) => (onVaultChanged = fn);
const emit = () => listeners.forEach((fn) => fn());
function setState(s) {
  if (state !== s) { state = s; emit(); }
}

async function api(path, opts = {}) {
  const res = await fetch(new URL(CONFIG.syncUrl.replace(/\/$/, '') + path, location.origin), {
    ...opts,
    headers: {
      ...(opts.body ? { 'content-type': 'application/json' } : {}),
      ...(session ? { authorization: 'Bearer ' + session.token } : {}),
    },
    cache: 'no-store',
    credentials: 'omit',
    referrerPolicy: 'no-referrer',
  });
  if (res.status === 401 && session) {
    // Session expired or revoked (sign-out / cloud deletion on another device).
    // Do not silently sign back in and re-upload: the next sign-in needs a click.
    session = null;
    saveSession(null);
    saveNoAuto(true);
    emit();
    throw new Error('unauthorized');
  }
  return res;
}

// ---------- Google Identity Services ----------
let gsiPromise;
let gsiLocale = '';
/** Google fixes its button language when its script first runs on the page. */
export const gsiNeedsReload = () => !!gsiPromise && gsiLocale !== locale();
function loadGsi() {
  if (!gsiPromise) gsiLocale = locale();
  gsiPromise ??= new Promise((resolve, reject) => {
    const s = document.createElement('script');
    // hl: Google's button text follows the app language, not just the browser's.
    s.src = 'https://accounts.google.com/gsi/client?hl=' + encodeURIComponent(locale());
    s.async = true;
    s.onload = () => {
      google.accounts.id.initialize({
        client_id: CONFIG.googleClientId,
        callback: onCredential,
        auto_select: !loadNoAuto(),
        cancel_on_tap_outside: false,
        use_fedcm_for_prompt: true,
        itp_support: true,
      });
      resolve(google.accounts.id);
    };
    s.onerror = () => { gsiPromise = undefined; reject(new Error('gsi')); };
    document.head.append(s);
  });
  return gsiPromise;
}

async function onCredential(resp) {
  try {
    setState('syncing');
    const res = await api('/auth', { method: 'POST', body: JSON.stringify({ credential: resp.credential }) });
    if (!res.ok) throw new Error('auth');
    const next = await res.json();
    // This device's vault belongs to whoever it was last synced with. Never merge it
    // into a different Google account without asking.
    const owner = loadOwner();
    if (owner && owner !== next.sub && live(loadVault()).length && !confirm(t('signin.other'))) {
      saveNoAuto(true);
      return setState('idle');
    }
    session = next;
    saveSession(session);
    saveOwner(session.sub);
    saveNoAuto(false);
    emit();
    document.dispatchEvent(new CustomEvent('totp:signedin'));
    await syncNow();
  } catch {
    setState('error');
    document.dispatchEvent(new CustomEvent('totp:signin-failed'));
  }
}

/** Show One Tap (no-op when signed in or sync is not configured). */
export async function promptOneTap() {
  if (!syncEnabled || session) return;
  try { (await loadGsi()).prompt(); } catch { /* offline or blocked */ }
}

/** Render the standard "Sign in with Google" button as a reliable fallback. */
let buttonSeq = 0;
export async function renderSignInButton(el, theme, locale) {
  if (!syncEnabled) return false;
  const my = ++buttonSeq;
  el.dataset.rendering = '1';
  try {
    const id = await loadGsi();
    if (my !== buttonSeq) return false; // a newer render (language change) took over
    // Render into a fresh element so nothing a previous script instance left behind survives.
    const host = document.createElement('div');
    el.replaceChildren(host);
    el = host;
    // Fixed width: without it Google's fallback button stretches across the whole
    // sheet with its label floating in the middle. "outline" is Google's standard
    // white button, which reads well on both themes.
    id.renderButton(el, {
      type: 'standard', theme: 'outline', size: 'large', shape: 'pill',
      text: 'signin_with', logo_alignment: 'left', width: Math.min(320, el.parentElement.clientWidth || 320), locale,
    });
    return true;
  } catch { return false; } finally {
    if (my === buttonSeq) delete el.closest('[data-rendering]')?.dataset.rendering;
  }
}

export function signOut() {
  try { globalThis.google?.accounts.id.disableAutoSelect(); } catch { /* ignore */ }
  // Best effort: revoke this account's sessions on the server as well.
  if (session) api('/signout', { method: 'POST' }).catch(() => {});
  saveNoAuto(true);
  session = null;
  saveSession(null);
  state = 'idle';
  emit();
}

/** Delete the cloud copy, then sign out. Local accounts are kept. */
export async function deleteCloudData() {
  const res = await api('/vault', { method: 'DELETE' });
  if (!res.ok) throw new Error('delete');
  // The server revoked every session for this account as part of the delete.
  saveNoAuto(true);
  session = null;
  saveSession(null);
  state = 'idle';
  emit();
}

// ---------- Sync ----------
let running = null;
let again = false;
let timer;

export function scheduleSync(delay = 1200) {
  if (!syncEnabled || !session) return;
  clearTimeout(timer);
  timer = setTimeout(syncNow, delay);
}

/** Another tab may have signed out or switched account: storage is the source of truth. */
export function reloadSession() {
  const s = valid(loadSession());
  if (s?.token !== session?.token) { session = s; emit(); }
}

export function syncNow() {
  if (syncEnabled) reloadSession();
  if (!syncEnabled || !session || session.sub !== loadOwner()) return Promise.resolve();
  if (running) { again = true; return running; }
  running = (async () => {
    try {
      if (!navigator.onLine) return setState('offline');
      setState('syncing');
      for (let attempt = 0; attempt < 4; attempt++) {
        const res = await api('/vault');
        if (!res.ok) throw new Error('pull');
        const remote = await res.json();
        const remoteList = Array.isArray(remote.data?.accounts) ? remote.data.accounts : [];
        // Merge synchronously against the freshest local state.
        const local = loadVault();
        const merged = mergeVaults(local, remoteList);
        if (canonical(merged) !== canonical(local)) {
          saveVault(merged);
          onVaultChanged();
        }
        if (canonical(merged) === canonical(remoteList)) return setState('ok');
        const put = await api('/vault', { method: 'PUT', body: JSON.stringify({ version: remote.version, data: { accounts: merged } }) });
        if (put.ok) {
          // A local edit may have landed while the PUT was in flight.
          if (canonical(loadVault()) !== canonical(merged)) again = true;
          return setState('ok');
        }
        if (put.status === 400 || put.status === 413) {
          document.dispatchEvent(new CustomEvent('totp:sync-rejected'));
          throw new Error('rejected');
        }
        if (put.status !== 409) throw new Error('push');
      }
      throw new Error('conflict');
    } catch (e) {
      if (e.message !== 'unauthorized') setState(navigator.onLine ? 'error' : 'offline');
    } finally {
      running = null;
      if (again) { again = false; scheduleSync(300); }
    }
  })();
  return running;
}

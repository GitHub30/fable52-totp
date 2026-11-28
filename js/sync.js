// Google One Tap sign-in + vault sync against the Cloudflare Worker.
import { CONFIG } from './config.js';
import { canonical, loadSession, loadVault, mergeVaults, saveSession, saveVault } from './store.js';

export const syncEnabled = !!(CONFIG.googleClientId && CONFIG.syncUrl);

let session = loadSession();
if (session && session.exp * 1000 < Date.now()) session = null;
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
  const res = await fetch(CONFIG.syncUrl.replace(/\/$/, '') + path, {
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
    // Session expired or revoked: fall back to signed-out, One Tap will re-auth.
    session = null;
    saveSession(null);
    emit();
    throw new Error('unauthorized');
  }
  return res;
}

// ---------- Google Identity Services ----------
let gsiPromise;
function loadGsi() {
  gsiPromise ??= new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = 'https://accounts.google.com/gsi/client';
    s.async = true;
    s.onload = () => {
      google.accounts.id.initialize({
        client_id: CONFIG.googleClientId,
        callback: onCredential,
        auto_select: true,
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
    session = await res.json();
    saveSession(session);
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
export async function renderSignInButton(el, theme, locale) {
  if (!syncEnabled) return false;
  try {
    const id = await loadGsi();
    el.textContent = '';
    id.renderButton(el, { type: 'standard', theme: theme === 'dark' ? 'filled_black' : 'outline', size: 'large', shape: 'pill', text: 'signin_with', locale });
    return true;
  } catch { return false; }
}

export function signOut() {
  try { globalThis.google?.accounts.id.disableAutoSelect(); } catch { /* ignore */ }
  session = null;
  saveSession(null);
  state = 'idle';
  emit();
}

/** Delete the cloud copy, then sign out. Local accounts are kept. */
export async function deleteCloudData() {
  const res = await api('/vault', { method: 'DELETE' });
  if (!res.ok) throw new Error('delete');
  signOut();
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

export function syncNow() {
  if (!syncEnabled || !session) return Promise.resolve();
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

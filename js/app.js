import { isBase32, MIN_KEY_CHARS, normalizeSecret, totp } from './totp.js';
import { parseInput, parseOtpauth, toOtpauth } from './parse.js';
import {
  active, archived, clearHistory, findDuplicate, label, live, loadHistory, loadOwner, loadPrefs, loadVault, logEvent,
  newAccount, savePrefs, saveVault, SORTS, tombstone,
} from './store.js';
import { applyLang, lang, locale, pickLang, t } from './i18n.js';
import {
  deleteCloudData, getSession, getState, gsiNeedsReload, onSyncChange, promptOneTap, reloadSession, renderSignInButton,
  scheduleSync, setVaultListener, signOut, syncEnabled, syncNow,
} from './sync.js';

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...children) => {
  const n = document.createElement(tag);
  for (const k in props) {
    if (k === 'class') n.className = props[k];
    else if (k === 'text') n.textContent = props[k];
    else n.setAttribute(k, props[k]);
  }
  n.append(...children);
  return n;
};
const icon = (name) => {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', '#i-' + name);
  svg.setAttribute('aria-hidden', 'true');
  svg.append(use);
  return svg;
};

const list = $('list');
const searchInput = $('search');
const sortSel = $('sort');

let prefs = loadPrefs();
let vault = loadVault();
let visible = [];
let rows = new Map(); // id -> {row, codeEl, counter, code}
let copiedId = null;
let order = null; // frozen row order (ids) so digit keys stay put while the page is in use
let unsaved = false; // storage write failed: keep working from memory

applyLang(pickLang(prefs.lang));
sortSel.value = SORTS[prefs.sort] ? prefs.sort : 'recent';

// ---------- Persistence helpers ----------
/** Re-read storage first so another tab or a sync merge is never overwritten. */
function mutate(fn, resort = false) {
  if (!unsaved) vault = loadVault();
  fn(vault);
  // Tombstones only matter to sync; a device that never synced can drop them.
  if (!loadOwner()) vault = live(vault);
  unsaved = !saveVault(vault);
  render(resort);
  scheduleSync();
  return !unsaved;
}
const storageError = () => toast(t('storage.failed'), { duration: 8000 });

// ---------- Toast ----------
let toastTimer;
const undoStack = []; // pending undo callbacks; survive later toasts until the toast times out
const toastBox = $('toast');
function showToastBox(show) {
  // A manual popover lives in the top layer, so the toast stays visible above modal dialogs.
  try {
    if (toastBox.matches(':popover-open')) toastBox.hidePopover();
    if (show) toastBox.showPopover();
  } catch { /* no popover support: plain fixed element */ }
  toastBox.classList.toggle('show', show);
}
function toast(msg, { onUndo, duration = 3200 } = {}) {
  const btn = $('toastAction');
  $('toastText').textContent = msg;
  if (onUndo) undoStack.push(onUndo);
  btn.hidden = !undoStack.length;
  btn.textContent = t('undo');
  showToastBox(true);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { undoStack.length = 0; showToastBox(false); }, undoStack.length ? 10000 : duration);
}
$('toastAction').addEventListener('click', () => {
  const undo = undoStack.pop();
  if (!undoStack.length) showToastBox(false);
  undo?.();
});

// ---------- List ----------
const fmt = (code) => {
  const cut = Math.floor(code.length / 2);
  return code.slice(0, cut) + ' ' + code.slice(cut);
};
const counterOf = (a, ms = Date.now()) => Math.floor(ms / 1000 / (a.period || 30));

/**
 * @param resort re-apply the sort order. Copying, editing and deleting keep the current
 * order so a row never jumps away under the user and "press 3" keeps meaning the same account.
 */
function render(resort = true) {
  const all = active(vault);
  const q = searchInput.value.trim().toLowerCase();
  const sorted = [...all].sort(SORTS[sortSel.value]);
  if (!resort && order) {
    const pos = new Map(order.map((id, i) => [id, i]));
    sorted.sort((a, b) => (pos.get(a.id) ?? -1) - (pos.get(b.id) ?? -1));
  }
  order = sorted.map((a) => a.id);
  visible = sorted.filter((a) => !q || label(a).toLowerCase().includes(q));
  const focused = document.activeElement?.closest?.('#list [data-id]');
  const focusKey = focused && (focused.dataset.id ? ['id', focused.dataset.id] : ['edit', focused.dataset.edit]);
  const old = rows;
  rows = new Map();
  const frag = document.createDocumentFragment();
  visible.forEach((a, i) => {
    const name = label(a);
    const prev = old.get(a.id);
    const codeEl = el('span', { class: 'code', text: prev ? prev.codeEl.textContent : '       ' });
    // No aria-label: the accessible name is "<account> <code>", so screen readers read the code.
    const copy = el('button', { class: 'copy', type: 'button', 'data-id': a.id, title: t('copy.aria', { name }) },
      el('span', { class: 'label', text: name }), codeEl);
    const own = (a.period || 30) !== 30;
    const left = own ? el('span', { class: 'own-left' }) : null;
    const hint = el('kbd', { class: 'hint', 'aria-hidden': 'true', text: i < 10 ? String((i + 1) % 10) : '' });
    // The inner element slides under the finger; the <li> behind it shows the delete affordance.
    const inner = el('div', { class: 'row-inner' }, copy, ...(left ? [left] : []), hint);
    const row = el('li', { class: 'row' + (a.id === copiedId ? ' copied' : '') + (own ? ' own' : ''), 'data-row': a.id, 'data-del': t('archive') }, inner);
    // Only reuse a previous result that actually finished computing.
    rows.set(a.id, { row, codeEl, left, period: a.period || 30, counter: prev?.code ? prev.counter : -1, code: prev?.code ?? '' });
    frag.append(row);
  });
  list.replaceChildren(frag);
  if (focusKey) list.querySelector(`[data-${focusKey[0]}="${CSS.escape(focusKey[1])}"]`)?.focus();
  $('toolbar').hidden = all.length === 0;
  const empty = $('empty');
  empty.hidden = visible.length > 0;
  if (!visible.length) {
    const searching = all.length > 0;
    $('emptyTitle').textContent = t(searching ? 'empty.search' : 'empty.title');
    $('emptyActions').hidden = searching;
    empty.querySelector('.empty-art').style.display = searching ? 'none' : '';
  }
  paintOwnPeriods();
  updateCodes();
  renderArchiveCount();
}

/** Accounts whose period is not 30 s get their own countdown instead of the shared bar. */
function paintOwnPeriods() {
  const sec = Math.floor(Date.now() / 1000);
  for (const r of rows.values()) {
    if (!r.left) continue;
    const left = r.period - (sec % r.period);
    r.left.textContent = t('remaining', { n: left });
    r.row.classList.toggle('ending-own', left <= 5);
  }
}

function updateCodes() {
  const now = Date.now();
  for (const a of visible) {
    const r = rows.get(a.id);
    const counter = counterOf(a, now);
    if (!r || r.counter === counter) continue;
    r.counter = counter;
    r.code = ''; // never hand out the previous window's code while the new one is computed
    totp(a, now).then(
      (code) => {
        if (r.counter !== counter) return;
        r.code = code;
        r.codeEl.textContent = fmt(code);
      },
      () => { r.code = ''; r.codeEl.textContent = '–'; },
    );
  }
}

// ---------- Clock ----------
const bar = $('progressBar');
function syncBar() {
  bar.style.setProperty('--offset', -((Date.now() % 30000) / 1000) + 's');
  bar.style.animationName = 'none';
  void bar.offsetWidth;
  bar.style.animationName = '';
}
function paintClock() {
  // The time left is shown by the progress bar at the top; the codes turn red for the last 5 s.
  const left = 30 - (Math.floor(Date.now() / 1000) % 30);
  document.body.classList.toggle('ending', left <= 5);
  return left;
}
function tick() {
  if (paintClock() === 30) syncBar();
  paintOwnPeriods();
  updateCodes();
  setTimeout(tick, 1000 - (Date.now() % 1000) + 5);
}

// ---------- Copy ----------
async function writeClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = el('textarea', { readonly: '', style: 'position:fixed;opacity:0;top:0;left:0' });
    ta.value = text;
    document.body.append(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { /* ignore */ }
    ta.remove();
    return ok;
  }
}

async function copyCode(id) {
  const a = active(vault).find((x) => x.id === id);
  if (!a) return;
  const r = rows.get(id);
  // Prefer the code already on screen (keeps the clipboard call inside the user gesture).
  const code = r && r.code && r.counter === counterOf(a) ? r.code : await totp(a).catch(() => '');
  if (!code || !(await writeClipboard(code))) return toast(t('copy.failed'));
  copiedId = id;
  const ok = mutate((v) => {
    const rec = v.find((x) => x.id === id);
    if (!rec || rec.deletedAt) return;
    rec.lastUsedAt = Date.now();
    rec.useCount = (rec.useCount || 0) + 1;
    logEvent('use', rec);
  });
  toast(t('copied', { name: label(a) }), { duration: 2200 });
  if (!ok) setTimeout(storageError, 2300);
  setTimeout(() => {
    if (copiedId === id) { copiedId = null; rows.get(id)?.row.classList.remove('copied'); }
  }, 1500);
}

list.addEventListener('click', (e) => {
  if (suppressClick?.contains(e.target)) { suppressClick = null; return; }
  const copy = e.target.closest('[data-id]');
  if (copy) copyCode(copy.dataset.id);
});

// ---------- Adding ----------
function addDrafts(drafts) {
  const added = [];
  const restored = [];
  let dup = 0;
  searchInput.value = '';
  const ok = mutate((v) => {
    for (const d of drafts) {
      const existing = findDuplicate(v, d);
      if (existing?.archivedAt) {
        delete existing.archivedAt;
        existing.updatedAt = Math.max(Date.now(), (existing.updatedAt || 0) + 1);
        logEvent('restore', existing);
        restored.push(existing);
        continue;
      }
      if (existing) { dup++; continue; }
      const a = newAccount(d);
      v.push(a);
      logEvent('add', a);
      added.push(a);
    }
  }, true);
  if (!ok) storageError();
  else if (added.length) toast(added.length === 1 ? t('added', { name: label(added[0]) }) : t('added.many', { n: added.length }));
  else if (restored.length) toast(t('restored', { name: label(restored[0]) }));
  else if (dup) toast(t('duplicate'));
  const first = added[0] || restored[0];
  if (first) rows.get(first.id)?.row.scrollIntoView({ block: 'nearest' });
  return added.length + restored.length + dup;
}

/** Handle any text (URL list, export file, bare key). Returns true if it was understood. */
const ingestText = (text) => ingestTexts([text]);
/** Each text (file, QR payload, clipboard) is parsed on its own, then everything is added at once. */
function ingestTexts(texts) {
  const r = { accounts: [], key: null, hotp: 0, invalid: 0 };
  const keys = [];
  for (const text of texts) {
    const p = parseInput(text);
    r.accounts.push(...p.accounts);
    if (p.key) keys.push(p.key);
    r.hotp += p.hotp;
    r.invalid += p.invalid;
  }
  if (!r.accounts.length && keys.length === 1) r.key = keys[0];
  if (r.accounts.length) {
    closeDialogs();
    addDrafts(r.accounts);
    if (r.invalid) setTimeout(() => toast(t('import.invalid', { n: r.invalid })), 3300);
    return true;
  }
  if (r.key) { openKeyDialog({ key: r.key }); return true; }
  const msg = t(r.hotp ? 'import.hotp' : r.invalid ? 'import.invalid' : 'import.none', { n: r.invalid });
  // While typing in the add form, report next to the field instead of behind it.
  if (keyDialog.open && !editingId) setError(fKey, msg);
  else toast(msg);
  return false;
}

async function ingestBlobs(blobs) {
  const texts = [];
  for (const b of blobs) {
    try {
      if (b.type.startsWith('image/')) {
        const { decodeBlob } = await import('./qr.js');
        texts.push(...(await decodeBlob(b)));
      } else if (b.size < 2_000_000) texts.push(await b.text());
    } catch { /* unreadable file: reported as "nothing found" below */ }
  }
  ingestTexts(texts);
}

async function pasteFromClipboard() {
  try {
    if (navigator.clipboard.read) {
      const items = await navigator.clipboard.read();
      const blobs = [];
      let text = '';
      for (const it of items) {
        const img = it.types.find((x) => x.startsWith('image/'));
        if (img) blobs.push(await it.getType(img));
        else if (it.types.includes('text/plain')) text += (await (await it.getType('text/plain')).text()) + '\n';
      }
      return blobs.length ? ingestBlobs(blobs) : ingestText(text);
    }
    ingestText(await navigator.clipboard.readText());
  } catch {
    toast(t('paste.denied'), { duration: 5000 });
  }
}

const inField = (n) => n instanceof HTMLElement && (n.matches('input, textarea, select') || n.isContentEditable);

document.addEventListener('paste', (e) => {
  const cd = e.clipboardData;
  if (!cd) return;
  const text = cd.getData('text/plain');
  if (inField(e.target)) {
    // Pasting a whole otpauth URL into any of our text fields adds the account directly.
    if (['fKey', 'fName', 'search'].includes(e.target.id) && /^\s*otpauth(-migration)?:\/\//i.test(text)) {
      e.preventDefault();
      ingestText(text);
    }
    return;
  }
  e.preventDefault();
  const files = [...cd.files];
  if (files.length) ingestBlobs(files);
  else ingestText(text);
});

// Drag & drop anywhere on the page.
let dragDepth = 0, internalDrag = false;
const acceptsDrag = (e) => !internalDrag && [...(e.dataTransfer?.types || [])].some((x) => x === 'Files' || x === 'text/plain' || x === 'text/uri-list');
const dropBox = $('drop');
function showDrop(show) {
  try {
    if (dropBox.matches(':popover-open') !== show) show ? dropBox.showPopover() : dropBox.hidePopover();
  } catch { /* no popover support */ }
  dropBox.classList.toggle('show', show);
}
const hideDrop = () => { dragDepth = 0; showDrop(false); };
addEventListener('dragstart', () => { internalDrag = true; });
addEventListener('dragend', () => { internalDrag = false; });
addEventListener('dragenter', (e) => {
  if (!acceptsDrag(e)) return;
  e.preventDefault();
  dragDepth++;
  showDrop(true);
});
addEventListener('dragover', (e) => {
  if (!acceptsDrag(e)) return;
  e.preventDefault();
  e.dataTransfer.dropEffect = 'copy';
});
addEventListener('dragleave', (e) => {
  if (!acceptsDrag(e)) return;
  if (--dragDepth <= 0) hideDrop();
});
addEventListener('drop', (e) => {
  if (!acceptsDrag(e)) return;
  e.preventDefault();
  hideDrop();
  const dt = e.dataTransfer;
  if (dt.files.length) ingestBlobs([...dt.files]);
  else ingestText(dt.getData('text/plain') || dt.getData('text/uri-list'));
});

// ---------- Dialog plumbing ----------
const dialogs = [...document.querySelectorAll('dialog')];
const anyDialogOpen = () => dialogs.some((d) => d.open);
function closeDialogs() {
  dialogs.forEach((d) => d.open && d.close());
}
function openDialog(d) {
  closeDialogs();
  closeFab();
  d.showModal();
}
for (const d of dialogs) {
  d.addEventListener('click', (e) => {
    if (e.target.closest('[data-close]')) return d.close();
    // A click that lands outside the dialog's box is a click on the backdrop.
    if (e.target !== d || !e.clientX && !e.clientY) return;
    const r = d.getBoundingClientRect();
    if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) d.close();
  });
}

// ---------- Setup key / edit dialog ----------
const keyDialog = $('keyDialog');
const fName = $('fName'), fKey = $('fKey'), fIssuer = $('fIssuer');
let editingId = null;

function setError(input, msg) {
  const err = $(input.id + 'Err');
  input.closest('.field').classList.toggle('invalid', !!msg);
  input.setAttribute('aria-invalid', msg ? 'true' : 'false');
  err.textContent = msg || '';
  err.hidden = !msg;
}

function openKeyDialog({ key = '', edit = null } = {}) {
  const acc = edit ? live(vault).find((a) => a.id === edit) : null;
  if (edit && !acc) return;
  const wasOpen = keyDialog.open && !editingId && !acc;
  editingId = acc ? acc.id : null;
  if (!wasOpen) fName.value = acc ? acc.name : '';
  fIssuer.value = acc ? acc.issuer || '' : '';
  fKey.value = key;
  setError(fName, '');
  setError(fKey, '');
  $('issuerField').hidden = $('deleteBtn').hidden = !acc;
  $('keyField').hidden = !!acc;
  $('keyTitle').textContent = t(acc ? 'edit.title' : 'add.title');
  $('keySubmit').textContent = t(acc ? 'save' : 'add.submit');
  if (!keyDialog.open) openDialog(keyDialog);
  (acc || key || !fName.value ? fName : fKey).focus();
}

fName.addEventListener('input', () => setError(fName, ''));
fKey.addEventListener('input', () => {
  setError(fKey, '');
  // Mobile "paste" from the context menu does not always fire a paste event we can read.
  if (/^\s*otpauth(-migration)?:\/\/\S+\s*$/i.test(fKey.value)) {
    const r = parseInput(fKey.value);
    if (r.accounts.length) ingestText(fKey.value);
  }
});

$('keyForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const name = fName.value.trim();
  if (editingId) {
    if (!name) { setError(fName, t('err.name')); return fName.focus(); }
    const id = editingId;
    let saved = false;
    const ok = mutate((v) => {
      const rec = v.find((x) => x.id === id);
      if (!rec || rec.deletedAt) return;
      rec.name = name;
      rec.issuer = fIssuer.value.trim();
      rec.updatedAt = Math.max(Date.now(), (rec.updatedAt || 0) + 1);
      saved = true;
    });
    keyDialog.close();
    return ok ? saved && toast(t('saved')) : storageError();
  }
  const key = normalizeSecret(fKey.value);
  const nameErr = name ? '' : t('err.name');
  const keyErr = !isBase32(key) ? t('err.key') : key.length < MIN_KEY_CHARS ? t('err.keyShort') : '';
  setError(fName, nameErr);
  setError(fKey, keyErr);
  if (nameErr) return fName.focus();
  if (keyErr) return fKey.focus();
  keyDialog.close();
  addDrafts([{ name, issuer: '', secret: key, algo: 'SHA1', digits: 6, period: 30 }]);
});

$('deleteBtn').addEventListener('click', () => {
  const id = editingId;
  keyDialog.close();
  archiveAccount(id);
});

const bump = (rec) => { rec.updatedAt = Math.max(Date.now(), (rec.updatedAt || 0) + 1); };

/** Hide an account from the code list. Nothing is lost: it can be restored from the archive. */
function archiveAccount(id) {
  const acc = active(vault).find((a) => a.id === id);
  if (!acc) return;
  mutate((v) => {
    const rec = v.find((x) => x.id === id && !x.deletedAt);
    if (!rec) return;
    rec.archivedAt = Date.now();
    bump(rec);
    logEvent('archive', rec);
  });
  toast(t('archived', { name: label(acc) }), { onUndo: () => restoreAccount(id, false) });
}

function restoreAccount(id, log = true) {
  let done = null;
  mutate((v) => {
    const rec = v.find((x) => x.id === id && !x.deletedAt);
    if (!rec || !rec.archivedAt) return;
    delete rec.archivedAt;
    bump(rec);
    if (log) logEvent('restore', rec);
    done = rec;
  }, true);
  return done;
}

/** Permanent deletion, only offered from the archive screen. */
function deleteForever(id) {
  const acc = archived(vault).find((a) => a.id === id);
  if (!acc || !confirm(t('delete.confirm', { name: label(acc) }))) return false;
  mutate((v) => {
    const i = v.findIndex((x) => x.id === id);
    if (i >= 0) { v[i] = tombstone(v[i]); logEvent('delete', acc); }
  });
  toast(t('deleted', { name: label(acc) }));
  return true;
}

// ---------- Row gestures: swipe left/right to archive, long-press / right-click to edit ----------
let gesture = null;
let suppressClick = null; // the row whose next click belongs to a gesture, not a copy
const SWIPE_START = 12, LONG_PRESS_MS = 550;
function endGesture() {
  if (!gesture) return;
  clearTimeout(gesture.timer);
  gesture = null;
}
list.addEventListener('pointerdown', (e) => {
  const row = e.target.closest('.row');
  if (!row || !e.isPrimary || e.button !== 0) return;
  endGesture();
  suppressClick = null;
  const g = gesture = { row, inner: row.firstElementChild, id: row.dataset.row, pid: e.pointerId, x: e.clientX, y: e.clientY, dx: 0, swiping: false };
  if (e.pointerType !== 'mouse') {
    g.timer = setTimeout(() => {
      if (gesture !== g || g.swiping) return;
      endGesture();
      suppressClick = g.row;
      navigator.vibrate?.(15);
      openKeyDialog({ edit: g.id });
    }, LONG_PRESS_MS);
  }
});
list.addEventListener('pointermove', (e) => {
  const g = gesture;
  if (!g || e.pointerId !== g.pid) return;
  const dx = e.clientX - g.x, dy = e.clientY - g.y;
  if (!g.swiping) {
    if (Math.abs(dy) > SWIPE_START && Math.abs(dy) > Math.abs(dx)) return endGesture(); // vertical scroll
    if (Math.abs(dx) < SWIPE_START) return;
    g.swiping = true;
    clearTimeout(g.timer);
    try { g.row.setPointerCapture(g.pid); } catch { /* pointer already gone */ }
    g.row.classList.add('swiping');
    getSelection()?.removeAllRanges();
  }
  g.dx = dx;
  const width = g.row.offsetWidth;
  g.row.classList.toggle('swipe-right', dx > 0);
  g.row.classList.toggle('armed', Math.abs(dx) > Math.min(160, width * 0.35));
  g.inner.style.transform = `translateX(${dx}px)`;
});
function finishSwipe(e, cancelled) {
  const g = gesture;
  if (!g || e.pointerId !== g.pid) return;
  endGesture();
  if (!g.swiping) return;
  suppressClick = g.row; // the release must not also copy the code
  setTimeout(() => { if (suppressClick === g.row) suppressClick = null; }, 350);
  const armed = !cancelled && g.row.classList.contains('armed');
  g.row.classList.remove('swiping', 'armed');
  g.row.classList.add('settling');
  if (!armed) {
    g.inner.style.transform = '';
    setTimeout(() => g.row.classList.remove('settling', 'swipe-right'), 200);
    return;
  }
  g.inner.style.transform = `translateX(${g.dx > 0 ? 110 : -110}%)`;
  setTimeout(() => archiveAccount(g.id), matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 170);
}
list.addEventListener('pointerup', (e) => finishSwipe(e, false));
list.addEventListener('pointercancel', (e) => finishSwipe(e, true));
list.addEventListener('contextmenu', (e) => {
  const row = e.target.closest('.row');
  if (!row) return;
  e.preventDefault();
  endGesture();
  openKeyDialog({ edit: row.dataset.row });
});
list.addEventListener('keydown', (e) => {
  const id = e.target.closest?.('[data-id]')?.dataset.id;
  if (!id || e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.key === 'Delete' || e.key === 'Backspace') {
    e.preventDefault();
    archiveAccount(id); // undoable from the toast or the archive screen, so no confirm
  } else if (e.key === 'F2') {
    e.preventDefault();
    openKeyDialog({ edit: id });
  }
});

// ---------- Scanner ----------
const scanDialog = $('scanDialog');
let stopScan = null;
let scanSeq = 0;
async function openScanner() {
  if (scanDialog.open) return;
  openDialog(scanDialog);
  const my = ++scanSeq; // a close + reopen while the camera is starting must not leak a stream
  const msg = $('scanMsg');
  msg.textContent = t('scan.starting');
  scanDialog.classList.remove('denied');
  try {
    const { startScanner } = await import('./qr.js');
    if (my !== scanSeq || !scanDialog.open) return;
    let lastBad = '';
    const stop = await startScanner($('scanVideo'), (texts) => {
      const joined = texts.join('\n');
      const r = parseInput(joined);
      if (r.accounts.length || r.key) {
        scanDialog.close();
        navigator.vibrate?.(60);
        ingestText(joined);
        return true;
      }
      if (joined !== lastBad) {
        lastBad = joined;
        msg.textContent = t(r.hotp ? 'import.hotp' : 'scan.notqr');
      }
      return false;
    });
    if (my !== scanSeq || !scanDialog.open) return stop();
    stopScan = stop;
    msg.textContent = t('scan.hint');
  } catch {
    if (my !== scanSeq) return;
    msg.textContent = t('scan.denied');
    scanDialog.classList.add('denied');
  }
}
scanDialog.addEventListener('close', () => { scanSeq++; stopScan?.(); stopScan = null; });

// ---------- FAB / actions ----------
const fabBtn = $('fabBtn'), fabMenu = $('fabMenu');
function closeFab() {
  fabMenu.hidden = true;
  fabBtn.setAttribute('aria-expanded', 'false');
}
fabBtn.addEventListener('click', () => {
  const open = fabMenu.hidden;
  fabMenu.hidden = !open;
  fabBtn.setAttribute('aria-expanded', String(open));
  if (open) fabMenu.querySelector('[data-action="key"]').focus();
});
$('fab').addEventListener('keydown', (e) => {
  if (fabMenu.hidden || (e.key !== 'ArrowUp' && e.key !== 'ArrowDown')) return;
  e.preventDefault();
  const items = [...fabMenu.querySelectorAll('[role="menuitem"]')];
  const i = items.indexOf(document.activeElement);
  items[(i + (e.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length].focus();
});
$('fab').addEventListener('focusout', (e) => { if (e.relatedTarget && !$('fab').contains(e.relatedTarget)) closeFab(); });
document.addEventListener('click', (e) => {
  const act = e.target.closest('[data-action]')?.dataset.action;
  if (act) {
    closeFab();
    if (act === 'scan') openScanner();
    else if (act === 'key') openKeyDialog();
    else if (act === 'paste') pasteFromClipboard();
  } else if (!e.target.closest('#fabBtn, .fab-item')) closeFab(); // includes the scrim behind the menu
});

// ---------- Keyboard ----------
// A key press outside a text field can only come from a physical keyboard (on-screen
// keyboards appear only inside fields), so start showing shortcut hints for good.
document.addEventListener('keydown', (e) => {
  if (document.documentElement.classList.contains('has-kbd') || inField(e.target) || e.key === 'Unidentified' || e.key === 'Process') return;
  document.documentElement.classList.add('has-kbd');
  try { localStorage.setItem('totp.kbd.v1', '1'); } catch { /* ignore */ }
}, true);
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !fabMenu.hidden) { closeFab(); return fabBtn.focus(); }
  if (e.target === searchInput) {
    if (e.key === 'Enter' && !e.isComposing && visible[0]) {
      // Search, Enter, done: copy the best match and get out of the way.
      e.preventDefault();
      const id = visible[0].id;
      searchInput.value = '';
      searchInput.blur();
      render();
      copyCode(id);
    } else if (e.key === 'Escape') { searchInput.value = ''; render(); searchInput.blur(); }
    return;
  }
  if (e.ctrlKey || e.metaKey || e.altKey || e.isComposing || e.repeat || anyDialogOpen() || !fabMenu.hidden) return;
  if (inField(e.target) && e.target !== sortSel) return;
  // While a Japanese IME is active e.key is "Process"; fall back to the physical key then.
  const digit = /^\d$/.test(e.key) ? e.key
    : ['Process', 'Unidentified'].includes(e.key) ? /^Digit(\d)$/.exec(e.code)?.[1] ?? null : null;
  if (digit !== null) {
    const acc = visible[(Number(digit) + 9) % 10];
    if (acc) { e.preventDefault(); copyCode(acc.id); }
    return;
  }
  if (e.shiftKey || e.target === sortSel) return;
  if (e.key === '/' || e.code === 'Slash') { e.preventDefault(); searchInput.focus(); }
  else if (e.code === 'KeyN') { e.preventDefault(); openKeyDialog(); }
  else if (e.code === 'KeyS') { e.preventDefault(); openScanner(); }
});

searchInput.addEventListener('input', () => render());
sortSel.addEventListener('change', () => {
  prefs = { ...loadPrefs(), sort: sortSel.value };
  savePrefs(prefs);
  render();
  sortSel.blur();
});

// ---------- Drawer ----------
const drawer = $('drawer');
$('menuBtn').addEventListener('click', () => { renderSyncUi(); openDialog(drawer); });
drawer.addEventListener('click', (e) => {
  const nav = e.target.closest('[data-nav]')?.dataset.nav;
  if (nav === 'stats') openStats();
  else if (nav === 'archive') openArchive();
  else if (nav === 'settings') openSettings();
});
function renderArchiveCount() {
  const n = archived(vault).length;
  const badge = $('archiveCount');
  badge.textContent = n ? String(n) : '';
  badge.hidden = !n;
}

// ---------- Archive ----------
const archiveDialog = $('archiveDialog');
function renderArchive() {
  const items = archived(vault).sort((a, b) => b.archivedAt - a.archivedAt);
  const when = new Intl.DateTimeFormat(locale(), { dateStyle: 'medium', timeStyle: 'short' });
  const body = $('archiveBody');
  body.replaceChildren(
    el('p', { class: 'set-note', text: t('archive.note') }),
    items.length
      ? el('ul', { class: 'arch-list' }, ...items.map((a) => el('li', { class: 'arch-item' },
          el('div', { class: 'arch-text' },
            el('span', { class: 'arch-name', text: label(a) }),
            el('time', { datetime: new Date(a.archivedAt).toISOString(), text: when.format(a.archivedAt) })),
          el('div', { class: 'arch-actions' },
            el('button', { class: 'btn', type: 'button', 'data-restore': a.id, text: t('restore') }),
            el('button', { class: 'btn danger', type: 'button', 'data-forget': a.id, text: t('delete.forever') })))))
      : el('p', { class: 'none', text: t('archive.empty') }),
  );
}
function openArchive() {
  renderArchive();
  openDialog(archiveDialog);
}
archiveDialog.addEventListener('click', (e) => {
  const restore = e.target.closest('[data-restore]')?.dataset.restore;
  const forget = e.target.closest('[data-forget]')?.dataset.forget;
  if (restore) {
    const rec = restoreAccount(restore);
    if (rec) toast(t('restored', { name: label(rec) }));
    renderArchive();
  } else if (forget && deleteForever(forget)) renderArchive();
});

// ---------- Statistics ----------
function openStats() {
  const history = loadHistory().filter((h) => h && typeof h.t === 'number' && typeof h.type === 'string');
  const accounts = active(vault);
  const uses = history.filter((h) => h.type === 'use');
  const today = new Date().setHours(0, 0, 0, 0);
  const when = new Intl.DateTimeFormat(locale(), { dateStyle: 'medium', timeStyle: 'short' });
  // Compact timestamps leave room for account names: time only for today, no year for this year.
  const thisYear = new Date().getFullYear();
  const fmtToday = new Intl.DateTimeFormat(locale(), { timeStyle: 'short' });
  const fmtYear = new Intl.DateTimeFormat(locale(), { month: 'numeric', day: 'numeric', hour: 'numeric', minute: '2-digit' });
  const shortWhen = (ms) => ms >= today ? fmtToday.format(ms) : new Date(ms).getFullYear() === thisYear ? fmtYear.format(ms) : when.format(ms);
  const tile = (n, key) => el('div', { class: 'tile' }, el('b', { text: String(n) }), el('span', { text: t(key) }));
  const events = (items) =>
    items.length
      ? el('ol', { class: 'events' }, ...items.slice(-100).reverse().map((h) =>
          el('li', {},
            el('span', { class: 'tag tag-' + h.type, text: t('ev.' + h.type) }),
            el('span', { class: 'ev-name', text: h.label || '' }),
            el('time', { datetime: new Date(h.t).toISOString(), title: when.format(h.t), text: shortWhen(h.t) }))))
      : el('p', { class: 'none', text: t('stats.none') });

  const top = accounts.filter((a) => a.useCount > 0).sort(SORTS.frequent).slice(0, 5);
  const max = top[0]?.useCount || 1;
  const rank = top.length
    ? el('ol', { class: 'rank' }, ...top.map((a) => {
        const fill = el('i');
        fill.style.width = Math.max(2, (a.useCount / max) * 100) + '%';
        return el('li', {},
          el('div', { class: 'rank-head' }, el('span', { text: label(a) }), el('span', { text: t('stats.times', { n: a.useCount }) })),
          el('div', { class: 'meter', 'aria-hidden': 'true' }, fill));
      }))
    : el('p', { class: 'none', text: t('stats.none') });

  const section = (key, body) => el('section', {}, el('h3', { text: t(key) }), body);
  const body = $('statsBody');
  body.className = 'sheet-body stats';
  body.replaceChildren(
    el('div', { class: 'tiles' },
      tile(accounts.length, 'stats.accounts'),
      tile(uses.length, 'stats.uses'),
      tile(uses.filter((h) => h.t >= today).length, 'stats.today')),
    section('stats.top', rank),
    // One timeline: copies, additions, archives, restores and deletions, newest first.
    section('stats.history', events(history)),
  );
  openDialog($('statsDialog'));
}

// ---------- Settings ----------
const exportList = () => live(vault).sort(SORTS.added).map(({ name, issuer, secret, algo, digits, period }) => ({ name, issuer: issuer || '', secret, algo, digits, period }));
const exportJson = () => JSON.stringify({ app: 'totp-authenticator', version: 1, exportedAt: new Date().toISOString(), accounts: exportList() }, null, 2);

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = el('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
const stamp = () => new Date().toISOString().slice(0, 10);
const hasAccounts = () => live(vault).length > 0 || (toast(t('set.export.empty')), false);

$('exportJsonBtn').addEventListener('click', () => hasAccounts() && download(`totp-export-${stamp()}.json`, exportJson(), 'application/json'));
$('exportUriBtn').addEventListener('click', () => hasAccounts() && download(`totp-export-${stamp()}.txt`, exportList().map(toOtpauth).join('\n') + '\n', 'text/plain'));
$('exportCopyBtn').addEventListener('click', async () => {
  if (hasAccounts()) toast(t((await writeClipboard(exportJson())) ? 'set.export.copied' : 'copy.failed'));
});

function renderExportTable(show) {
  const box = $('exportTable'), btn = $('revealBtn');
  box.hidden = !show;
  btn.setAttribute('aria-expanded', String(show));
  btn.textContent = t(show ? 'set.export.hide' : 'set.export.show');
  box.replaceChildren(...(show
    ? exportList().map((a) => el('div', { class: 'export-item' }, el('div', { text: label(a) }), el('code', { text: a.secret })))
    : []));
  if (show && !box.children.length) box.append(el('div', { class: 'export-item none', text: t('set.export.empty') }));
}
$('revealBtn').addEventListener('click', () => renderExportTable($('exportTable').hidden));

$('importBtn').addEventListener('click', () => $('importFile').click());
$('importFile').addEventListener('change', (e) => {
  const files = [...e.target.files];
  e.target.value = '';
  if (files.length) ingestBlobs(files);
});

function applyTheme() {
  if (prefs.theme === 'light' || prefs.theme === 'dark') document.documentElement.dataset.theme = prefs.theme;
  else delete document.documentElement.dataset.theme;
  // Keep the browser / status bar colour in step with a forced theme.
  const dark = prefs.theme === 'dark', light = prefs.theme === 'light';
  const metas = document.querySelectorAll('meta[name="theme-color"]');
  if (metas.length === 2) {
    metas[0].content = dark ? '#0e1318' : '#f8fafd';
    metas[1].content = light ? '#f8fafd' : '#0e1318';
  }
}
$('themeSel').addEventListener('change', (e) => {
  prefs = { ...loadPrefs(), theme: e.target.value };
  savePrefs(prefs);
  applyTheme();
  renderGsiButton();
});
$('langSel').addEventListener('change', (e) => {
  prefs = { ...loadPrefs(), lang: e.target.value };
  savePrefs(prefs);
  applyLang(prefs.lang);
  render();
  renderSyncUi();
  if (gsiNeedsReload()) {
    // Google's button can only switch language on a fresh page: reload (from the offline
    // cache, so it is instant) and come back to Settings.
    try { sessionStorage.setItem('totp.reopen', 'settings'); } catch { /* ignore */ }
    location.reload();
  }
  renderExportTable(!$('exportTable').hidden);
  paintClock();
});

$('clearHistoryBtn').addEventListener('click', () => { clearHistory(); toast(t('set.clearHistory.done')); });
$('wipeBtn').addEventListener('click', () => {
  if (!live(vault).length || !confirm(t('set.wipe.confirm'))) return;
  mutate((v) => v.forEach((a, i) => { if (!a.deletedAt) v[i] = tombstone(a); }));
  clearHistory();
  closeDialogs();
  toast(t('set.wipe.done'));
});

$('signOutBtn').addEventListener('click', () => { signOut(); toast(t('signedout')); });
$('deleteCloudBtn').addEventListener('click', async () => {
  if (!confirm(t('set.deleteCloud.confirm'))) return;
  try { await deleteCloudData(); toast(t('set.deleteCloud.done')); } catch { toast(t('sync.error')); }
});

function openSettings() {
  $('themeSel').value = prefs.theme;
  $('langSel').value = lang;
  renderExportTable(false);
  openDialog($('settingsDialog'));
  renderSyncUi();
}

// ---------- Sync UI ----------
const accountBtn = $('accountBtn');
function renderSyncUi() {
  const s = getSession();
  const state = getState();
  const text = t('sync.' + state);
  accountBtn.dataset.state = state;
  accountBtn.replaceChildren(icon(state === 'ok' ? 'cloud' : state === 'syncing' ? 'sync' : 'cloud-off'));
  accountBtn.setAttribute('aria-label', `${t('account')}: ${text}`);
  accountBtn.title = text;
  $('drawerSync').textContent = s ? `${s.email || ''} · ${text}` : text;
  $('syncNote').textContent = !syncEnabled ? t('set.sync.unconfigured') : s ? `${t('set.sync.as', { email: s.email || s.name || 'Google' })} · ${text}` : t('set.sync.off');
  $('syncActions').hidden = !s;
  const gsi = $('gsiButton');
  if (s || !syncEnabled) gsi.textContent = '';
  else if (!gsi.childElementCount && !gsi.dataset.rendering) renderGsiButton();
}
/** (Re)draw Google's button. Safe to call repeatedly: the latest call wins. */
function renderGsiButton() {
  if (!$('settingsDialog').open || getSession() || !syncEnabled) return;
  const dark = document.documentElement.dataset.theme === 'dark' || (!document.documentElement.dataset.theme && matchMedia('(prefers-color-scheme: dark)').matches);
  renderSignInButton($('gsiButton'), dark ? 'dark' : 'light', locale());
}
accountBtn.addEventListener('click', openSettings);
onSyncChange(renderSyncUi);
setVaultListener(() => refresh());
document.addEventListener('totp:signedin', () => toast(t('signin.ok')));
document.addEventListener('totp:signin-failed', () => toast(t('signin.failed')));
document.addEventListener('totp:sync-rejected', () => toast(t('sync.rejected'), { duration: 6000 }));

// ---------- Lifecycle ----------
function refresh() {
  if (!unsaved) vault = loadVault();
  render();
}
document.addEventListener('visibilitychange', () => {
  if (document.hidden) return;
  refresh();
  syncBar();
  syncNow();
});
addEventListener('storage', (e) => {
  if (!e.key || e.key.startsWith('totp.vault')) refresh();
  if (!e.key || e.key.startsWith('totp.session')) reloadSession();
});
addEventListener('online', () => syncNow());
addEventListener('pageshow', (e) => { if (e.persisted) { refresh(); syncBar(); } });

applyTheme();
render();
syncBar();
tick();
document.documentElement.classList.add('ready');
renderSyncUi();
syncNow();

if (syncEnabled && !getSession()) {
  // One Tap is loaded on the first interaction so the third-party script never delays first paint.
  const events = ['pointerdown', 'pointermove', 'keydown', 'touchstart', 'scroll'];
  const go = () => {
    events.forEach((ev) => removeEventListener(ev, go, true));
    promptOneTap();
  };
  events.forEach((ev) => addEventListener(ev, go, { capture: true, passive: true }));
}

if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
  addEventListener('load', () => navigator.serviceWorker.register('sw.js').catch(() => {}));
}

// Reopen Settings after the reload that a language change may trigger.
try {
  if (sessionStorage.getItem('totp.reopen') === 'settings') {
    sessionStorage.removeItem('totp.reopen');
    openSettings();
  }
} catch { /* storage unavailable */ }

// PWA shortcuts (manifest.webmanifest): ./?action=scan | key
const action = new URLSearchParams(location.search).get('action');
// Drop the parameter so a reload does not reopen the dialog or the camera.
if (action) history.replaceState(null, '', location.pathname);
if (action === 'scan') openScanner();
else if (action === 'key') openKeyDialog();

import { isBase32, MIN_KEY_CHARS, normalizeSecret, totp } from './totp.js';
import { parseInput, parseOtpauth, toOtpauth } from './parse.js';
import {
  clearHistory, findDuplicate, label, live, loadHistory, loadPrefs, loadVault, logEvent,
  newAccount, savePrefs, saveVault, SORTS, tombstone,
} from './store.js';
import { applyLang, lang, pickLang, t } from './i18n.js';
import {
  deleteCloudData, getSession, getState, onSyncChange, promptOneTap, reloadSession, renderSignInButton,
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

applyLang(pickLang(prefs.lang));
sortSel.value = SORTS[prefs.sort] ? prefs.sort : 'recent';

// ---------- Persistence helpers ----------
/** Re-read storage first so another tab or a sync merge is never overwritten. */
function mutate(fn) {
  vault = loadVault();
  fn(vault);
  if (!saveVault(vault)) toast(t('storage.failed'));
  render();
  scheduleSync();
}

// ---------- Toast ----------
let toastTimer;
function toast(msg, { action, onAction, duration = 3200 } = {}) {
  const box = $('toast'), btn = $('toastAction');
  $('toastText').textContent = msg;
  btn.hidden = !action;
  if (action) {
    btn.textContent = action;
    btn.onclick = () => { box.hidden = true; onAction(); };
  }
  // Re-insert so the live region announces identical consecutive messages too.
  box.hidden = true;
  requestAnimationFrame(() => { box.hidden = false; });
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { box.hidden = true; }, action ? 9000 : duration);
}

// ---------- List ----------
const fmt = (code) => {
  const cut = Math.floor(code.length / 2);
  return code.slice(0, cut) + ' ' + code.slice(cut);
};
const counterOf = (a, ms = Date.now()) => Math.floor(ms / 1000 / (a.period || 30));

function render() {
  const all = live(vault);
  const q = searchInput.value.trim().toLowerCase();
  visible = all.filter((a) => !q || label(a).toLowerCase().includes(q)).sort(SORTS[sortSel.value]);
  const old = rows;
  rows = new Map();
  const frag = document.createDocumentFragment();
  visible.forEach((a, i) => {
    const name = label(a);
    const prev = old.get(a.id);
    const codeEl = el('span', { class: 'code', text: prev ? prev.codeEl.textContent : '       ' });
    const copy = el('button', { class: 'copy', type: 'button', 'data-id': a.id, 'aria-label': t('copy.aria', { name }) },
      el('span', { class: 'label', text: name }), codeEl);
    const more = el('button', { class: 'icon-btn', type: 'button', 'data-edit': a.id, 'aria-label': t('edit.aria', { name }) }, icon('more'));
    const hint = el('kbd', { class: 'hint', 'aria-hidden': 'true', text: i < 10 ? String((i + 1) % 10) : '' });
    const row = el('li', { class: 'row' + (a.id === copiedId ? ' copied' : '') }, copy, more, hint);
    // Only reuse a previous result that actually finished computing.
    rows.set(a.id, { row, codeEl, counter: prev?.code ? prev.counter : -1, code: prev?.code ?? '' });
    frag.append(row);
  });
  list.replaceChildren(frag);
  $('toolbar').hidden = all.length === 0;
  const empty = $('empty');
  empty.hidden = visible.length > 0;
  if (!visible.length) {
    const searching = all.length > 0;
    $('emptyTitle').textContent = t(searching ? 'empty.search' : 'empty.title');
    $('emptyBody').hidden = $('emptyActions').hidden = searching;
    empty.querySelector('.empty-art').style.display = searching ? 'none' : '';
  }
  updateCodes();
}

function updateCodes() {
  const now = Date.now();
  for (const a of visible) {
    const r = rows.get(a.id);
    const counter = counterOf(a, now);
    if (!r || r.counter === counter) continue;
    r.counter = counter;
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
  const left = 30 - (Math.floor(Date.now() / 1000) % 30);
  $('remaining').textContent = t('remaining', { n: left });
  document.body.classList.toggle('ending', left <= 5);
  return left;
}
function tick() {
  if (paintClock() === 30) syncBar();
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
  const a = live(vault).find((x) => x.id === id);
  if (!a) return;
  const r = rows.get(id);
  // Prefer the code already on screen (keeps the clipboard call inside the user gesture).
  const code = r && r.code && r.counter === counterOf(a) ? r.code : await totp(a).catch(() => '');
  if (!code || !(await writeClipboard(code))) return toast(t('copy.failed'));
  copiedId = id;
  mutate((v) => {
    const rec = v.find((x) => x.id === id);
    if (!rec || rec.deletedAt) return;
    rec.lastUsedAt = Date.now();
    rec.useCount = (rec.useCount || 0) + 1;
    logEvent('use', rec);
  });
  toast(t('copied', { name: label(a) }), { duration: 2200 });
  setTimeout(() => {
    if (copiedId === id) { copiedId = null; rows.get(id)?.row.classList.remove('copied'); }
  }, 1500);
}

list.addEventListener('click', (e) => {
  const copy = e.target.closest('[data-id]');
  if (copy) return copyCode(copy.dataset.id);
  const edit = e.target.closest('[data-edit]');
  if (edit) openKeyDialog({ edit: edit.dataset.edit });
});

// ---------- Adding ----------
function addDrafts(drafts) {
  const added = [];
  let dup = 0;
  mutate((v) => {
    for (const d of drafts) {
      if (findDuplicate(v, d)) { dup++; continue; }
      const a = newAccount(d);
      v.push(a);
      logEvent('add', a);
      added.push(a);
    }
  });
  if (added.length) {
    searchInput.value = '';
    render();
    toast(added.length === 1 ? t('added', { name: label(added[0]) }) : t('added.many', { n: added.length }));
    rows.get(added[0].id)?.row.scrollIntoView({ block: 'nearest' });
  } else if (dup) toast(t('duplicate'));
  return added.length + dup;
}

/** Handle any text (URL list, export file, bare key). Returns true if it was understood. */
function ingestText(text, noneKey = 'import.none') {
  const r = parseInput(text);
  if (r.accounts.length) {
    closeDialogs();
    addDrafts(r.accounts);
    if (r.invalid) setTimeout(() => toast(t('import.invalid', { n: r.invalid })), 3300);
    return true;
  }
  if (r.key) { openKeyDialog({ key: r.key }); return true; }
  toast(t(r.hotp ? 'import.hotp' : r.invalid ? 'import.invalid' : noneKey, { n: r.invalid }));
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
  ingestText(texts.join('\n'));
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
    // Pasting a whole otpauth URL into the key field adds the account directly.
    if (e.target.id === 'fKey' && /otpauth(-migration)?:\/\//i.test(text)) {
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
const hideDrop = () => { dragDepth = 0; $('drop').hidden = true; };
addEventListener('dragstart', () => { internalDrag = true; });
addEventListener('dragend', () => { internalDrag = false; });
addEventListener('dragenter', (e) => {
  if (!acceptsDrag(e)) return;
  e.preventDefault();
  dragDepth++;
  $('drop').hidden = false;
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
  // Click on the backdrop closes (the dialog element itself is the only target there).
  d.addEventListener('pointerdown', (e) => { if (e.target === d) d.close(); });
  d.addEventListener('click', (e) => { if (e.target.closest('[data-close]')) d.close(); });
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
    mutate((v) => {
      const rec = v.find((x) => x.id === id);
      if (!rec || rec.deletedAt) return;
      rec.name = name;
      rec.issuer = fIssuer.value.trim();
      rec.updatedAt = Math.max(Date.now(), (rec.updatedAt || 0) + 1);
    });
    keyDialog.close();
    return toast(t('saved'));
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
  const acc = live(vault).find((a) => a.id === editingId);
  if (!acc || !confirm(t('delete.confirm', { name: label(acc) }))) return;
  const backup = { ...acc };
  keyDialog.close();
  mutate((v) => {
    const i = v.findIndex((x) => x.id === acc.id);
    if (i >= 0) { v[i] = tombstone(acc); logEvent('delete', acc); }
  });
  toast(t('deleted', { name: label(acc) }), {
    action: t('undo'),
    onAction: () => mutate((v) => {
      const i = v.findIndex((x) => x.id === backup.id);
      const restored = { ...backup, updatedAt: Math.max(Date.now(), ((i >= 0 && v[i].updatedAt) || 0) + 1) };
      if (i >= 0) v[i] = restored; else v.push(restored);
      logEvent('add', restored);
    }),
  });
});

// ---------- Scanner ----------
const scanDialog = $('scanDialog');
let stopScan = null;
async function openScanner() {
  if (scanDialog.open) return;
  openDialog(scanDialog);
  const msg = $('scanMsg');
  msg.textContent = t('scan.starting');
  try {
    const { startScanner } = await import('./qr.js');
    if (!scanDialog.open) return;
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
    if (!scanDialog.open) return stop();
    stopScan = stop;
    msg.textContent = t('scan.hint');
  } catch {
    msg.textContent = t('scan.denied');
  }
}
scanDialog.addEventListener('close', () => { stopScan?.(); stopScan = null; });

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
document.addEventListener('click', (e) => {
  const act = e.target.closest('[data-action]')?.dataset.action;
  if (act) {
    closeFab();
    if (act === 'scan') openScanner();
    else if (act === 'key') openKeyDialog();
    else if (act === 'paste') pasteFromClipboard();
  } else if (!e.target.closest('#fab')) closeFab();
});

// ---------- Keyboard ----------
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !fabMenu.hidden) { closeFab(); return fabBtn.focus(); }
  if (e.target === searchInput) {
    if (e.key === 'Enter' && !e.isComposing && visible[0]) { e.preventDefault(); copyCode(visible[0].id); }
    else if (e.key === 'Escape') { searchInput.value = ''; render(); searchInput.blur(); }
    return;
  }
  if (e.ctrlKey || e.metaKey || e.altKey || e.isComposing || inField(e.target) || anyDialogOpen()) return;
  // e.code keeps working while a Japanese IME is active (e.key is "Process" then).
  const digit = /^(?:Digit|Numpad)(\d)$/.exec(e.code)?.[1] ?? (/^\d$/.test(e.key) ? e.key : null);
  if (digit !== null && !e.shiftKey) {
    const acc = visible[(Number(digit) + 9) % 10];
    if (acc) { e.preventDefault(); copyCode(acc.id); }
    return;
  }
  if (e.key === '/' || e.code === 'Slash') { e.preventDefault(); searchInput.focus(); }
  else if (e.code === 'KeyN') { e.preventDefault(); openKeyDialog(); }
  else if (e.code === 'KeyS') { e.preventDefault(); openScanner(); }
});

searchInput.addEventListener('input', render);
sortSel.addEventListener('change', () => {
  prefs = { ...loadPrefs(), sort: sortSel.value };
  savePrefs(prefs);
  render();
});

// ---------- Drawer ----------
const drawer = $('drawer');
$('menuBtn').addEventListener('click', () => { renderSyncUi(); openDialog(drawer); });
drawer.addEventListener('click', (e) => {
  const nav = e.target.closest('[data-nav]')?.dataset.nav;
  if (nav === 'stats') openStats();
  else if (nav === 'settings') openSettings();
});

// ---------- Statistics ----------
function openStats() {
  const history = loadHistory();
  const accounts = live(vault);
  const uses = history.filter((h) => h.type === 'use');
  const today = new Date().setHours(0, 0, 0, 0);
  const when = new Intl.DateTimeFormat(lang, { dateStyle: 'medium', timeStyle: 'short' });
  const tile = (n, key) => el('div', { class: 'tile' }, el('b', { text: String(n) }), el('span', { text: t(key) }));
  const events = (items) =>
    items.length
      ? el('ol', { class: 'events' }, ...items.slice(-60).reverse().map((h) =>
          el('li', {},
            el('span', {}, ...(h.type === 'use' ? [] : [el('span', { class: 'tag', text: t('ev.' + h.type) })]), h.label || ''),
            el('time', { datetime: new Date(h.t).toISOString(), text: when.format(h.t) }))))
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
      tile(accounts.reduce((n, a) => n + (a.useCount || 0), 0), 'stats.uses'),
      tile(uses.filter((h) => h.t >= today).length, 'stats.today')),
    section('stats.top', rank),
    section('stats.useHistory', events(uses)),
    section('stats.addHistory', events(history.filter((h) => h.type !== 'use'))),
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
}
$('themeSel').addEventListener('change', (e) => {
  prefs = { ...loadPrefs(), theme: e.target.value };
  savePrefs(prefs);
  applyTheme();
});
$('langSel').addEventListener('change', (e) => {
  prefs = { ...loadPrefs(), lang: e.target.value };
  savePrefs(prefs);
  applyLang(prefs.lang);
  render();
  renderSyncUi();
  renderExportTable(!$('exportTable').hidden);
  paintClock();
});

$('clearHistoryBtn').addEventListener('click', () => { clearHistory(); toast(t('set.clearHistory.done')); });
$('wipeBtn').addEventListener('click', () => {
  if (!live(vault).length || !confirm(t('set.wipe.confirm'))) return;
  mutate((v) => v.forEach((a, i) => { if (!a.deletedAt) v[i] = tombstone(a); }));
  clearHistory();
  closeDialogs();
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
  else if ($('settingsDialog').open && !gsi.childElementCount) {
    const dark = document.documentElement.dataset.theme === 'dark' || (!document.documentElement.dataset.theme && matchMedia('(prefers-color-scheme: dark)').matches);
    renderSignInButton(gsi, dark ? 'dark' : 'light', lang);
  }
}
accountBtn.addEventListener('click', openSettings);
onSyncChange(renderSyncUi);
setVaultListener(() => { vault = loadVault(); render(); });
document.addEventListener('totp:signedin', () => toast(t('signin.ok')));
document.addEventListener('totp:signin-failed', () => toast(t('signin.failed')));
document.addEventListener('totp:sync-rejected', () => toast(t('sync.rejected'), { duration: 6000 }));

// ---------- Lifecycle ----------
function refresh() {
  vault = loadVault();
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

// PWA shortcuts (manifest.webmanifest): ./?action=scan | key
const action = new URLSearchParams(location.search).get('action');
if (action === 'scan') openScanner();
else if (action === 'key') openKeyDialog();

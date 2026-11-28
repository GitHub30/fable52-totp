// Offline app shell. VERSION is stamped with the commit SHA at deploy time, so every
// deploy installs a complete, consistent copy of the app before it takes over.
const VERSION = 'dev';
const CACHE = 'totp-' + VERSION;
const SHELL = [
  './', 'styles.css', 'manifest.webmanifest',
  'js/boot.js', 'js/app.js', 'js/totp.js', 'js/parse.js', 'js/store.js', 'js/i18n.js', 'js/sync.js', 'js/config.js', 'js/qr.js',
  'vendor/jsqr.js', 'icons/icon.svg', 'icons/icon-192.png', 'icons/icon-512.png', 'icons/maskable-512.png', 'icons/apple-touch-icon.png',
];
const SCOPE = new URL('./', location.href);
const SHELL_URLS = new Set(SHELL.map((p) => new URL(p, SCOPE).href));

self.addEventListener('install', (e) => {
  e.waitUntil(
    caches.open(CACHE)
      .then((c) => c.addAll(SHELL.map((p) => new Request(p, { cache: 'reload' }))))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k.startsWith('totp-') && k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== location.origin) return;
  // Only the app page itself maps to the cached shell (any query string). Other
  // navigations (robots.txt, llms.txt, ...) go to the network and can never replace it.
  const isApp = req.mode === 'navigate' && (url.pathname === SCOPE.pathname || url.pathname === SCOPE.pathname + 'index.html');
  const key = isApp ? SCOPE.href : url.origin + url.pathname;
  if (!isApp && !SHELL_URLS.has(key)) return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    if (VERSION === 'dev') {
      // Local development: always prefer the network.
      try { return await fetch(isApp ? SCOPE.href : req, { cache: 'no-cache' }); } catch { /* offline */ }
    }
    const cached = await cache.match(key);
    if (cached) return cached;
    try {
      return await fetch(isApp ? SCOPE.href : req);
    } catch {
      return new Response('Offline', { status: 503, headers: { 'content-type': 'text/plain; charset=utf-8' } });
    }
  })());
});

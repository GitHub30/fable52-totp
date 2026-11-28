// Offline app shell: stale-while-revalidate for same-origin GET requests.
const CACHE = 'totp-v1';
const SHELL = [
  './', 'styles.css', 'manifest.webmanifest',
  'js/boot.js', 'js/app.js', 'js/totp.js', 'js/parse.js', 'js/store.js', 'js/i18n.js', 'js/sync.js', 'js/config.js', 'js/qr.js',
  'vendor/jsqr.js', 'icons/icon.svg', 'icons/icon-192.png',
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== location.origin) return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    // Navigations always resolve to the app shell, whatever the query string.
    const key = req.mode === 'navigate' ? './' : req;
    const cached = await cache.match(key, { ignoreSearch: req.mode === 'navigate' });
    const fresh = fetch(req, { cache: 'no-cache' })
      .then((res) => {
        if (res.ok && res.type === 'basic') cache.put(key, res.clone());
        return res;
      })
      .catch(() => null);
    if (cached) { e.waitUntil(fresh); return cached; }
    return (await fresh) || new Response('Offline', { status: 503, headers: { 'content-type': 'text/plain' } });
  })());
});

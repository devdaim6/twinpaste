// App-shell cache so the PWA opens instantly (and offline). API calls are never cached.
const CACHE = 'twinpaste-v7';
const SHELL = [
  './',
  'index.html',
  'style.css',
  'app.js',
  'crypto.js',
  'vault-client.js',
  'transfers.js',
  'direct.js',
  'vendor/qrcode.mjs',
  'manifest.webmanifest',
  'icons/icon.svg',
  'fonts/geist-600.woff2',
  'icons/icon-192.png',
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

// Network-first for the shell (so deploys show up right away), cache as fallback.
self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin || url.pathname.startsWith('/api/')) return;
  e.respondWith(
    fetch(e.request)
      .then((res) => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(e.request, copy));
        }
        return res;
      })
      .catch(() => caches.match(e.request, { ignoreSearch: true }))
  );
});

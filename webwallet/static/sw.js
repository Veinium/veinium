// Service worker: makes the wallet shell (pages, styles, scripts, fonts, signing engine) available offline.
// It never caches /api/ (live chain data) and never sees a secret (those live in IndexedDB, encrypted).
// Bump VERSION when the shell changes; files are revalidated with ETags on every online load anyway.
const VERSION = 'veinium-wallet-v1';
const SHELL = [
  '/', '/index.html', '/manifest.webmanifest', '/config.json',
  '/css/app.css', '/js/app.js', '/js/core.js', '/js/vault.js', '/js/wasm_exec.js', '/wallet.wasm',
  '/fonts/playfair-700bold.woff2', '/fonts/playfair-800extrabold_italic.woff2', '/fonts/inter-latin.woff2', '/fonts/geistmono-latin.woff2',
  '/img/o4c-34.png', '/img/o4c-68.png', '/img/o4c-102.png', '/img/logo-96.png', '/img/logo-144.png', '/img/favicon-32.png', '/img/icon-192.png',
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(VERSION).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

// Network first (fresh code when online), cache as the offline fallback. Only same-origin GETs of the shell.
self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== self.location.origin || url.pathname.startsWith('/api/')) return;
  e.respondWith((async () => {
    const cache = await caches.open(VERSION);
    try {
      const resp = await fetch(e.request, { cache: 'no-cache' });
      if (resp.ok && (SHELL.includes(url.pathname) || e.request.mode === 'navigate')) {
        cache.put(e.request.mode === 'navigate' ? '/index.html' : e.request, resp.clone());
      }
      return resp;
    } catch (err) {
      const hit = await cache.match(e.request.mode === 'navigate' ? '/index.html' : e.request);
      if (hit) return hit;
      throw err;
    }
  })());
});

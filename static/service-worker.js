/* DoorOpener Service Worker */
const CACHE_VERSION = 'v6'; // bump to purge everything cached by earlier versions
const CACHE_NAME = `dooropener-cache-${CACHE_VERSION}`;
const ASSETS = [
  '/',
  '/static/background.jpg',
  '/static/favicon.png',
  '/static/gear.png',
  '/static/index.css',
  '/static/index.js',
  '/manifest.webmanifest'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.map((key) => (key !== CACHE_NAME ? caches.delete(key) : undefined)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  const url = new URL(req.url);

  // Only handle same-origin GET requests
  if (req.method !== 'GET' || url.origin !== self.location.origin) {
    return; // let the browser handle it normally
  }

  // For the app shell (root), prefer network but fallback to cache
  if (url.pathname === '/') {
    event.respondWith(
      fetch(req).then((res) => {
        const resClone = res.clone();
        caches.open(CACHE_NAME).then((cache) => cache.put(req, resClone));
        return res;
      }).catch(() => caches.match(req))
    );
    return;
  }

  // The admin can replace the background without changing its URL, so never serve a cached copy
  // while the network works (cache-first would keep showing the old image after an upload). The
  // cache entry is keyed without the query string, so the admin preview's ?t=... doesn't pile up.
  if (url.pathname === '/static/background.jpg') {
    const key = '/static/background.jpg';
    event.respondWith(
      fetch(req).then((res) => {
        if (res.ok) {
          const resClone = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(key, resClone));
        }
        return res;
      }).catch(() => caches.match(key))
    );
    return;
  }

  // All of the app's own code (keypad and admin) is network-first too. Cache-first would keep
  // running an old script against new HTML after an update until someone remembered to bump
  // CACHE_VERSION; the cached copy is only for when the network is down. Matched by extension, not
  // by name, so a script added later is covered as well.
  if (/^\/static\/.+\.(js|css)$/.test(url.pathname)) {
    const key = url.pathname;
    event.respondWith(
      fetch(req).then((res) => {
        if (res.ok) {
          const resClone = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(key, resClone));
        }
        return res;
      }).catch(() => caches.match(key))
    );
    return;
  }

  // Remaining static assets (icons) are cache-first
  if (url.pathname.startsWith('/static/')) {
    event.respondWith(
      caches.match(req).then((cached) => cached || fetch(req).then((res) => {
        const resClone = res.clone();
        caches.open(CACHE_NAME).then((cache) => cache.put(req, resClone));
        return res;
      }))
    );
    return;
  }

  // Everything else (/admin/*, /auth/status, /battery, ...) goes straight to the network and is
  // never cached: those responses hold user lists, audit logs and auth state that must not
  // persist in Cache Storage or be replayed offline after logout.
  return;
});

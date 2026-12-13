/* LOLAN service worker: offline app shell + Web Push (works with the phone locked). */
const SHELL = 'lolan-shell-v3';
const LIBS = 'lolan-libs-v1';
const FILES = ['./', './index.html', './manifest.webmanifest', './icons/icon-192.png', './icons/icon-512.png', './icons/badge-96.png'];

self.addEventListener('install', event => {
  event.waitUntil((async () => {
    const cache = await caches.open(SHELL);
    await Promise.all(FILES.map(url => cache.add(url).catch(() => {})));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    for (const key of await caches.keys()) if (![SHELL, LIBS].includes(key)) await caches.delete(key);
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  // Page loads: network first so updates arrive, cached shell when offline.
  if (req.mode === 'navigate' && url.origin === location.origin) {
    event.respondWith((async () => {
      try {
        const fresh = await fetch(req);
        const cache = await caches.open(SHELL); cache.put('./index.html', fresh.clone()).catch(() => {});
        return fresh;
      } catch {
        return (await caches.match('./index.html')) || (await caches.match('./')) || Response.error();
      }
    })());
    return;
  }
  // Firebase SDK modules and our own static files: serve cached copy, refresh in background.
  const cacheable = url.origin === location.origin || url.hostname === 'www.gstatic.com';
  if (!cacheable || url.pathname.startsWith('/api/')) return;
  event.respondWith((async () => {
    const cache = await caches.open(url.origin === location.origin ? SHELL : LIBS);
    const hit = await cache.match(req);
    const refresh = fetch(req).then(res => { if (res.ok) cache.put(req, res.clone()).catch(() => {}); return res; }).catch(() => null);
    return hit || (await refresh) || Response.error();
  })());
});

self.addEventListener('push', event => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch { data = { body: event.data ? event.data.text() : '' }; }
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    // The app is open and visible: it already shows the message, so don't also buzz the phone.
    if (data.kind !== 'call' && wins.some(w => w.visibilityState === 'visible' && w.focused)) return;
    const isCall = data.kind === 'call';
    await self.registration.showNotification(data.title || 'LOLAN', {
      body: data.body || 'You have a new notification.',
      icon: './icons/icon-192.png',
      badge: './icons/badge-96.png',
      tag: data.tag || (isCall ? 'lolan-call' : 'lolan'),
      renotify: true,
      requireInteraction: isCall,
      vibrate: isCall ? [400, 200, 400, 200, 400] : [120, 60, 120],
      timestamp: Date.now(),
      data: { path: data.path || '' }
    });
  })());
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  const path = (event.notification.data && event.notification.data.path) || '';
  const hash = path.includes('#') ? path.slice(path.indexOf('#')) : '';
  const target = new URL('./' + hash, self.registration.scope).href;
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const w of wins) {
      if (w.url.startsWith(self.registration.scope)) {
        await w.focus();
        w.postMessage({ type: 'open-path', hash });
        return;
      }
    }
    await self.clients.openWindow(target);
  })());
});

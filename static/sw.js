// FileShare Service Worker — offline ishlash + to'g'ri kesh boshqaruvi
const CACHE_NAME = 'fileshare-v4';
const OFFLINE_URL = '/offline.html';

// Keshga olinadigan resurslar (versiyali)
const PRECACHE = [
  '/',
  '/offline.html',
  '/static/style.css?v=19',
  '/static/app.js?v=6',
  '/static/theme.js',
  '/static/manifest.json'
];

// O'rnatish — asosiy resurslarni keshga olish
self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => {
      // Xatoga qaramay — qolganlarini keshla
      return Promise.allSettled(
        PRECACHE.map(url => cache.add(url).catch(() => {}))
      );
    })
  );
  self.skipWaiting();
});

// Aktivlash — eski keshlarni tozalash
self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

// So'rovlarni ushlash
self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);

  // FAQat GET so'rovlar
  if (event.request.method !== 'GET') return;

  // API so'rovlar — har doim tarmoqdan
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/admin/api/')) {
    event.respondWith(
      fetch(event.request).catch(() =>
        new Response(JSON.stringify({error: 'Offline rejim'}), {
          status: 503,
          headers: {'Content-Type': 'application/json'}
        })
      )
    );
    return;
  }

  // Statik resurslar — TARMQ BIRINCHI, kesh zaxira (yangilanish muammosini hal qilish)
  if (url.pathname.startsWith('/static/') || url.pathname === '/manifest.json') {
    event.respondWith(
      fetch(event.request)
        .then((response) => {
          // Tarmoqdan keldi — keshni yangilash
          const clone = response.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone));
          return response;
        })
        .catch(() => caches.match(event.request)) // Offline — keshdan
    );
    return;
  }

  // Sahifalar — tarmoq birinchi, offline bo'lsa offline sahifa
  event.respondWith(
    fetch(event.request)
      .then((response) => {
        const clone = response.clone();
        caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone));
        return response;
      })
      .catch(() => caches.match(event.request).then((cached) => cached || caches.match(OFFLINE_URL)))
  );
});
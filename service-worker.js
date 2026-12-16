const CACHE_NAME = 'ar-no-preco-v11';
const APP_SHELL = [
  './',
  './index.html',
  './manifest.webmanifest',
  './icon.svg',
  './icon-192.png',
  './icon-512.png',
  './brand-official.png',
  './brand-cloud.png',
  './gcoder-logo-black.svg',
  './gcoder-logo-white.svg',
  './gcoder-mark.svg',
  './jspdf.umd.min.js'
];

self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache => cache.addAll(APP_SHELL))
  );
  self.skipWaiting();
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys().then(keys => Promise.all(
      keys.filter(key => key !== CACHE_NAME).map(key => caches.delete(key))
    ))
  );
  self.clients.claim();
});

self.addEventListener('fetch', event => {
  if (event.request.method !== 'GET') return;
  const url = new URL(event.request.url);
  if (url.pathname.startsWith('/api/') || url.pathname.endsWith('supabase-config.js') || url.hostname.endsWith('supabase.co')) return;

  // Para navegação / páginas HTML, prioriza rede para garantir versão mais recente
  if (event.request.mode === 'navigate' || event.request.headers.get('accept')?.includes('text/html')) {
    event.respondWith(
      fetch(event.request)
        .then(response => {
          if (response.ok) {
            const clone = response.clone();
            caches.open(CACHE_NAME).then(cache => cache.put(event.request, clone));
          }
          return response;
        })
        .catch(() => caches.match(event.request).then(cached => cached || caches.match('./index.html')))
    );
    return;
  }

  // Para assets estáticos
  event.respondWith(
    caches.match(event.request).then(cached => {
      const fetchPromise = fetch(event.request).then(response => {
        if (response.ok) {
          const clone = response.clone();
          caches.open(CACHE_NAME).then(cache => cache.put(event.request, clone));
        }
        return response;
      }).catch(() => cached);
      return cached || fetchPromise;
    })
  );
});

// Background Sync: revalida shell e notifica clientes abertos para sincronizar
self.addEventListener('sync', event => {
  if (event.tag === 'ar-sync-workspace' || event.tag === 'ar-refresh-cache') {
    event.waitUntil(
      self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(clients => {
        clients.forEach(client => client.postMessage({ type: 'AR_SYNC_NOW' }));
      })
    );
  }
});

// Periodic Background Sync: atualiza assets principais em segundo plano
self.addEventListener('periodicsync', event => {
  if (event.tag === 'ar-periodic-refresh') {
    event.waitUntil(
      caches.open(CACHE_NAME).then(cache =>
        Promise.all(
          APP_SHELL.map(asset =>
            fetch(asset).then(resp => (resp && resp.ok ? cache.put(asset, resp) : null)).catch(() => null)
          )
        )
      )
    );
  }
});

// Push Notifications: exibe notificações quando enviadas pelo servidor
self.addEventListener('push', event => {
  let payload = {
    title: 'Ar no Preço Certo',
    body: 'Você tem uma novidade no aplicativo.',
    url: './'
  };
  try {
    if (event.data) {
      const parsed = event.data.json();
      payload = Object.assign(payload, parsed);
    }
  } catch {
    if (event.data) payload.body = event.data.text();
  }

  event.waitUntil(
    self.registration.showNotification(payload.title, {
      body: payload.body,
      icon: './icon-192.png',
      badge: './icon-192.png',
      tag: payload.tag || 'ar-no-preco-notification',
      data: { url: payload.url || './' }
    })
  );
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  const targetUrl = (event.notification.data && event.notification.data.url) || './';
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(clients => {
      for (const client of clients) {
        if ('focus' in client) return client.focus();
      }
      if (self.clients.openWindow) return self.clients.openWindow(targetUrl);
      return null;
    })
  );
});

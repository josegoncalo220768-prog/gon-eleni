// Service worker mínimo: permite instalar o app. Sempre busca da rede
// para que index.html esteja sempre atualizado.
self.addEventListener('install', function () { self.skipWaiting(); });
self.addEventListener('activate', function (e) { e.waitUntil(self.clients.claim()); });
self.addEventListener('fetch', function (e) { e.respondWith(fetch(e.request)); });

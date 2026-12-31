// Network Yönetimi — basit uygulama kabuğu service worker'ı.
// Amaç yalnızca "ana ekrana ekle" / PWA kurulumunu mümkün kılmak; veriler her zaman
// canlı olmalı olduğundan /api/* ve /agent/* istekleri HİÇBİR ZAMAN önbellekten
// karşılanmaz, her zaman ağa gider. Yalnızca statik kabuk dosyaları önbelleklenir.
const CACHE = "ny-shell-v1";
const SHELL = ["/manifest.json", "/icons/icon-192.png", "/icons/icon-512.png"];

self.addEventListener("install", e => {
  self.skipWaiting();
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL).catch(() => {})));
});

self.addEventListener("activate", e => {
  e.waitUntil(
    caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", e => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin) return;
  // API, ajan ve oltalama uç noktaları: her zaman ağ, hiçbir zaman önbellek.
  if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/agent/") || url.pathname.startsWith("/p/") || url.pathname.startsWith("/avatar/")) return;
  // Kabuk dosyaları: ağ önce, yalnızca tamamen çevrimdışıyken önbelleğe düş.
  e.respondWith(
    fetch(e.request).then(res => {
      if (res.ok && SHELL.some(p => url.pathname === p)) {
        const copy = res.clone();
        caches.open(CACHE).then(c => c.put(e.request, copy));
      }
      return res;
    }).catch(() => caches.match(e.request))
  );
});

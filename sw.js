const C='sylsir-syl-v1';
self.addEventListener('install',e=>{e.waitUntil(caches.open(C)
  .then(c=>c.addAll(['./','./index.html','./manifest.json']))
  .then(()=>self.skipWaiting()))});
self.addEventListener('activate',e=>{e.waitUntil(
  caches.keys().then(ks=>Promise.all(ks.map(k=>k!==C&&caches.delete(k))))
  .then(()=>self.clients.claim()))});
self.addEventListener('fetch',e=>{if(e.request.method!=='GET')return;
  e.respondWith(caches.match(e.request)
    .then(r=>r||fetch(e.request).catch(()=>caches.match('./'))));});

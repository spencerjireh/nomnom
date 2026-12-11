// The service worker: keeps a copy of the app itself (HTML, scripts, styles,
// icons) so nomnom opens with no network, showing the posts already cached on
// this device. tools/pwa-plugin.mjs fills in the two placeholders at build time
// and writes the result to dist/sw.js.
//
// It only ever answers same-origin GETs for the files listed below. Requests
// to the relay are never touched, cached or replayed here.
//
// A new build has a new VERSION, so the browser installs it alongside the old
// one. It then waits: the page offers "Reload to update", and only on that
// click does the new version take over. Nothing changes under a note that is
// being written.

const VERSION = "__VERSION__";
const FILES = __FILES__;
const CACHE = `nomnom-${VERSION}`;

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE)
      // `reload` skips the HTTP cache, so a new version is never built from
      // stale copies of its own files.
      .then((cache) => cache.addAll(FILES.map((url) => new Request(url, { cache: "reload" })))),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      for (const name of await caches.keys()) {
        if (name.startsWith("nomnom-") && name !== CACHE) await caches.delete(name);
      }
      await self.clients.claim();
    })(),
  );
});

self.addEventListener("message", (event) => {
  if (event.data === "activate") self.skipWaiting();
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;
  if (new URL(request.url).origin !== self.location.origin) return;
  event.respondWith(
    (async () => {
      const cache = await caches.open(CACHE);
      // Every page is the one app shell.
      // `ignoreVary`: these are our own static files, the same for everyone.
      // A host that sends `Vary` (many do) would otherwise turn a cached file
      // into a miss whenever the page's request headers differ from ours.
      const hit = await cache.match(request.mode === "navigate" ? "/index.html" : request, {
        ignoreVary: true,
      });
      return hit ?? fetch(request);
    })(),
  );
});

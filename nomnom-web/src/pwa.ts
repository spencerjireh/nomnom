// Registers the service worker (see tools/service-worker.js) and notices when
// a newer version of the app has been downloaded.
//
// The new version does not take over by itself: `onUpdate` is handed a
// function that switches to it, and the app shows that as "Reload to update".

/** Look for a new version at most this often while the app stays open. */
const CHECK_EVERY_MS = 60 * 60 * 1000;

export function registerServiceWorker(onUpdate: (apply: () => void) => void): void {
  if (!import.meta.env.PROD || !("serviceWorker" in navigator)) return;
  window.addEventListener("load", () => {
    void (async () => {
      try {
        // An update is "a new worker while an old one is in charge". On the
        // very first visit there is no old one, and nothing to offer.
        const updating = () => navigator.serviceWorker.controller !== null;
        const registration = await navigator.serviceWorker.register("/sw.js");

        const offer = (worker: ServiceWorker | null) => {
          if (worker && updating()) onUpdate(() => worker.postMessage("activate"));
        };
        offer(registration.waiting);
        registration.addEventListener("updatefound", () => {
          const worker = registration.installing;
          worker?.addEventListener("statechange", () => {
            if (worker.state === "installed") offer(worker);
          });
        });

        // The new version took over (the user clicked, here or in another
        // tab): load it.
        let hadController = updating();
        let reloading = false;
        navigator.serviceWorker.addEventListener("controllerchange", () => {
          if (hadController && !reloading) {
            reloading = true;
            window.location.reload();
          }
          hadController = true;
        });

        let checked = Date.now();
        document.addEventListener("visibilitychange", () => {
          if (document.visibilityState !== "visible" || Date.now() - checked < CHECK_EVERY_MS) return;
          checked = Date.now();
          void registration.update().catch(() => {});
        });
      } catch (e) {
        // No service worker (private window, old browser): the app works as
        // before, it just needs the network to open.
        console.warn("nomnom: offline support unavailable:", e);
      }
    })();
  });
}

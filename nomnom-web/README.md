# nomnom-web

The web app for [nomnom](../README.md): your channel's notes and files in a browser. It joins the same channel as the command-line tool with nothing but the channel password, and a post written in one opens in the other.

This page is for working on the app. For using it, see the [root README](../README.md); for how the encryption works, [docs/security.md](../docs/security.md).

Stack: TypeScript, React, Vite, zustand. No backend of its own: it is static files plus the relay.

## What it does

- **Read and write the feed.** Markdown notes, files, or both as one post; pinned posts on top, then newest first by day; search over text, file names and authors; edit, pin, delete and copy from a menu on each post.
- **Keep working offline.** Posts and small files are cached in the browser, so the feed opens at once. A post written with no connection waits in an outbox and is sent by itself later. A status line says whether the device is up to date.
- **Install.** A manifest and a service worker make it installable on a phone, and let it open with no network.
- **Light and dark,** following the system or pinned in Settings. A sidebar on wide screens, a top bar on phones.

Limits: 100 MB per file, 32 files per post. Small images (PNG, JPEG, GIF, WebP up to 1 MB) show inline and open larger on a click; text files have "View"; everything has "Download".

## Develop

Needs Node.js 22.19 or newer (wrangler requires it).

```sh
npm install
npm run dev          # http://localhost:5173
npm run typecheck
npm test             # unit tests (vitest)
npm run test:e2e     # browser tests (Playwright); builds the app first
npm run build        # type-check, then build into dist/
```

`npm run dev` talks to the production relay unless told otherwise, and the production relay only accepts the production site's origin. So for local work, run a local relay and point the app at it:

```sh
cd ../relay-worker && cp .dev.vars.example .dev.vars && npx wrangler dev    # http://localhost:8787
VITE_RELAY_URL=http://localhost:8787 npm run dev
```

Under `npm run dev` the join screen also shows a relay field. A production build has none: the relay is fixed at build time (`VITE_RELAY_URL`, default in `src/config.ts`), and the site's Content Security Policy allows connections to that relay only.

The first browser-test run needs `npx playwright install chromium`, and `npm install` in `../relay-worker` (the tests start a local relay).

## How it is put together

```
src/
  crypto/          password to keys, sealing, signatures: a byte-for-byte port of the CLI's
  worker/          a Web Worker that runs the crypto, so the page never freezes
  relay/           HTTP and WebSocket client for the relay; error messages
  orchestration/   sync, publishing, joining. No React in here.
  state/           the zustand store, the IndexedDB cache and outbox, and the actions
                   that keep screen and disk in step
  components/      the screens
  styles/          tokens.css (every colour, size and radius) and one small file per area
  feedView.ts      ordering, search and date grouping, as pure functions
tools/
  service-worker.js, pwa-plugin.mjs   the offline shell (see below)
  gen_feeds_fixtures.py               regenerates the shared crypto test vectors
  gen-icons.mjs                       redraws the PNG icons
```

- **Sync** (`orchestration/sync.ts`). The relay numbers every change with one rising counter, and the device remembers the last number it applied. On load it asks for the changes after that, applies them as one step, then holds a WebSocket open for what comes next. The idea is explained in [docs/architecture.md](../docs/architecture.md#how-devices-stay-in-step).
- **Publishing** (`orchestration/post.ts`). Files are sealed and uploaded first, then the post that names them. An edit is the same post one revision up; the relay refuses it if the post moved on meanwhile.
- **The outbox** (`state/actions.ts`, `state/postStore.ts`). Posting saves the post to IndexedDB and returns at once. Posts are sent from there one at a time, oldest first. A network failure makes a post wait and retry by itself (after a pause, when the browser comes online, when the live connection reopens); a refusal from the relay leaves it marked failed until retried or discarded. A post's id is fixed when it is written, and a retry first asks the relay whether the earlier try got through, so nothing is published twice.
- **The cache** (`state/postStore.ts`). IndexedDB database `nomnom`: decrypted posts, the sync cursor, file contents up to 1 MB each, and the outbox. If IndexedDB is unavailable (some private windows) everything still works from memory, without surviving a reload.
- **The offline shell** (`tools/service-worker.js`). A short service worker that keeps a copy of the built files and answers same-origin GETs from it. It never touches a request to the relay. `tools/pwa-plugin.mjs` writes the list of built files into it at build time. A new version waits until the user clicks "Reload to update".
- **What is shown inline is deliberately narrow.** Markdown is rendered without raw HTML. A file is shown as an image only if its name ends in png, jpg, jpeg, gif or webp and it is at most 1 MB, under a media type chosen from that list, never one the sender supplied. SVG is never inlined. Every file is checked against the size and hash its post signed before it is shown or saved.

**What lives in the browser.** The device's signing key and the channel's keys are in `localStorage`; decrypted posts are in IndexedDB. Any script on this origin, and anyone with access to the browser profile, can read them. That is the same trust as the CLI's `~/.config/nomnom`, and it is why the site ships a strict CSP (`public/_headers`), loads nothing from any other origin, and has few dependencies. The channel password and the relay secret are never stored.

## Tests

- **`npm test`** (vitest, no browser):
  - **Shared crypto vectors** (`feeds.vectors.test.ts`). `test/fixtures/feeds-vectors.json` is generated from the Python code with fixed keys and nonces (`npm run gen:fixtures`, needs uv). The tests must open the Python bytes and produce the same bytes back. A diff in that file is a format change and should be deliberate.
  - **Logic with the relay stubbed:** sync, publishing, the outbox, the cache on both IndexedDB (`fake-indexeddb`) and memory, the relay client and its WebSocket reconnects, ordering and search.
- **`npm run test:e2e`** (Playwright, Chromium), three groups:
  - **`smoke.spec.ts`, on a desktop and a phone viewport.** The whole UI with the relay unreachable: state is seeded into the browser and every request to the relay is aborted.
  - **`pwa.spec.ts`.** The manifest and icons are served, the app opens with the network off, and the service worker caches only the app's own files.
  - **`relay.spec.ts`.** The app against a real relay on this machine (`wrangler dev`, started by the test run with a made-up secret and an empty data folder), with two browser contexts as two devices: create, join by password, post, edit, pin, delete, files, and a post written while the relay is unreachable.

Nothing in the tests can reach the production relay or needs a real secret.

Not covered by tests: Safari and Firefox, installing to a real home screen, and the CLI and the browser on one channel at the same moment (the shared vectors prove they agree on the format; the live round trip is a manual check).

## Deploy

Deployed together with the relay by the release workflow when a version tag is pushed: see [docs/operations.md](../docs/operations.md#releasing-a-new-version). By hand:

```sh
VITE_APP_VERSION=v2.0.0 npm run build
npx wrangler deploy
```

It is a Cloudflare Worker that serves `dist/` as static assets (`wrangler.toml`), bound to a custom domain. `dist/_headers` carries the CSP; `dist/sw.js` is served `no-cache` so a new version is noticed.

# nomnom-web

A browser client for [nomnom](../README.md): your channel as a private feed
of notes and files. It speaks the same relay protocol as the Python CLI with
**full crypto interop**: a post written in the browser opens on a CLI Mac and
vice versa. The browser is just another nomnom device with its own Ed25519
identity.

## Using it

Open the site, type your channel password, and the feed appears. Nothing else
is needed on a new device.

- **Write** in the box at the top. Text is markdown; `#tags` (and nested
  `#tags/like-this`) are picked up automatically. Attach files with the
  button, by dropping them on the box, or by pasting. Text, files or both go
  out as one post. Ctrl/Cmd+Enter posts.
- **Read** newest first, grouped by day, with pinned posts on top. Small
  images (PNG, JPEG, GIF, WebP up to 1 MB) show inline; text files have a
  "view" button; everything has "download".
- **Find** with the search box (every word must appear in a post's text, a
  file name or the author's name) or by clicking a tag.
- **Change** any post from any device: copy, edit (the text; files stay),
  pin, delete. Delete removes the post and its files from the relay and
  every device. If two devices edit the same post at once, the second is
  told the post changed and nothing is overwritten.
- **Offline**, the feed you last saw is still there: posts and small files
  are cached in the browser. Posting, editing and deleting need the relay.
- **Settings** shows how much of the channel's storage is used (5 GB by
  default; a full channel refuses new posts until something is deleted).

Posts are kept until you delete them. Limits: 100 MB per file, 32 files per
post.

Stack: Vite + React + TypeScript. The stream cipher runs in a Web Worker.
Deployed as a static-assets Cloudflare Worker at `nomnom.spencerjireh.com`.

## How it works

- **Crypto** (`src/crypto/`) is a byte-for-byte TypeScript port of `nomnom.py`'s
  feed primitives: Ed25519 sender signatures (via `@noble/curves`, identical to
  the CLI's RFC 8032 reference impl), the channel password stretch (scrypt via
  `@noble/hashes`, then HKDF-SHA256 into a feed id, an auth key and a feed
  key; `src/crypto/channel.ts`), the `feed_seal` / `feed_open` post format and the `blob_seal` / `blob_open`
  attachment format (HMAC-SHA256 keystream + encrypt-then-MAC; a post is a
  signed, length-prefixed JSON header plus markdown text, and names its
  attached files by blob id, size and hash), the shared `#tag` grammar, and
  the per-request `NMNM-FEEDKEY-SHA256` auth header. `@noble/hashes` provides sha256/hmac.
- **Web Worker** (`src/worker/`) runs the post and attachment crypto (the
  stream cipher over files up to 100 MB) and the password stretch off the
  main thread, reporting progress.
- **Relay client** (`src/relay/`) implements the `/feeds/*` surface: mint
  (HMAC-gated), member cards, roster, post create/edit/read/pin/delete, attachment
  upload/download, the paged change list, and a WebSocket subscription to
  `/feeds/:id/ws` carrying `post` frames (a post was created, edited, pinned
  or deleted) and `member` frames (the auth-key MAC rides the `?auth=` query, since a browser WebSocket
  can't set headers; it reconnects itself with a fresh signature and the
  current `seq` cursor). It stops for good when the relay answers `401
  unauthorized` (the channel is gone) and waits a minute on `429`, because the
  relay counts failed lookups per network address.
- **Sync** (`src/orchestration/sync.ts`) keeps the device's copy of the feed
  equal to the relay's. The relay numbers every change (a post created,
  edited, pinned, unpinned or deleted) with one rising counter; the device
  remembers the last number it applied (its cursor). On load it lists the
  changes after its cursor, fetches and decrypts what it needs (a pin change
  needs no download; a delete needs none either), applies them as one step,
  then holds a WebSocket open for what comes next. The cursor never moves
  past a post that failed to download, so nothing is skipped; a post that
  fails its signature or decryption is skipped for good.
- **Publishing** (`src/orchestration/post.ts`) uploads each attached file as
  its own sealed blob, then the post that names them (by id, size and hash).
  An edit reseals the post one revision up; the relay refuses it if the post
  moved on meanwhile.
- **Post cache** (`src/state/postStore.ts`) is IndexedDB database `nomnom`:
  decrypted posts, the cursor, and attachment bytes up to 1 MB each. It makes
  a reload instant and the feed readable offline. If IndexedDB is unavailable
  (some private-browsing modes) it falls back to memory and the feed is
  re-downloaded on each load. Leaving the channel or resetting the device
  empties it.
- **UI** (`src/components/`, zustand store in `src/state/`): `Composer`,
  `Feed` (search, tags, pinned section, day groups), `PostCard`,
  `AttachmentView`, Settings. The ordering, search, tag and date rules are
  pure functions in `src/feedView.ts`. Styling is the two-pane "diner
  receipt" look in `src/styles.css`. nomnom has a single permanent
  **channel** shared across your devices, not a list of feeds.
- **What is shown inline** is deliberately narrow. Markdown is rendered
  without raw HTML. An attachment is displayed as an image only if its file
  name ends in png/jpg/jpeg/gif/webp and it is at most 1 MB, and it is
  displayed under a media type chosen from that list, never one the sender
  supplied. SVG is never inlined. Every attachment's bytes are checked
  against the size and hash its post signed before they are shown or saved.

A channel is one-to-many: every device derives the same keys from the channel
password, posts are encrypted under the feed key, and each post carries an
Ed25519 signature so senders are authenticated even though the key is shared.
New devices are recorded silently; there is no trust prompt.

Identity, the channel (its relay and derived keys, never the password), seen
devices, and the relay passphrase live in `localStorage`, with shapes matching
the CLI's `identity.json` / feed record / `known_peers.json`. Decrypted posts
live in IndexedDB. **Accepted tradeoff:** the Ed25519 seed (`sig_priv`), the
channel keys, the relay secret and the cached posts are readable by any
script on this origin, and by anyone with access to this browser profile — the same trust model as
the CLI's `~/.config/nomnom` files. The site ships a strict CSP
(`public/_headers`) and no third-party scripts to keep the origin clean.

**Joining** takes the channel password and nothing else, so the app is usable
on first load. **Creating** a channel takes a password typed twice plus the
relay passphrase, which lives in Settings. The relay defaults to
`relay.spencerjireh.com`; the "advanced" field on the join form overrides it,
but the deployed site's CSP (`public/_headers`) only allows connections to that
relay, so the override is for local development.

## Develop

```sh
npm install
npm run dev          # http://localhost:5173 — hits the live relay (allowlisted in the Worker CORS)
npm run typecheck
npm test             # crypto interop vectors + sync, cache and feed logic (vitest)
npm run test:e2e     # Playwright UI smoke (offline; builds + previews on :4173)
npm run gen:fixtures # regenerate the crypto vectors from nomnom.py (needs uv)
npm run build        # tsc --noEmit && vite build -> dist/
```

`npm run dev` talks to the production relay; the Worker's CORS allowlist includes
`http://localhost:5173`. To use a local relay instead (`npx wrangler dev` in
`relay-worker/`), enter `http://localhost:8787` under "advanced" when joining,
and as the relay URL in Settings when creating.

## Tests

Three layers, each proving a different thing:

- **`npm test`** (vitest), two kinds:
  - Cross-language crypto vectors (`feeds.vectors.test.ts`). Proves the TS
    port reproduces `nomnom.py` byte-for-byte: HKDF, Ed25519 sign/verify, the
    channel password stretch (real scrypt parameters; non-ASCII passwords;
    several relay addresses), feed subkeys, post and attachment seal/open,
    the tag grammar, and the request MAC.
  - Feed logic with the relay stubbed: sync (`sync.test.ts`: catch-up, live
    changes, failed downloads, spoofed posts, a channel the relay no longer
    has), publishing and editing (`post.test.ts`), the post cache against
    both IndexedDB (via `fake-indexeddb`) and memory (`post-store.test.ts`),
    the store and cache changing together (`actions.test.ts`), and the
    ordering/search/tag/date rules (`feed-view.test.ts`).
- **`npm run test:e2e`** — Playwright UI smoke (`e2e/`). Drives the built app
  through `vite preview`, fully **offline and secret-free**: the channel is seeded
  into `localStorage`, posts into IndexedDB, and every request to the relay is
  aborted or faked. It covers joining, the composer, the cached feed (pinned,
  day groups, markdown), search and tags, edit/delete failure paths and reset.
  First run needs `npx playwright install chromium`.
- **Manual CLI↔browser round-trip** — the real interop proof, run by hand against
  the live relay: create a channel with `nomnom init`, join it in the browser
  with the same password (or vice versa), post text and a file each way,
  edit and delete from one side, and watch the other follow.
  Not in CI (it needs the relay passphrase + a running CLI).

## Crypto interop fixtures

`test/fixtures/feeds-vectors.json` is generated by `tools/gen_feeds_fixtures.py`
(`npm run gen:fixtures`) from `nomnom.py` with fixed seeds/nonce, so the output
is deterministic and meaningful in a diff. It freezes what both clients must
agree on byte for byte: the password-to-keys derivation, sealed posts (text
only, with attachments, non-ASCII text and file names, an edit), sealed
attachment blobs, the request signature, and which `#tags` a text contains.
The vitest suite asserts the TS port opens the CLI's bytes and re-seals to
the same bytes. Re-run it whenever `nomnom.py`'s feed crypto or tag grammar
changes; a diff in the fixture file is a format change and should be
deliberate.

## Deploy (Cloudflare Worker — static assets)

Hosted as a static-assets Worker bound to `nomnom.spencerjireh.com` (see
`wrangler.toml`). We use a Worker rather than Pages because `wrangler deploy`
auto-provisions the custom domain's DNS + TLS through the Workers API — the same
path the relay Worker uses for `relay.spencerjireh.com` — so the whole deploy is
one CLI command with no dashboard step. Workers Static Assets honors
`dist/_headers`, so the strict CSP ships unchanged.

```sh
npm run build
npx wrangler deploy
```

No build-time env is required — the relay URL is hardcoded in `src/config.ts` and
the passphrase is entered at runtime in Settings. The `spencerjireh.com` zone is
already on Cloudflare, so the custom domain + cert are provisioned automatically
on first deploy.

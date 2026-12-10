# nomnom-web

A browser sender / receiver for [nomnom](../README.md), speaking the same
**feeds v2** relay protocol as the Python CLI with **full crypto interop** — a
file broadcast from the browser opens on a CLI Mac and vice-versa. The browser
is just another nomnom device with its own Ed25519 identity.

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
- **Orchestration** (`src/orchestration/`) implements create / join / send /
  receive as framework-free state machines over the relay client. Send
  uploads the file as an attachment, then the post that names it. Receive
  consumes the socket's frames: fetching + decrypting each new or edited post,
  updating the roster on join/leave, dropping rows on delete. On load it
  rebuilds the timeline from the posts the relay holds. A post's text shows as
  a `message.txt` row and each attached file as its own row (`post-map.ts`);
  a file's bytes are fetched only when it is saved, and checked against what
  the post signed. Any relay-backed row offers "delete everywhere", which
  deletes the whole post.
- **UI** (`src/components/`, zustand store in `src/state/`) is an editorial
  two-pane "diner-receipt" interface: a brand/status rail beside the receipt,
  showing the one channel's timeline + Settings. nomnom has a single permanent
  **channel** shared across your devices, not a list of feeds.

A channel is one-to-many: every device derives the same keys from the channel
password, posts are encrypted under the feed key, and each post carries an
Ed25519 signature so senders are authenticated even though the key is shared.
New devices are recorded silently; there is no trust prompt.

Identity, the channel (its relay and derived keys, never the password), seen
devices, and the relay passphrase live in `localStorage`, with shapes matching
the CLI's `identity.json` / feed record / `known_peers.json`. **Accepted
tradeoff:** the Ed25519 seed (`sig_priv`), the channel keys and the relay
secret are readable by any script on this origin — the same trust model as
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
npm test             # feeds-v2 crypto interop vectors (vitest)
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

- **`npm test`** — cross-language crypto vectors (vitest). Proves the TS port
  reproduces `nomnom.py` byte-for-byte: HKDF, Ed25519 sign/verify, the channel
  password stretch (real scrypt parameters; non-ASCII passwords; several relay
  addresses), feed subkeys, `feed_seal` (reseals to identical bytes) and `feed_open` (decrypts
  a Python-sealed post), and the request MAC.
- **`npm run test:e2e`** — Playwright UI smoke (`e2e/`). Drives the built app
  through `vite preview`, fully **offline and secret-free**: channel state is seeded
  from `localStorage` and every request to the relay is aborted or faked, so it
  guards the UI + state wiring.
  First run needs `npx playwright install chromium`.
- **Manual CLI↔browser round-trip** — the real interop proof, run by hand against
  the live relay: create a channel with `nomnom init`, join it in the browser
  with the same password (or vice-versa), send a file each way, and
  checksum-compare.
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

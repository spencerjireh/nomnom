# nomnom-relay

The relay for [nomnom](../README.md): a Cloudflare Worker that stores and forwards a channel's encrypted posts and files.

This page is the relay's reference: its protocol, limits and storage rules. For deploying and running it day to day, see [docs/operations.md](../docs/operations.md); for the security model, [docs/security.md](../docs/security.md).

The Worker is a blind board. Each feed is one **SQLite-backed Durable Object** holding the key its requests are signed with, one row per post, the member roster, and the live connections. Posts are kept until deleted, and can be edited and pinned; every such change stamps the post's row with the next value of a feed-wide change counter (`seq`), so a device that remembers the last `seq` it saw can ask for exactly what changed since. Ciphertext lives in **R2** (post bodies under `feeds/<id>/posts/<post_id>`, attachments under `feeds/<id>/blobs/<post_id>/<blob_id>`). The CLI long-polls the rows; the browser client holds a hibernatable **WebSocket** that the object pushes `post` / `member` frames over. All cryptography (identity keys, feed keys, AEAD ciphertext) happens client-side; the Worker only sees ciphertext and opaque ids. A second, tiny Durable Object class (`AuthLimiter`, one per client address) throttles failed channel lookups.

## Prerequisites

- A Cloudflare account (free tier is enough for personal use — see [limits](#cost-and-limits)).
- Node.js 22.19+ and `npx` (no global `wrangler` install needed).
- `python3` (already required by nomnom).

## Deploy

The fastest path is to let `nomnom relay init` generate the HMAC secret for you and print the exact `wrangler` commands. From the repository root:

```sh
cd relay-worker
npm install
npx wrangler login
npx wrangler r2 bucket create nomnom-relay
```

Then on the machine that will be the first nomnom client, run:

```sh
nomnom relay init
# paste the Worker URL when prompted (e.g. https://nomnom-relay.your-subdomain.workers.dev)
```

`relay init` generates a random ~72-bit secret, saves it locally, and prints the exact commands to push it to the Worker and deploy:

```sh
echo 'GENERATED_SECRET' | npx wrangler secret put NOMNOM_HMAC_SECRET
npx wrangler deploy
```

Run those in the `relay-worker/` directory. The Worker treats the secret as opaque bytes — if you'd rather generate it yourself, set `SECRET=...` and skip `relay init`.

Verify the deploy:

```sh
curl https://nomnom-relay.your-subdomain.workers.dev/health
# ok
nomnom relay test
# relay ok (RTT 142ms)
```

`relay test` mints a throwaway feed, posts 1 KB through it, reads it back, and deletes the feed, so it exercises both auth schemes and storage end to end.

### Upgrading from the URL-token relay

Earlier versions addressed a channel by a random URL token (`https://relay…/f/<token>`) that was also the key material. This version derives the address and keys from a channel password instead. It is a clean cut: old channels cannot be reached and nothing is migrated.

```sh
# wipe the old channels' bodies (or delete + recreate the bucket)
npx wrangler r2 object delete nomnom-relay --prefix feeds/ --force
# if you still have the old lifecycle rule from the R2-indexed relay, remove it:
npx wrangler r2 bucket lifecycle list nomnom-relay        # should be empty
npx wrangler deploy                                       # applies migration v3 (AuthLimiter)
```

Then run `nomnom init` on one device, choose a password, and enter it on the others (`nomnom join`, or the web app). Old clients and old `feeds.json` / browser state are ignored. The old feeds' Durable Objects stay behind as small inert SQLite rows; they hold no bodies and answer nothing.

## Onboarding other devices

The first device creates the channel with a password; every other device types the same password. The relay HMAC stays on the device(s) that create channels.

```sh
# device 1 (with relay configured)
nomnom init
# channel password:
# again, to confirm:

# device 2 (no relay setup needed)
nomnom join --relay https://relay.your-subdomain.workers.dev
# channel password:
```

The relay's host is part of what the password is stretched with, so every device must reach the relay under the same `host[:port]`. One relay served under two hostnames is two separate sets of channels.

If you want to give another device permission to create channels on the same relay (i.e. fully share the deployment), copy `relay.json` over or hand them the relay-HMAC token from `nomnom relay show --token`. Most users won't need this — one creating device + many joiners is the usual shape.

## Endpoints

### Signing

Every request except `/health` is signed. There are two keys and one signature format:

```
Authorization: <scheme> <unix_ts>:<hex_mac>
X-Nomnom-Sha256: <hex sha256 of the body>          (only when there is a body)

mac = HMAC-SHA256(key, method \n path \n query \n unix_ts \n body_hash)
```

- `query` is every query parameter except `auth`, as `k=v` pairs sorted by key, joined with `&` (empty when there are none).
- `body_hash` is the value of `X-Nomnom-Sha256`, or empty for a request without a body. The relay checks the body against it: JSON bodies in the Worker, uploads by R2 as it stores them. A mismatch is `400 body-hash-mismatch` and nothing is kept.
- `unix_ts` must be within 300 seconds of the relay's clock (`401 clock-skew` otherwise).

Because the signature covers the method, path, query, time and body, a captured request cannot be replayed against another route, with another cursor, or with different content.

| Scheme | Key | Used for |
| --- | --- | --- |
| `NMNM-HMAC-SHA256` | the relay secret (`NOMNOM_HMAC_SECRET`) | `GET /auth`, `POST /feeds` |
| `NMNM-FEEDKEY-SHA256` | the channel's auth key, registered when it was created | everything under `/feeds/:id/` |

`auth_key` and `feed_id` both come from the channel password, client-side. The relay stores `auth_key` and checks against it; it is not the encryption key and cannot be turned into it.

A browser WebSocket cannot set headers, so `/feeds/:id/ws` (and only that route) also accepts the signature as `?auth=<ts>:<mac>`. The signed message is the same, so it covers `since`.

### Throttling

A request for a feed that does not exist and a request with a wrong MAC get the same answer, `401 {"error":"unauthorized"}`, because each is a guess at a channel password. Failures are counted per client address (`CF-Connecting-IP`; IPv6 by /64): more than `AUTH_FAIL_LIMIT` (10) within `AUTH_FAIL_WINDOW_SEC` (600) blocks the address for `AUTH_BLOCK_SEC` (900). A blocked address gets `429 {"error":"rate-limited"}` with `Retry-After` on every signed route, a correct request included, and is turned away before any other work is done. Wrong relay secrets and attempts to create a feed that already exists count too. Malformed envelopes (`missing-feed-mac`, `bad-feed-mac`, `clock-skew`) do not. An address already talking to a feed successfully keeps working. All three numbers are `[vars]` in `wrangler.toml`.

### Routes

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| `GET` | `/health` | none | `{ok, version, schema}`. `version` is the `VERSION` var set at deploy. |
| `GET` | `/auth` | relay secret | `204` if the signature verifies. Lets a client check a secret without creating anything. |
| `POST` | `/feeds` | relay secret | Body `{feed_id, auth_key, member_card}` (`feed_id` 22 url-safe chars, `auth_key` 64 hex). `201 {feed_id, created_at}`; `409 feed-exists` if the id is taken. |
| `GET` | `/feeds/:id/meta` | feed key | `{created_at, last_used_at, used, quota}`; the last two are bytes stored and the cap. |
| `DELETE` | `/feeds/:id` | feed key | Deletes the channel: rows, bodies, sockets. Final as soon as it returns `204`, even if R2 is slow to catch up (see [Storage](#storage)). |
| `PUT` | `/feeds/:id/members/:mid` | feed key | Publish a member card (`member_id`, `identity_pubkey`, `name`). PUT again to rename; the join time is kept. `409 feed-full` past 64 members. |
| `DELETE` | `/feeds/:id/members/:mid` | feed key | Remove a device's card. |
| `GET` | `/feeds/:id/members?since=&wait=` | feed key | `{members, cursor}`. `cursor` moves on every join, rename and leave; pass it back as `since` with `wait` (ms, max 30 s) to park until the roster changes. |
| `PUT` | `/feeds/:id/posts/:pid` | feed key | Create a post. `409 post-exists` if the id was ever used (a deleted post's id is not reusable); `507 quota-exceeded` if the feed is full. |
| `PUT` | `/feeds/:id/posts/:pid/rev/:n` | feed key | Edit: replace the body. `n` must be the current revision + 1, else `409 rev-conflict`. `404` if the post is missing or deleted. |
| `GET` | `/feeds/:id/posts/:pid[/rev/:n]` | feed key | Read a body. The bare path is revision 1. `404` if never posted, deleted, or that revision has been replaced. |
| `DELETE` | `/feeds/:id/posts/:pid` | feed key | Delete for everyone: body and attachments go, the row stays as a tombstone (`deleted: 1`) so other devices learn of it. |
| `PUT` / `DELETE` | `/feeds/:id/posts/:pid/pin` | feed key | Pin / unpin. Setting the state a post already has changes nothing. |
| `PUT` | `/feeds/:id/posts/:pid/blobs/:bid` | feed key | Upload one attachment. Clients upload attachments first, then the post that names them. `409 blob-exists`, `404` if the post is a tombstone, `507 quota-exceeded`. |
| `GET` | `/feeds/:id/posts/:pid/blobs/:bid` | feed key | Read an attachment. `404` if absent (its post was deleted). |
| `GET` | `/feeds/:id/posts?since=&wait=&limit=` | feed key | `{posts: [row...], more}`: every row with `seq > since`, ascending, tombstones included. `limit` defaults to 500 (max 1000); `more: true` means ask again from the last `seq`. Long-polls up to `wait` ms (max 30 s) when empty. |
| `GET` | `/feeds/:id/ws?since=&auth=` | feed key | WebSocket. Replays a `post` frame for every row with `seq > since`, then pushes changes live. Send `"ping"`; the edge answers `"pong"` without waking the object. |

A row, in the list and in `post` frames, is the post's current state:

```
{"seq":12,"post_id":"...","created_at":1758400000,"size":412,"rev":1,"pinned":0,"deleted":0}
```

`seq` is not a post number. It is the feed's change counter at the moment this row last changed: creating, editing, pinning, unpinning and deleting a post each take the next value. So one post has one row, and a device that stores the highest `seq` it has processed never misses a change and never needs the whole list twice. `created_at` never changes.

Frames on the socket are JSON text:

```
{"type":"post","seq":12,"post_id":"...","created_at":1758400000,"size":412,"rev":1,"pinned":0,"deleted":0}
{"type":"member","action":"join"|"leave","cursor":7,"member":{"member_id":"...","identity_pubkey":"...","name":"...","joined_at":...}}
```

A deleted post arrives as a `post` frame with `deleted: 1`. A deleted feed closes its sockets with code `1000 "feed-deleted"`; a reconnect then gets 401.

Ids: `feed_id` is exactly 22 characters of `[A-Za-z0-9_-]`; `member_id` 8 to 64; `post_id` 1 to 128; `blob_id` 1 to 64. An upload may be at most 100 MB (Cloudflare's own limit on the Free and Pro plans) and must carry `Content-Length`; a JSON body at most 64 KiB.

### Errors

Every error is JSON, `{"error": "<reason>"}`, with CORS headers so a browser can read it.

| Status | Reasons | What a client should do |
| --- | --- | --- |
| 400 | `bad-...`, `missing-body-hash`, `body-hash-mismatch` | Fix the request; retrying as is will not help. |
| 401 | `unauthorized`, `clock-skew`, `missing-...-mac`, `bad-...-mac` | Stop. `unauthorized` counts toward the throttle. |
| 404 | `not-found` | The post or attachment is not there. |
| 409 | `post-exists`, `blob-exists`, `rev-conflict`, `feed-exists`, `feed-full`, `post-busy` | `post-exists` after a retried upload means the first attempt landed. `rev-conflict`: re-read, then edit again. `post-busy`: retry shortly. |
| 413 / 411 | `payload-too-large`, `length-required` | Send less, or send `Content-Length`. |
| 429 | `rate-limited` | Wait for `Retry-After` seconds. |
| 502 / 503 | `feed-unavailable`, `storage-unavailable`, `feed-purging`, `relay-outdated` | Retry with backoff. `relay-outdated` means the deployed relay is older than the data it holds: redeploy. |
| 507 | `quota-exceeded` | Delete posts to make room. |
| 500 | `internal-error` | A bug; the relay logged it. |

The signatures authenticate clients to the relay and protect requests in transit. What a post says and who wrote it are protected separately, by the encryption and Ed25519 signature inside each post, which the relay cannot read or forge.

## Storage

Nothing expires. A post stays until a device deletes it, and a feed stays until it is deleted. There is no bucket lifecycle rule; do not add one (it would delete bodies out from under live rows).

The feed object keeps R2 and its own index in step with two rules:

- **Coming in:** the bytes are stored in R2 first, then the row is written. If the relay dies in between, the object has no row, is never served, and is overwritten when the client retries the same upload.
- **Going out:** the row is removed (or tombstoned) first, and the R2 key is written to a `gc` table in the same transaction. The object is deleted right away; if that fails, the key stays queued and an alarm retries until R2 confirms.

So a failure can leave an unreachable object behind for a while, but never a row that points at nothing, and never a post that cannot be re-sent.

A daily alarm does the housekeeping: it drains the queue, removes attachments older than a day whose post never arrived, and lists the feed's own R2 prefix to delete anything older than a day that no row accounts for. Deleting a feed sets a `purging` mark first, so a half-finished delete is completed by the alarm instead of leaving a feed that half exists.

Tombstone rows are kept for good. They are a few dozen bytes each, and a device that has been offline for a year still needs them to know what to remove.

### Storage limit

Each feed may hold `FEED_QUOTA_BYTES` of ciphertext, post bodies and attachments together (default 5 GiB; a `[vars]` entry in `wrangler.toml`). An upload that would pass it is refused with `507 quota-exceeded` before any byte is stored: the object counts what is stored plus what is in flight, so parallel uploads cannot slip past together. Deleting posts frees their space at once. `GET /feeds/:id/meta` reports `used` and `quota`.

The cap is per feed, and a relay normally has one. It exists so that a runaway script, or someone who has learned the password, cannot fill your R2 bucket.

## Logs

`[observability]` is on in `wrangler.toml`, so the relay's logs are kept in the Cloudflare dashboard (Workers, the relay, Logs) and stream live with:

```sh
npx wrangler tail
```

The relay writes one JSON line per event worth knowing about: a failed or blocked sign-in (`auth-fail`, `auth-blocked`), a storage fault (`r2-put-failed`, `gc-deferred`, `purge-deferred`), a housekeeping run that found stray objects (`sweep-found`), a feed created or deleted (`feed-created`, `feed-deleted`), and any unexpected error with its route (`unhandled`). Lines carry the first six characters of the feed id, never a key, a body or a full address.

## Upgrading a deployed relay

The relay's storage has a schema number, reported by `/health`. This version is schema 3 and does not read older feeds: a feed created by an earlier relay answers 401 as if it did not exist, and its storage is wiped when a channel with the same password is created again. Export anything you want to keep before you deploy, then run `nomnom init` again afterwards. Objects the old feed left in R2 are removed by the new feed's daily sweep.

If the relay is ever rolled back to a version older than the data it holds, feeds refuse every request with `503 relay-outdated` instead of guessing at a newer layout.

## Rotating the relay HMAC

Wipe the local config on one device and re-run `nomnom relay init` to generate a fresh secret, then push + deploy it. Other devices keep working without changes — auth-key signatures don't depend on the HMAC, so existing channels stay reachable. Only creating one (`nomnom init`) needs the new secret.

```sh
nomnom relay clear
nomnom relay init
# follow the printed wrangler commands to push the new secret and deploy
```

There is no `nomnom relay rotate-secret` command. Rotation is intentionally manual because it requires coordination with any other device that mints feeds on this deployment.

## Cost and limits

Cloudflare free tier (as of 2026):

- **Workers Free:** 100,000 requests/day, **100 MB request body cap**. Long-poll and WebSocket idle time do not count against CPU.
- **R2 Free:** 10 GB storage (nothing expires, so this is a ceiling you can reach; the default 5 GiB per-feed cap keeps one channel inside it), 1M class-A operations/month (writes), 10M class-B operations/month (reads). The relay never lists the bucket, so cost scales with posts, not history.
- **Durable Objects (SQLite):** 5M row reads/day, 100k row writes/day, 5 GB total. A new post, an edit, a pin or a delete is two row writes (the row and the feed's change counter); `last_used_at` is written at most once per hour per feed. A failed channel lookup costs one small write in that address's limiter object, which deletes itself once its window and any block have passed. Idle WebSockets hibernate: an open tab that receives nothing costs nothing.

For personal use across a few devices, transferring under 100 MB per file, you will not approach any of these limits.

To transfer files **between 100 MB and 256 MB**, you need the Workers Paid plan ($5/month) — the 100 MB body cap is enforced at Cloudflare's edge before the request reaches your Worker.

## What the relay sees

- Ciphertext (opaque). The Worker cannot decrypt your files, and unlike the URL-token relay it holds nothing the encryption key can be computed from.
- Feed ids in URLs and request logs, each feed's auth key, and the roster (member ids, names, identity public keys) in each feed's SQLite. An adversary with read access to the object's storage sees who participates in which feed and when — they cannot tell what was sent.
- Source IPs in Cloudflare's standard request logs, and (briefly) as the names of limiter objects.

The feed id and auth key are both derived from the channel password, so whoever can read them can test password guesses offline, at scrypt's cost per guess, without touching the relay. That is the whole attack surface of a channel: a long, unguessable password closes it.

The relay has two credentials:

- The **HMAC secret** is a *deployment* credential. Anyone with `relay.json` can create new channels on your Worker. Treat it like an SSH key for the relay.
- A **channel password** is a *per-channel* credential. Anyone with it can read, post, and delete posts in that channel for as long as it lives, but can't touch any other channel or create new ones.

Sender authentication inside feeds is handled by nomnom's Ed25519 signatures, independently of the relay.

## Local development

```sh
cp .dev.vars.example .dev.vars
npx wrangler dev
# serves at http://localhost:8787
# /health needs no auth; everything else needs a signature
```

Point a CLI at it with `nomnom init --allow-private` (relay URL `http://localhost:8787`, secret `dev-secret`) and join from a second config dir with `nomnom join --relay http://localhost:8787 --allow-private`. Off Cloudflare's edge there is no `CF-Connecting-IP`, so every local client shares one limiter bucket.

`wrangler dev` runs the Durable Object and an R2 stand-in locally. It does not connect to your production bucket by default; see Cloudflare docs for `--remote` mode if you want to test against real R2.

Tests run in the Workers runtime via `@cloudflare/vitest-pool-workers`, reading bindings from `wrangler.toml`:

```sh
npm test
```

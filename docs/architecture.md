# Architecture

How the pieces fit, how devices stay in step, and where things live in the repository.

## The pieces

```mermaid
flowchart LR
  subgraph devices["Your devices"]
    cli["CLI and full-screen feed<br/>(Python, nomnom.py)"]
    web["Web app<br/>(React, installable)"]
  end
  subgraph cf["Your Cloudflare account"]
    worker["Relay Worker<br/>checks signatures, routes"]
    feed["Feed object<br/>(Durable Object + SQLite)<br/>index of posts, device list"]
    limiter["Limiter objects<br/>failed attempts per address"]
    r2[("R2 bucket<br/>encrypted posts and files")]
    assets["Static site Worker<br/>serves the web app"]
  end
  cli -- "HTTPS, long-poll" --> worker
  web -- "HTTPS + WebSocket" --> worker
  web -. "loads the app" .-> assets
  worker --> limiter
  worker --> feed
  feed --> r2
```

- **Devices** hold the keys and do all the encryption. Each also keeps a decrypted copy of the feed.
- **The relay Worker** (`relay-worker/`) checks each request's signature, turns away addresses that have made too many wrong guesses, and hands the request to the channel's feed object.
- **The feed object** is one Durable Object per channel. Its SQLite database is the index: one row per post, the device list, and a queue of storage to clean up. It also holds the open WebSockets and parked long-polls, and wakes them when something changes.
- **R2** holds the ciphertext: one object per post body, one per attached file.
- **The static site Worker** (`nomnom-web/`) serves the web app's files and nothing else. It never sees channel data.

There is no user database, no account system and no server-side logic that understands a post.

## How devices stay in step

The feed object keeps a counter, `seq`. Every change to a post takes the next value and stamps the post's row with it: created, edited, pinned, unpinned, deleted. A deleted post keeps its row as a tombstone.

Each device remembers the highest `seq` it has applied: its **cursor**. "Everything with `seq` above my cursor" is then exactly what the device has not seen yet, however long it was away. Syncing is:

1. Ask for the rows above the cursor.
2. For each row: a tombstone removes the post; a row at the revision already held only changed its pin; anything else is downloaded, checked (MAC, signature, that it is the post and revision asked for, that the signer is the device the list says) and stored.
3. Move the cursor, in the same transaction as the posts, so the two can never disagree.

To hear about changes as they happen, the CLI repeats step 1 as a long-poll (the relay holds the request open until something changes). The web app holds a WebSocket, which replays everything above the cursor on connect and then pushes each change.

A row the device could not download does not move the cursor, so it is retried. A row whose post fails a check is skipped for good.

## Writing

Files are sealed and uploaded first, each as its own object. Then the post that names them is sealed and uploaded. Other devices are told about the post, not the files, so by the time they see it its files are there. Files whose post never arrives are removed by the relay after a day.

The relay stores the bytes in R2 first and writes the index row second, and removes the row first and the bytes second. So a failure can leave an unreachable object for a while (a daily sweep removes it) but never a row that points at nothing.

**The web app's outbox.** In the browser, posting writes the post to an outbox in IndexedDB and returns at once. Posts are sent from there one at a time, oldest first. One that cannot reach the relay waits and is retried by itself; one the relay refuses stays until retried or discarded. A post's id is chosen when it is written, and a retry first asks the relay whether the earlier attempt got through, so a retry cannot publish twice.

## What each device stores

| | CLI | Web app |
| --- | --- | --- |
| Keys | `~/.config/nomnom/identity.json`, `feeds.json` | `localStorage` |
| Feed copy and cursor | `cache.db` (SQLite) | IndexedDB `nomnom`: `posts`, `meta` |
| Cached file contents | none | `blobs` (files up to 1 MB that were displayed) |
| Unsent posts | none (posting needs the relay) | `outbox` |
| The app itself, for offline use | n/a | a service worker cache of the built files |

Both copies are disposable: delete one and the next sync rebuilds it from the relay.

## Repository layout

```
nomnom/                 the CLI, as a Python package (standard library only)
  cli.py                argument parsing and dispatch
  feed_commands.py      post, feed, edit, pin, delete, save, export
  commands.py           init, join, channel, relay, peers, reset
  feed.py, posting.py   sync and publishing
  crypto.py, ed25519.py password to keys, sealing, signatures
  relay.py              HTTP client for the relay, retries, error mapping
  store.py, cache.py    config files and the SQLite feed copy
  tui/                  the full-screen feed, channel screen and widgets
  bundler/              the repo bundler: scan, picker, git context, rebuild
  extensions.py         the file-type lists `nomnom register` edits
nomnom.py               GENERATED from the package by tools/build_single.py
tools/build_single.py   builds nomnom.py; `--check` fails if it is stale
tests/                  pytest suite for the CLI and TUI

relay-worker/           the relay (TypeScript, Cloudflare Worker)
  src/worker.ts         entry: CORS, the limiter check, handing off to a feed
  src/routes.ts         the route table
  src/auth.ts, feed-auth.ts   checking request signatures
  src/feed.ts           the feed Durable Object: posts, files, sockets, cleanup
  src/feed-schema.ts    its SQLite tables and the schema version
  src/limiter.ts        failed-attempt counting per address
  test/                 vitest, run inside the Workers runtime

nomnom-web/             the web app (TypeScript, React, Vite)
  src/crypto/           the same crypto as the CLI, ported byte for byte
  src/worker/           a Web Worker that runs the crypto off the main thread
  src/relay/            HTTP and WebSocket client for the relay
  src/orchestration/    sync, publishing, joining (no React in here)
  src/state/            the store, the IndexedDB cache and outbox, actions
  src/components/       the screens
  tools/                the service worker and the fixture generator
  test/, e2e/           vitest unit tests; Playwright browser tests

docs/                   this folder
.github/workflows/      test.yml (every push), deploy.yml (on a version tag)
```

## Why it is built this way

- **One file, no dependencies, for the CLI.** It can be installed with `curl` on any machine with Python. This is why the cipher is built from HMAC-SHA256 (in the standard library) rather than a faster one that would need a package.
- **A password instead of accounts.** There is one user. A password that every device derives the same keys from removes pairing, key exchange and any server-side identity.
- **A Durable Object per channel.** It gives one place where "the next `seq`" is decided, so ordering needs no coordination, and it can hold sockets open for free while idle.
- **Two independent clients, pinned by shared test vectors.** Neither is a wrapper around the other, so the browser needs no server and the CLI needs no browser.

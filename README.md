# nomnom

[![tests](https://github.com/spencerjireh/nomnom/actions/workflows/test.yml/badge.svg)](https://github.com/spencerjireh/nomnom/actions/workflows/test.yml)

Single-file Python CLI that bundles a repo into one `.txt` for an LLM. Stdlib only — no install, no venv, no deps.

It does three things:

- **Bundle** a repo (or git/PR/issue context) into one text file shaped for an LLM.
- **Send** that file between your own machines over an end-to-end encrypted channel.
- **Keep notes** there too: the channel is a private feed of markdown notes and files, shared by your devices and a browser.
- **Rebuild** the original tree on the other side.

## Install

```sh
curl -O https://raw.githubusercontent.com/spencerjireh/nomnom/main/nomnom.py
chmod +x nomnom.py && ln -s "$(pwd)/nomnom.py" ~/.local/bin/nomnom   # optional
```

## Bundle a repo

```sh
nomnom .
```

Opens a picker for the current directory. Pick files, hit `Enter`, get `./<repo>-<timestamp>.txt`. `.gitignore`, junk dirs (`.git`, `node_modules`, …), binaries, symlinks, and obvious secrets are skipped before the picker loads.

`.zip` is the one binary exception: zips show up in the picker and are embedded base64-encoded (`<file path="…" encoding="base64">`), so `nomnom rebuild` restores them byte-for-byte.

Run bare `nomnom` on a TTY to open the file picker on the current directory. Inside it, `d` cycles the destination (file, clipboard, stdout, send to your channel), `v` cycles bundle / `commit` / `pr` / `item` when run from inside a git repo, and `m` opens a menu with the rest: Feed, Receive, Channel, Rebuild, and Extensions.

Output mirrors [repomix](https://github.com/yamadashy/repomix)'s shape:

```text
<file_tree>
foo/
└── src/api/handlers.py
</file_tree>

<file path="src/api/handlers.py">
…
</file>
```

Skip the picker when you already know what you want:

```sh
nomnom --all --stdout . | pbcopy    # everything → clipboard
nomnom --include 'src/**/*.py' .    # pre-check matches in the picker
```

<details>
<summary><b>Picker keys</b></summary>

| Key | Action |
| --- | --- |
| `↑`/`↓` `j`/`k`, `PgUp`/`PgDn`, `g`/`G` | move / page / jump |
| `Space` | toggle (folder cascades) |
| `→`/`←` `l`/`h`, `E`/`C` | expand / collapse one or all |
| `/` | filter (Esc clears) |
| `a` `s` | toggle all visible / sort alpha vs size |
| `d` `t` `p` | cycle destination / toggle file-tree section / toggle preview pane |
| `m` | more: Feed, Receive, Channel, Rebuild, Extensions |
| `Enter` / `q` | write / cancel |
| Click / dbl-click | toggle row / expand folder |

Preview pane auto-shows at terminal width ≥ 100 cols.

</details>

<details>
<summary><b>Flags</b></summary>

| Flag | Effect |
| --- | --- |
| `--all` | Skip the picker, bundle every scanned file. |
| `--include GLOB` | Gitignore-style include (repeatable). With `--all`/`--stdout`, filters; otherwise pre-checks the picker. |
| `--exclude GLOB` | Gitignore-style exclude, applied after `--include`. |
| `--stdout` | Pipe the bundle to stdout. No TTY required. |
| `--include-secrets` | Disable the default secret-file skip. |
| `--include-ignored` | Bundle gitignored files (e.g. generated protobuf). Junk dirs and secrets still apply. |
| `--no-color` | Plain picker (or set `NO_COLOR=1`). |

</details>

<details>
<summary><b>Secret files skipped by default</b></summary>

`.env`, `.env.*`, `*.pem`, `*.key`, `*.pfx`, `*.p12`, `id_rsa*`, `id_dsa*`, `id_ecdsa*`, `id_ed25519*` (but `.pub` files pass), `.netrc`, `.npmrc`, `.pypirc`, `secrets.{json,yaml,yml}`, `credentials`, `credentials.json`. Override with `--include-secrets`.

</details>

## Git context for an LLM

`commit`, `pr`, and `item` bundle git/gh state into the same `<section name="…">` shape.

```sh
nomnom commit                  # status, diffs, recent commits
nomnom pr [--base develop]     # commits since base, full diff, existing PR body
nomnom item 123 [--diff]       # auto-detect: PR / issue / workflow run by number
nomnom item v1.2.3             # release notes + assets
nomnom item abc1234            # commit meta + diff + comments
nomnom item pr [123]           # explicit pr (auto-resolves current branch if id omitted)
nomnom item issue 45           # issue meta + body + comments + timeline + linked PRs
nomnom item discussion 7       # discussion meta + threaded comments + answer
nomnom item run 123456 [--all-logs]  # workflow run jobs + failing-step logs
nomnom item job 67890 [--all-logs]   # single job + steps + logs
```

`commit` errors on a clean tree. `pr` and `item` require [`gh`](https://cli.github.com); `pr` auto-detects the base.

`nomnom item <id>` figures out what you mean from the id: hex → commit, tag-like → release, plain number → a PR, issue, or workflow run (it auto-routes on a unique hit and asks you to disambiguate otherwise). `discussion` and `job` ids overlap with those, so name them explicitly: `nomnom item discussion <n>` / `nomnom item job <n>`. `pr` and `commit` honor `--diff` (off by default); `run` and `job` show failing-step logs by default, `--all-logs` includes everything. Every verb accepts `--clipboard` or `--stdout`.

## Rebuild

Inverse of bundling — reconstructs the tree under cwd.

```sh
nomnom rebuild foo-20260503-101415.txt   # → ./foo/ (auto-suffixes on collision)
pbpaste | nomnom rebuild                 # from stdin
nomnom rebuild bundle.txt --name scratch # override folder name
```

Never overwrites. Path-escape attempts (absolute paths, `..` segments) are refused. Git-context bundles aren't reconstructable and error out.

## Send between machines

Move a bundle (or any file) between your own devices over an end-to-end encrypted **channel**. No accounts and no shared third-party server — traffic flows through a small Cloudflare Worker you run yourself, and it only ever sees ciphertext.

Your **channel** is one permanent, shared space across all of your own devices. You create it once, on the device that owns the relay, by choosing a **channel password**. Every other device joins by typing that password and nothing else: no URL to paste, no relay secret, no trust prompt. Anything you `send` or `post` reaches every other device.

Seven verbs: `init` · `join` · `channel` · `send` · `receive` · `post` · `feed`.

### Create your channel and add a device

```sh
# device 1 (the one that owns the relay) — first-time setup, run once
nomnom init
# (prompts for the Worker URL + HMAC secret if the relay isn't set up yet)
# channel password:
# again, to confirm:
# channel created. on your other devices, run `nomnom join --relay https://relay.your-subdomain.workers.dev` and enter the same password.

# device 2 (nothing to set up on this side)
nomnom join --relay https://relay.your-subdomain.workers.dev
# channel password:
# joined the channel (2 device(s)).
```

`--relay` is only needed when the channel is not on the built-in default relay (`relay.spencerjireh.com`) and the device has no `relay.json` of its own. The password is never taken as an argument, so it stays out of your shell history; for scripts, pipe it with `--password-stdin` or set `NOMNOM_PASSWORD`.

**Choose the password with care.** It must be at least 8 characters, and it is the only thing protecting the channel: anyone who guesses it can read and post. It cannot be changed or recovered. A different password is simply a different, empty channel. Four or five random words is a good shape.

The password is turned into keys once per device and only the keys are stored (`~/.config/nomnom/feeds.json`); the password itself is never written to disk. This step needs `hashlib.scrypt`, which the Python that ships with macOS (`/usr/bin/python3`) lacks. If `init` or `join` says so, run nomnom with a Homebrew, python.org or uv-managed Python (`uv run nomnom.py join`).

### Send and receive

```sh
nomnom receive          # watch your channel; one line per received file
nomnom send report.txt  # send to every other device on your channel
```

`receive` stays open after each delivery, so you can leave a laptop listening and fire off `send` from another machine all afternoon — the CLI long-polls the relay (each request is held open until a post lands), so new posts arrive within a second. Pass `--once` to exit after the first file (handy for scripting).

The relay keeps posts until you delete them, so a device that was offline still finds everything it missed.

Max transfer size is 256 MB (100 MB on Cloudflare's free tier — see [`relay-worker/README.md`](relay-worker/README.md)).

### The feed

The channel is more than a drop box. Everything in it is a **post**: a markdown note, one or more files, or both. Posts stay until you delete them, and any device can edit, pin or delete any post.

```sh
nomnom post "renew passport by friday #todo"      # a note
nomnom post "march invoice #work/billing" -a invoice.pdf -a receipt.png
git log --oneline -5 | nomnom post                # text from a pipe
nomnom feed                                       # newest 20, pinned on top
nomnom feed '#work' invoice                       # every word must match; #word matches a tag
nomnom feed --all --offline                       # everything, without touching the relay
```

`#tags` are just words in the text that start with `#` (letters, digits, `_`, `-`, and `/` for nesting: `#work` also finds `#work/billing`). `nomnom send report.txt` is the same as a post with one file and no text.

For reading and writing interactively, run bare `nomnom`, press `m`, and open **Feed**:

| Key | Does |
| --- | --- |
| `j` / `k`, `g` / `G` | move; first / last |
| `enter` / `esc` | open the selected post / back |
| `n` | write a post. `enter` is a new line, `ctrl-d` publishes, `ctrl-t` attaches a file by path, `esc` cancels (the draft is kept for next time) |
| `e` | edit the post's text (its files stay) |
| `p` | pin / unpin |
| `d` | delete from every device (asks first) |
| `s` | save the post's files into the current directory (never overwrites) |
| `/` | search: words and `#tags`; `enter` keeps the filter, `esc` clears it |

The feed screen stays live: a post made in the browser or on another machine shows up within a second.

**It works offline.** Each device keeps its own copy of the feed in `~/.config/nomnom/cache.db` (SQLite, readable only by you; decrypted text, no file contents). `nomnom feed` and the feed screen open from that copy first, then catch up from where they left off. The copy is disposable: delete it and the next sync rebuilds it. Writing, editing and deleting need the relay.

If two devices edit the same post at once, the second is told the post changed and nothing is overwritten.

`receive` and `feed` are two views of the same channel. `receive` saves each newly arrived file into the current directory, once. `feed` shows everything and saves nothing until you ask.

### From a browser

[`nomnom-web/`](nomnom-web/README.md) is a browser client (Vite + React) that joins the same channel as the CLI with nothing but the channel password; its crypto is a byte-for-byte TypeScript port of `nomnom.py`. There the channel is a feed: write markdown notes with `#tags`, attach files, and edit, pin, search or delete posts from any device. Posts are cached in the browser, so the feed opens instantly and stays readable offline. It is deployed as a static Cloudflare Worker, and the relay Worker allowlists its origin for CORS.

<details>
<summary><b>First-time setup: deploy your relay</b></summary>

Creating a channel needs a relay — a small Cloudflare Worker you deploy once to your own account. It only ever sees ciphertext and opaque slot ids.

1. Deploy the Worker — see [`relay-worker/README.md`](relay-worker/README.md).
2. On the device that will own the relay, run `nomnom init`. If the relay isn't configured yet it prompts for the Worker URL, generates the HMAC secret, and prints the `wrangler` commands to push the secret and deploy — then it creates your channel.

Other devices don't need any of this — they just `join` with the channel password. To let another *owner* device create channels on the same relay, copy the token from `nomnom relay show --token` over to it.

</details>

<details>
<summary><b>Your channel</b></summary>

There's one channel, shared across your devices. Inspect it anytime:

```sh
nomnom channel   # print the relay it lives on + the device roster
```

There is no secret to print or copy: to add a device, run `nomnom join` on it and type the password. To leave on a device, `nomnom reset` wipes that device's local state; the channel itself is untouched, and you re-join later with the password. Re-pair a device by running `nomnom join` again (it replaces whatever channel that device had, and drops the cached copy of the old channel's posts).

</details>

<details>
<summary><b><a name="trust"></a>Devices and identities</b></summary>

Every post is encrypted with the channel key and signed by the sending device's own Ed25519 identity. Receivers check the signature against the identity that device published to the channel's roster, so a post cannot be forged in another device's name without that device's private key.

Each machine mints a long-term Ed25519 identity in `~/.config/nomnom/identity.json` on first run. A channel is your own devices, all of which hold the password, so a newly seen device is recorded silently; there is no trust prompt. You can still see who is there:

```sh
nomnom channel                       # the device roster
nomnom peers list                    # every identity this device has seen, with fingerprints
nomnom peers fingerprint alice-mac   # one fingerprint, to compare by eye
nomnom peers forget alice-mac        # drop a record
```

If a device you don't recognise shows up in the roster, someone else has the password: there is no way to evict them, so move to a new channel with a new password.

</details>

<details>
<summary><b>Crypto</b></summary>

**Password to keys.** The channel password is NFKC-normalised and stretched with scrypt (N=2^16, r=8, p=1), salted with `nomnom-channel-v1|` plus the relay's `host[:port]`, into a 32-byte root. HKDF-SHA256 splits the root into three independent values: a 16-byte **feed id** (the channel's public address on the relay), a 32-byte **auth key** (given to the relay when the channel is created; signs every request), and a 32-byte **feed key** (never leaves your devices; encrypts posts). The relay holds the feed id and the auth key and can derive neither the feed key nor the password from them.

**Feed transport.** Everything stored on the relay is encrypted with a ChaCha20-style keystream (HMAC-SHA256 as PRF) and authenticated with HMAC-SHA256 over (magic ‖ nonce ‖ ciphertext), under subkeys of the feed key.

A **post** is `len(header) ‖ JSON header ‖ text`, where the text is UTF-8 markdown and may be empty. The header carries the post's slot id and revision, the sender's member id and identity pubkey, posted and edited timestamps, the text's size and hash, and a list of **attachments**: for each file, the id of its blob on the relay, its name, size, SHA-256 and media type. Each attached file is uploaded as its own encrypted blob, so a post's text can be read without downloading its files. `nomnom send <file>` is a post with no text and one attachment.

The header ends with an Ed25519 signature over a transcript of all of the above plus the AEAD nonce. So a signed post cannot be moved to another slot, passed off as a different revision, have an attachment swapped, renamed, dropped or reordered, or be replayed against different ciphertext. A blob is not signed by itself: the receiver checks its size and hash against the signed list, and rejects a file that is not the one the post promised. Readers also check that the post they were handed is the slot and revision they asked for.

An **edit** is the same post sealed again with the revision one higher; the relay accepts it only if that is exactly one more than what it holds, so two devices editing at once cannot silently overwrite each other (the second is told to reload). Only the newest revision is kept.

**Sender authentication.** Each device has an Ed25519 keypair (`sig_priv` / `sig_pub`) generated on first run. Posts are signed by `sig_priv`; receivers verify against the `sig_pub` that device published to the roster.

**Worker auth.** Two layers:
- `POST /feeds` (create) is gated by the per-deployment HMAC secret. Only people with your relay HMAC can create channels on your Worker.
- `/feeds/:id/*` (member roster, posts, delete, close, and the browser client's WebSocket) is gated by a per-request HMAC under the channel's auth key.

**What guessing costs.** The feed id is public (it is in every request path and in the relay's logs), and it is a deterministic function of the password. So the password is only as strong as it is hard to guess: scrypt makes each guess cost about 64 MiB and a noticeable fraction of a second, and the relay answers a wrong guess exactly like a channel that does not exist (`401`) and blocks an address for 15 minutes after 10 failures in 10 minutes. Someone who can read the relay's storage or logs can skip the relay and guess offline at scrypt speed. None of this rescues a short or common password.

Posts are kept until deleted, up to the relay's storage limit for the channel (5 GB unless the relay's owner changed it; a full channel refuses new posts until some are deleted). Any device holding the password can edit, pin or delete any post for every device: the relay cannot tell devices apart, and the signature inside a post says which device wrote that revision, not who may change it. The relay sees when posts are created, edited, pinned and deleted, and how big they are; it does not see text, file names or contents. (The wire protocol calls a channel a "feed" — `/feeds/:id/*`.)

</details>

<details>
<summary><b>All send/receive commands</b></summary>

| Command | Effect |
| --- | --- |
| `nomnom init` | First-device setup: configure the relay if needed (prompts URL, generates the HMAC secret, prints the `wrangler` commands), then ask for a channel password and create your one permanent channel. `--password-stdin` for scripts. |
| `nomnom join [--relay URL]` | Add this device to your channel by typing its password; replaces any channel already on this device. `--password-stdin` for scripts. |
| `nomnom channel` | Print the relay the channel lives on and the device roster. |
| `nomnom send <path>` | Send a file to every other device on your channel. |
| `nomnom receive [--once]` | Watch your channel for incoming files. |
| `nomnom post [text...] [-a FILE]...` | Publish a note, files, or both as one post. Reads the text from stdin when none is given. |
| `nomnom feed [words...] [-n N] [--all] [--offline]` | Print the feed, newest first, pinned on top. Words filter it; `'#tag'` matches a tag. `--offline` skips the relay. |
| `nomnom relay show [--token]` | Print URL (secret redacted). `--token` prints the `host#secret` token, which lets another *owner* device run `nomnom init` against the same relay. |
| `nomnom relay test` | Round-trip: `/health`, then mint a throwaway channel, post + read 1 KB through it, and delete it. |
| `nomnom relay clear` | Delete `~/.config/nomnom/relay.json`. |
| `nomnom peers list / fingerprint / forget` | The device identities this device has seen. |

</details>

<details>
<summary><b>Reset all state</b></summary>

`nomnom reset` wipes `~/.config/nomnom/` after a y/N prompt — identity, pinned identities, the channel, its cached posts, and relay config in one shot. Refuses on a non-tty stdin so a piped invocation can't accidentally blow it away.

```sh
nomnom reset
# about to delete /Users/you/.config/nomnom and N entries
# (cache.db, feeds.json, identity.json, known_peers.json, relay.json).
# this wipes identity, pinned identities, the channel, its cached posts, and
# relay config. your channel itself is untouched: rejoin it with `nomnom join`
# and its password.
# proceed? [y/N]: y
```

After reset the next `nomnom init` (or `nomnom join`) regenerates a fresh identity; the other devices record it silently the next time they see it.

</details>

## Register extensions

The text/binary/name/secret lists live inside a marker block in `nomnom.py`. nomnom edits them itself:

```sh
nomnom register binary .lockb
nomnom register text .pyx .rmeta
nomnom register name MODULE.bazel
nomnom register secret '*.creds'
nomnom unregister text .pyx
```

Each edit alphabetizes + dedupes the block and prints the diff. Conflicting kinds (text vs binary) are refused.

## Requirements

Python 3.9+. macOS or Linux (Windows stock CPython lacks `curses`). Bundling works on any Python; the channel (`init` / `join`) additionally needs one built against OpenSSL 1.1+, which rules out macOS's `/usr/bin/python3`. The feed cache uses the standard library's `sqlite3`.

## Development

```sh
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest
```

Or with [uv](https://github.com/astral-sh/uv): `uv venv && uv pip install -r requirements-dev.txt && uv run pytest`.

CI runs on macOS and Linux against Python 3.9 – 3.13.

## License

MIT — see [LICENSE](./LICENSE).

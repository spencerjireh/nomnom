# nomnom

[![tests](https://github.com/spencerjireh/nomnom/actions/workflows/test.yml/badge.svg)](https://github.com/spencerjireh/nomnom/actions/workflows/test.yml)

A private feed of notes and files for your own devices. Write a note or drop a file on one device and it is on all of them, in the terminal and in the browser. Everything is encrypted on the device before it leaves; the server in the middle is a small relay you run yourself, and it only ever holds ciphertext.

nomnom also bundles a repository into one text file for an LLM. That is where it started, and it is [still here](#bundle-a-repo-for-an-llm).

![The feed in a browser](docs/feed.png)

## How it fits together

- **Your channel** is one shared space for all your devices. It is named and protected by a **channel password** you choose once.
- **A post** is a markdown note, up to 32 files, or both. Posts stay until you delete them. Any device can edit, pin or delete any post.
- **The relay** is a Cloudflare Worker in your own account. It stores encrypted posts and tells devices when something changed.
- **Two clients** read and write the same channel: this command-line tool, and a [web app](nomnom-web/README.md) you can install on a phone.

A new device needs only the password. There are no accounts, and nothing to copy between devices.

## Quick start

You need a relay first. Deploying one takes about five minutes: see [docs/operations.md](docs/operations.md).

**In a browser.** Open your web app (for the author, `nomnom.spencerjireh.com`), type the channel password, name the device. That is all. On a phone, use the browser's "Add to Home Screen" to install it; it then opens without a network and sends what you wrote once it is back online.

**In a terminal.**

```sh
curl -O https://raw.githubusercontent.com/spencerjireh/nomnom/main/nomnom.py
chmod +x nomnom.py && ln -s "$(pwd)/nomnom.py" ~/.local/bin/nomnom
```

```sh
nomnom init     # first device: sets up the relay and creates the channel
nomnom join     # every other device: asks for the channel password
```

`nomnom.py` is one file with no dependencies. It needs Python 3.9 or newer, built with OpenSSL (the Python from Homebrew, python.org or uv; not macOS's `/usr/bin/python3`, which cannot stretch the password). You can also install it as a package: `uv tool install git+https://github.com/spencerjireh/nomnom`.

**Choose the password with care.** It is the only thing protecting the channel, it must be at least 8 characters, and it cannot be changed or recovered. Four or five random words is a good shape. A different password is simply a different, empty channel.

## Using it from the terminal

Run `nomnom` with no arguments to open the feed full-screen. It stays live: a post made anywhere shows up within a second.

| Key | Does |
| --- | --- |
| `j` / `k`, `g` / `G` | move; first / last |
| `enter` / `esc` | open the selected post / back |
| `n` | write a post |
| `e` | edit the post's text (its files stay) |
| `p` | pin / unpin |
| `d` | delete from every device (asks first) |
| `s` | save the post's files into the current directory |
| `/` | search text, file names and authors |
| `c` | the channel: devices, rename, leave |
| `r` | reconnect |
| `b` | the repo bundler |
| `?` | all keys |

While writing: `ctrl-d` publishes, `esc` cancels (the draft is kept), `ctrl-t` attaches a file, `ctrl-e` opens `$EDITOR`.

Every action is also a command, for scripts and quick one-liners:

```sh
nomnom post "renew passport by friday"            # a note
nomnom post "march invoice" -a invoice.pdf        # a note with a file
git log --oneline -5 | nomnom post                # text from a pipe
nomnom feed                                       # newest 20, pinned on top
nomnom feed invoice march                         # every word must match
nomnom feed --watch --save-to ~/Downloads         # follow; save files as they arrive
nomnom edit 3fa9 "renew passport by thursday"     # ids come from `nomnom feed`
nomnom pin 3fa9
nomnom save 3fa9 ~/Desktop                        # download a post's files
nomnom delete 3fa9
nomnom export ~/nomnom-backup                     # everything, decrypted, as files
```

| Command | Does |
| --- | --- |
| `post [text] [-a FILE]...` | Publish a note, files, or both. Reads stdin when there is no text. |
| `feed [words] [-n N] [--all] [--offline] [--json] [--watch [--save-to DIR]]` | Print the feed. `--offline` skips the relay; `--json` is for scripts. |
| `edit ID [text]` | Replace a post's text. With no text, opens `$EDITOR`. |
| `pin ID` / `unpin ID` | Keep a post at the top, or stop. |
| `delete ID` | Delete a post and its files for every device. |
| `save ID [DIR]` | Download a post's files. Never overwrites. |
| `export DIR [--offline]` | Write every post as markdown, and every file, into a folder. Your backup. |
| `init` | First device: configure the relay, then create the channel. |
| `join [--relay URL]` | Add this device to the channel. |
| `channel [rename NAME \| remove DEVICE \| leave]` | Show the relay and devices, or change them. |
| `relay init \| test \| show \| clear` | Manage this device's relay configuration. |
| `peers list \| fingerprint \| forget` | The device identities this one has seen. |
| `reset` | Wipe nomnom's data on this device. The channel itself is untouched. |

`nomnom <command> --help` has the details. Exit codes: 0 success, 1 other error, 3 no channel on this device, 4 wrong password or the channel is gone, 5 throttled by the relay, 6 relay unreachable, 7 channel full.

**It works offline.** Each device keeps a copy of the feed (`~/.config/nomnom/cache.db`), so `nomnom feed` and the full-screen feed open at once and catch up from where they left off. Writing, editing and deleting from the terminal need the relay; the web app queues posts written offline.

**Limits.** 100 MB per file, 32 files per post, 5 GB per channel unless you change it on the relay.

## More

- [docs/security.md](docs/security.md): what is protected, from whom, and exactly how.
- [docs/architecture.md](docs/architecture.md): the pieces, how sync works, where things live in the repository.
- [docs/operations.md](docs/operations.md): deploying, releasing, logs, backups, starting over.
- [docs/troubleshooting.md](docs/troubleshooting.md): what each error means and what to do.
- [relay-worker/README.md](relay-worker/README.md): the relay's HTTP protocol and limits.
- [nomnom-web/README.md](nomnom-web/README.md): developing the web app.
- [CHANGELOG.md](CHANGELOG.md)

## Bundle a repo for an LLM

```sh
nomnom .
```

Opens a picker on the current directory. Pick files, press `Enter`, get `./<repo>-<timestamp>.txt`. Anything in `.gitignore`, junk directories (`.git`, `node_modules`, ...), binaries, symlinks and obvious secrets are left out before the picker loads. From the full-screen feed, `b` opens the same picker.

The output is a file tree followed by each file, in the shape [repomix](https://github.com/yamadashy/repomix) uses:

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
nomnom --all --stdout . | pbcopy    # everything, to the clipboard
nomnom --include 'src/**/*.py' .    # pre-check matches in the picker
```

<details>
<summary><b>Picker keys</b></summary>

| Key | Action |
| --- | --- |
| `↑`/`↓` `j`/`k`, `PgUp`/`PgDn`, `g`/`G` | move / page / jump |
| `Space` | toggle (a folder toggles everything in it) |
| `→`/`←` `l`/`h`, `E`/`C` | expand / collapse one or all |
| `/` | filter (`Esc` clears) |
| `a` `s` | toggle all visible / sort by name or size |
| `d` `t` `p` | cycle destination (file, clipboard, stdout, your channel) / file-tree section / preview pane |
| `v` | in a git repo: cycle bundle / `commit` / `pr` / `item` |
| `m` | more: Feed, Channel, Rebuild, Extensions |
| `Enter` / `q` | write / cancel |

</details>

<details>
<summary><b>Flags</b></summary>

| Flag | Effect |
| --- | --- |
| `--all` | Skip the picker, bundle every scanned file. |
| `--include GLOB` | Gitignore-style include (repeatable). With `--all`/`--stdout` it filters; otherwise it pre-checks the picker. |
| `--exclude GLOB` | Gitignore-style exclude, applied after `--include`. |
| `--stdout` | Write the bundle to stdout. No terminal needed. |
| `--include-secrets` | Do not skip secret files. |
| `--include-ignored` | Bundle gitignored files (generated code, for example). Junk directories and secrets are still skipped. |
| `--no-color` | Plain picker (or set `NO_COLOR=1`). |

Secret files skipped by default: `.env`, `.env.*`, `*.pem`, `*.key`, `*.pfx`, `*.p12`, `id_rsa*`, `id_dsa*`, `id_ecdsa*`, `id_ed25519*` (`.pub` files pass), `.netrc`, `.npmrc`, `.pypirc`, `secrets.{json,yaml,yml}`, `credentials`, `credentials.json`.

`.zip` is the one binary that is bundled: it is embedded base64-encoded, and `nomnom rebuild` restores it byte for byte.

</details>

### Git context

`commit`, `pr` and `item` bundle git and GitHub state into the same shape.

```sh
nomnom commit                  # status, diffs, recent commits
nomnom pr [--base develop]     # commits since base, full diff, existing PR body
nomnom item 123 [--diff]       # a PR, issue or workflow run, by number
nomnom item v1.2.3             # release notes and assets
nomnom item abc1234            # a commit: metadata, diff, comments
nomnom item discussion 7       # name the kind when a number is ambiguous
nomnom item run 123456 [--all-logs]
```

`pr` and `item` need [`gh`](https://cli.github.com). Every one of these accepts `--clipboard` or `--stdout`.

### Rebuild

The inverse of bundling: recreate the files from a bundle.

```sh
nomnom rebuild foo-20260503-101415.txt   # into ./foo/
pbpaste | nomnom rebuild                 # from stdin
nomnom rebuild bundle.txt --name scratch
```

It never overwrites, and it refuses paths that would escape the target folder.

### File-type lists

Which extensions count as text, binary or secret is a list inside nomnom, and nomnom edits it for you:

```sh
nomnom register binary .lockb
nomnom register text .pyx .rmeta
nomnom register secret '*.creds'
nomnom unregister text .pyx
```

## Development

```sh
uv sync                              # or: pip install -r requirements-dev.txt
uv run pytest                        # the CLI and TUI
uv run ruff check && uv run mypy
python tools/build_single.py         # regenerate nomnom.py from the package
```

The source is the `nomnom/` package. `nomnom.py` at the root is generated from it and committed, so the one-file install keeps working; CI fails if the two differ. The relay and the web app have their own READMEs and test suites. CI runs everything on macOS and Linux, Python 3.9 to 3.13.

macOS or Linux. Windows' stock Python has no `curses`, so the full-screen views do not run there.

## License

MIT. See [LICENSE](./LICENSE).

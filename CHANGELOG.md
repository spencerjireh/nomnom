# Changelog

What changed in each release, newest first. Releases are tagged `vX.Y.Z`; the relay reports its version at `/health` and the web app at the bottom of Settings.

## 2.0.0

nomnom becomes a feed first and a repo bundler second. The relay, the command-line tool and the web app were all reworked to be dependable for everyday use.

**This release cannot read a channel created by an earlier one.** Export anything you want to keep with the old version, deploy, then create the channel again with `nomnom init` and join from each device. Every device needs the new CLI or the new web app.

### Changed for everyone

- **Tags are gone.** `#word` is ordinary text. Search still finds it.
- **`send` and `receive` are gone.** Use `nomnom post -a FILE` and `nomnom feed --watch --save-to DIR`.
- **Files are limited to 100 MB each,** which is what the relay can actually accept on Cloudflare's free plan.

### Command line

- **Bare `nomnom` opens the feed.** The bundler's picker is `nomnom .`, or `b` from the feed.
- **Every feed action is a command:** `edit`, `pin`, `unpin`, `delete` and `save` take the short id that `nomnom feed` prints. `feed` gains `--json` and `--watch`.
- **`nomnom export DIR`** writes every post and file, decrypted, to a folder. This is the backup.
- **`nomnom channel rename | remove | leave`.** A rename reaches the other devices; leaving takes the device off the list.
- **The full-screen feed was rebuilt.** Typing owns its keys (`?` is a character again), the cursor moves while writing, `ctrl-e` opens `$EDITOR`, network and password work no longer freeze the screen, leaving the channel asks first, and a wide terminal shows devices, storage and connection state beside the feed.
- **Clearer failures:** retries with backoff, the relay's wait time is honoured, and distinct exit codes for no channel, wrong password, throttled, offline and channel full.
- **Safer files:** the config folder is private (0700), writes are locked, and a damaged config file is set aside and reported instead of silently replaced.
- **`--help` leads with the feed,** and there is `--version`.
- The source is now a package (`nomnom/`); the one-file `nomnom.py` is generated from it and still installs with `curl`. Python 3.8 is no longer supported.

### Web app

- **Redesigned as a plain notes app:** a sidebar with search, devices and storage beside the feed; a top bar on phones; light and dark.
- **Joining works on a phone.** The join form used to sit off screen on narrow displays.
- **Posts written offline are kept and sent later.** The composer never locks, a half-written note survives a reload, and a status line shows whether the device is up to date.
- **Installable, and opens with no network.**
- **Post actions are in a menu;** long posts fold; an image opens larger on a click.
- **Settings is a proper dialog:** rename this device, remove others, appearance, storage, leave, reset.
- **The relay secret is no longer stored in the browser.** It is asked for when creating a channel and then dropped.

### Relay

- **Requests are signed over their whole content** (method, path, query, time and body hash), and a signature in the URL is accepted only for the WebSocket.
- **Storage faults no longer strand or lose data:** an interrupted upload can be retried, deletes are queued until storage confirms, and a daily sweep removes anything no post accounts for.
- **Logs.** One structured line per fault, lockout, and channel created or deleted.
- **`/health` reports the version and storage layout.**
- **Throttling answers with how long to wait,** and counts wrong relay secrets too.
- Routes say `posts` where they said `slots`.

### Project

- **Releases deploy from a tag** (`.github/workflows/deploy.yml`), after the full test suite.
- **Docs were reorganised:** a short README, and `docs/` for security, architecture, operations and troubleshooting.
- CI adds linting and type checks for Python, browser tests on a phone viewport, and browser tests against a real local relay.

## 1.x

Earlier versions were a repo bundler with an encrypted file-transfer channel added on. They were not tagged; see the git history.

# Operations

Running your own nomnom: the first deploy, releasing a new version, watching it, backing up, and starting over.

There are two things to deploy, both Cloudflare Workers in your own account:

| | Folder | What it is | Default address |
| --- | --- | --- | --- |
| The relay | `relay-worker/` | Stores and forwards ciphertext | `relay.spencerjireh.com` |
| The web app | `nomnom-web/` | Static files | `nomnom.spencerjireh.com` |

The addresses are the author's. To use your own, change `routes` in both `wrangler.toml` files, `CORS_ORIGINS` in `relay-worker/wrangler.toml` (the web app's origin), the relay address in `nomnom-web/public/_headers` (`connect-src`), and build the web app with `VITE_RELAY_URL` set to your relay.

## First deploy

You need a Cloudflare account (the free plan is enough), Node.js 22.19 or newer, and nomnom installed.

**1. The relay.**

```sh
cd relay-worker
npm install
npx wrangler login
npx wrangler r2 bucket create nomnom-relay
```

Then, on the machine that will be your first device:

```sh
nomnom relay init
```

It asks for the relay's address, generates the relay secret, saves it in `~/.config/nomnom/relay.json`, and prints two commands. Run them in `relay-worker/`: the first stores the secret on the Worker, the second deploys.

```sh
nomnom relay test     # health, then a throwaway channel end to end
```

**2. The web app.**

```sh
cd nomnom-web
npm install
npm run build
npx wrangler deploy
```

**3. The channel.**

```sh
nomnom init           # asks for a channel password, twice
```

Every other device then runs `nomnom join`, or opens the web app, and types that password.

## Releasing a new version

Releases are deployed by GitHub Actions when a version tag is pushed.

**One-time setup.** Create a Cloudflare API token (dashboard, My Profile, API Tokens, the "Edit Cloudflare Workers" template; add R2 edit permission if the template lacks it) and save it as a repository secret named `CLOUDFLARE_API_TOKEN` (GitHub, Settings, Secrets and variables, Actions). If the token can see more than one account, also add `CLOUDFLARE_ACCOUNT_ID`.

**Each release.**

1. Set the version in `nomnom/version.py`, run `python tools/build_single.py`, add a section to `CHANGELOG.md`, and merge.
2. Tag that commit and push the tag:

   ```sh
   git tag v2.0.0
   git push origin v2.0.0
   ```

The workflow (`.github/workflows/deploy.yml`) checks that the tag matches the version in the code, runs the test suite on Linux (macOS runs on every pull request), deploys the relay, checks that `/health` reports the new version (Cloudflare may block the runner; then it only warns, so check by hand), then builds and deploys the web app. If any step fails, nothing after it runs.

The relay is deployed first because the web app may depend on a relay change, never the other way round.

**By hand,** if you need to: `npx wrangler deploy --var VERSION:v2.0.0` in `relay-worker/`, then `VITE_APP_VERSION=v2.0.0 npm run build && npx wrangler deploy` in `nomnom-web/`.

**After a release.** Open web apps notice the new version within an hour (or on their next launch) and show "A new version of nomnom is ready. Reload to update". Update the CLI on each machine by downloading `nomnom.py` again, or `uv tool upgrade nomnom`.

**If a release changes the protocol** (the changelog says so), deploy and update every device together. An out-of-date client fails with a clear error instead of doing something wrong; it cannot damage the channel.

## Is it up?

```sh
curl https://relay.spencerjireh.com/health
# {"ok":true,"version":"v2.0.0","schema":3}
```

`version` is the tag that was deployed. `schema` is the storage layout. The web app shows its own version at the bottom of Settings.

## Logs

The relay writes one JSON line per event worth knowing about. Read them live with `npx wrangler tail` in `relay-worker/`, or later in the Cloudflare dashboard (Workers, nomnom-relay, Logs).

| Event | Means |
| --- | --- |
| `auth-fail`, `auth-blocked` | A wrong password or signature; an address that is now locked out |
| `feed-created`, `feed-deleted` | A channel was created or deleted |
| `post-index-failed`, `gc-deferred`, `purge-deferred`, `sweep-failed` | Storage had a problem; the relay retries by itself or the client's retry fixes it |
| `feed-unavailable`, `feed-schema-newer` | A channel could not be opened, or its data is newer than this relay (see below) |
| `misconfigured` | The Worker is missing a secret or binding: check `wrangler.toml` and `wrangler secret list` |
| `sweep-found` | The daily cleanup found and removed stray objects |
| `unhandled` | A bug. The line has the route and the error |

Lines carry the first six characters of the channel id, never a key, a body or a full address. A steady trickle of `auth-fail` from addresses that are not yours means someone is guessing; a strong password is the defence.

## Backups

The relay holds the only complete copy of your channel, and it is ciphertext that is useless without the password. Keep your own copy:

```sh
nomnom export ~/nomnom-backup
```

This writes every post as a markdown file under `posts/` and every file under `attachments/<post id>/`, all decrypted. Run it again into the same folder to bring it up to date. Treat the folder like any private document folder.

Nothing restores an export back into a channel. It is a readable archive, not a snapshot.

## Storage

A channel may hold 5 GiB of ciphertext (`FEED_QUOTA_BYTES` in `relay-worker/wrangler.toml`). Past that, new posts are refused until something is deleted. The web app's sidebar and Settings show how full it is; so does the side panel of the full-screen feed in a wide terminal.

Cloudflare's free plan allows 10 GB in R2 and 100 MB per upload. Posts never expire. Do not add a lifecycle rule to the bucket: it would delete files out from under posts that still point at them.

## Starting a new channel

Do this if the password may have leaked, or to start clean.

1. `nomnom export DIR` on a device that is up to date, if you want to keep anything.
2. On each device: `nomnom channel leave`, or "Leave channel" in the web app's Settings.
3. `nomnom init` on the device that has the relay secret, with a **new** password.
4. Join from the other devices with the new password.

The old channel's ciphertext stays in R2. There is no command to delete a whole channel yet; to remove it, delete the objects under `feeds/<old channel id>/` in the Cloudflare dashboard (R2, the bucket), or empty the bucket if this was its only channel. The id is the `feed_id` in `~/.config/nomnom/feeds.json`; note it before you leave.

## Changing the relay secret

```sh
nomnom relay clear
nomnom relay init     # then run the two commands it prints
```

Existing channels keep working: they are signed with the channel's own key, not the relay secret. Only creating a channel needs the new one.

## When the storage layout changes

A relay release that changes `schema` does not read channels created by an older one. Such a channel answers as if it did not exist, and its storage is wiped when a channel with the same password is created again. So: export first, deploy, run `nomnom init` again, re-join the other devices. The changelog marks these releases.

If the relay is ever rolled back to a version older than its data, it refuses every request with `503 relay-outdated` instead of guessing at a newer layout.

## Local development

```sh
cd relay-worker && cp .dev.vars.example .dev.vars && npx wrangler dev   # http://localhost:8787
cd nomnom-web && VITE_RELAY_URL=http://localhost:8787 npm run dev        # http://localhost:5173
```

Point a CLI at the local relay with `nomnom init --allow-private` and `nomnom join --relay http://localhost:8787 --allow-private`, using a throwaway config folder (`XDG_CONFIG_HOME=/tmp/nomnom-dev`) so your real channel is untouched.

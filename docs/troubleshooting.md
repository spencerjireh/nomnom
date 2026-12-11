# Troubleshooting

Find the message you are seeing. Each entry says what it means and what to do.

## Joining

**"No channel for that password"** (web) or **"the relay has no channel for that password"** (CLI, exit code 4)

The relay has no channel that this password leads to. It gives the same answer for a wrong password and for a channel that was never created, on purpose.

- Check the password: it is case-sensitive, and spaces count.
- Check the relay. The same password on a different relay is a different channel. The CLI uses the relay in `~/.config/nomnom/relay.json` if there is one, else the built-in default; pass `--relay URL` to say which.
- If the channel has not been created yet, run `nomnom init` on the device that set up the relay.
- If this device was working until now, the channel was deleted or the relay's storage was reset; see "The relay no longer has this channel" below.
- After a release that changed the storage layout, the channel has to be created again. See [operations.md](operations.md#when-the-storage-layout-changes).

Each wrong try counts against your network's address. Ten in ten minutes locks it out for fifteen.

**"Too many failed attempts"** (web; the status line says "Paused by the relay") or **"the relay is throttling this network"** (CLI, exit code 5)

The relay has locked out your address after too many wrong tries. Everything from that network is refused until the time in the message has passed, the right password included. Wait; do not retry in a loop, because retries while locked out are simply refused.

If you did not make those attempts, someone else on your network (or sharing its address) did.

**"this Python has no hashlib.scrypt"**

macOS's built-in `/usr/bin/python3` is built without the function that stretches the password. Run nomnom with another Python: `uv run nomnom.py join`, or one from Homebrew or python.org.

**Joining takes several seconds**

That is the password being stretched, once per device, and it is deliberate: it is what makes guessing expensive. A phone takes longer than a laptop.

## Reading and writing

**"Could not reach the relay"** (CLI exit code 6; the web app's status line says "Offline" or "Reconnecting…")

No network, or the relay is down. The feed you last synced is still readable.

- In the web app, anything you post is kept and sent by itself when the connection returns. The card says "Waiting to send".
- In the terminal, posting, editing and deleting need the relay; try again. `nomnom feed --offline` reads without it.
- To check the relay itself: `curl https://<your relay>/health`.

**"The relay no longer has this channel"** (web)

This device has keys for a channel the relay does not know: it was deleted, or the relay's storage was reset by an upgrade. Leave the channel on this device (`nomnom channel leave`, or Settings in the web app), then join again, or create it again with `nomnom init`.

**"the channel is full"** (CLI exit code 7)

The channel has reached the relay's storage limit, 5 GB by default. Delete posts with large files, or raise `FEED_QUOTA_BYTES` on the relay and redeploy.

**"that is too large for the relay"**

A single file may be at most 100 MB. That is Cloudflare's limit on uploads to a Worker on the free plan.

**"this post was changed on another device"**

Two devices edited the same post at about the same time. The other edit won; nothing was overwritten. Look at the new version, then edit again.

**"your system clock is off by more than 5 minutes"** (web) or **"clock skew"** (CLI)

Requests are time-stamped, and the relay refuses ones that are too old or too new. Set the device's clock to automatic.

**A post says "Not posted"** (web app)

The relay refused it; the card says why. "Try again" sends it once more, "Discard" throws it away. Other posts are not held up by it.

**A file will not open, or "this file is no longer on the relay"**

The post was deleted on another device while this one was offline, or the download failed its check against what the author signed. Sync (`r` in the terminal, reload in the browser). If the post is still there and the file still fails, the stored copy is damaged: delete the post and post the file again.

## The web app

**It does not open offline**

It can only do that after it has been opened once with a network, in a browser that supports service workers, outside a private window. Open it online once, then try again.

**It is still the old version after a release**

An open app checks for a new version about once an hour and when it is reopened, then shows "A new version of nomnom is ready. Reload to update". Closing every tab of it and opening it again also works. Settings shows the version at the bottom.

**A post I wrote offline never went out**

Open the app with a connection: unsent posts are sent when it starts. They live in the browser's storage, so clearing site data, "Reset this device", or leaving the channel removes them. A private window forgets them when it closes.

**"Something went wrong" instead of the app**

A bug. Reload; your posts are on the relay and nothing local is needed. If it comes back every time, "Reset this device" (or clearing the site's data) and joining again will clear whatever state triggers it. Please report what you were doing.

## The terminal

**`nomnom` opens the feed, and I wanted the bundler**

`nomnom .` opens the file picker directly. From the feed, `b` does the same.

**The side panel with devices and storage is missing**

It appears when the terminal is at least 96 columns wide. `c` opens the device list at any width.

**"no channel yet"** (exit code 3)

Run `nomnom join` (or `nomnom init` on the first device).

## Starting over on one device

`nomnom reset` in the terminal, or "Reset this device" in the web app's Settings, wipes everything nomnom keeps on that device: its identity, the channel keys, the cached posts. The channel and the other devices are untouched. Join again with the password.

## Still stuck

Check the relay's logs (`npx wrangler tail` in `relay-worker/`; see [operations.md](operations.md#logs)) while reproducing the problem. An `unhandled` line there is a relay bug and names the route and error.

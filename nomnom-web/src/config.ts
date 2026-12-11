// The relay this build talks to, so joining asks only for the channel
// password. Production is relay.spencerjireh.com (see relay-worker/wrangler.toml
// and the connect-src in public/_headers). For local work, put
// VITE_RELAY_URL=http://localhost:8787 in .env.development.local.
/** The release this build was made from (the deploy workflow sets it to the
 * tag); "dev" for anything built by hand. Shown in Settings. */
export const APP_VERSION: string = import.meta.env.VITE_APP_VERSION || "dev";

export const DEFAULT_RELAY_URL: string =
  import.meta.env.VITE_RELAY_URL || "https://relay.spencerjireh.com";

// WebSocket reconnect backoff: starts at MIN after a drop, doubles per
// consecutive failure up to MAX, resets once a socket opens. Each reconnect
// re-signs the URL (fresh auth, current seq cursor).
export const WS_RECONNECT_MIN_MS = 1_000;
export const WS_RECONNECT_MAX_MS = 30_000;

// Client-side keepalive. The relay answers "ping" with "pong" at the edge
// without waking the feed's Durable Object; this only keeps idle proxies from
// dropping the socket.
export const WS_PING_INTERVAL_MS = 30_000;

// How long to stay quiet after the relay answers 429. It throttles an address
// that keeps failing channel lookups, and every retry made while blocked is
// wasted, so wait well past the normal reconnect backoff.
export const RELAY_THROTTLED_WAIT_MS = 60_000;

// 100 MB practical cap (free-tier edge limit; Worker accepts up to 256 MiB).
export const MAX_PAYLOAD_BYTES = 100 * 1024 * 1024;

// nomnom has exactly one "channel": a single feed shared across a user's own
// devices, stored under this fixed local name. The relay keeps a channel and
// its posts until they are deleted. There is no client-side TTL.
export const CHANNEL_NAME = "channel";

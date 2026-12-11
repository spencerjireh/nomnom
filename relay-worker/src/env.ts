// The Worker's bindings and configuration (wrangler.toml).

import type { Feed } from "./feed";
import type { AuthLimiter, LimiterPolicy } from "./limiter";

export interface Env {
  BUCKET: R2Bucket;
  FEED: DurableObjectNamespace<Feed>;
  AUTH_LIMITER: DurableObjectNamespace<AuthLimiter>;
  // Secret: gates channel creation. `wrangler secret put NOMNOM_HMAC_SECRET`.
  NOMNOM_HMAC_SECRET: string;
  // Comma-separated browser origins allowed to call the relay.
  CORS_ORIGINS?: string;
  // Failed-auth throttle; strings, defaults in `limiterPolicy`.
  AUTH_FAIL_LIMIT?: string;
  AUTH_FAIL_WINDOW_SEC?: string;
  AUTH_BLOCK_SEC?: string;
  // Read by the Feed object; listed here so every binding is typed in one place.
  FEED_QUOTA_BYTES?: string;
  // The release this deploy was built from; reported by /health.
  VERSION?: string;
}

function positiveInt(raw: string | undefined, fallback: number): number {
  const n = Number.parseInt(raw ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

export function limiterPolicy(env: Env): LimiterPolicy {
  return {
    limit: positiveInt(env.AUTH_FAIL_LIMIT, 10),
    windowSec: positiveInt(env.AUTH_FAIL_WINDOW_SEC, 600),
    blockSec: positiveInt(env.AUTH_BLOCK_SEC, 900),
  };
}

export function corsOrigins(env: Env): Set<string> {
  return new Set(
    (env.CORS_ORIGINS ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s !== ""),
  );
}

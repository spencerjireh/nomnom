// Per-client throttle for failed feed authentication.
//
// The feed id is derived from the channel password, so every request to an
// unknown feed (or with a wrong MAC) is a password guess. One object per
// client address counts those failures; past the limit the address is blocked
// for a while, and the Worker answers 429 to everything it has not already
// proven it may access, including a guess that happens to be right, so a
// blocked client learns nothing.
//
// State lives in storage (an evicted object must not forget a block) and an
// alarm deletes it once it can no longer matter, so addresses are not kept.

import { DurableObject } from "cloudflare:workers";

export interface LimiterPolicy {
  limit: number; // failures allowed per window
  windowSec: number;
  blockSec: number;
}

export interface LimiterVerdict {
  blocked: boolean;
  retryAfter: number; // seconds; 0 when not blocked
}

interface State {
  count: number;
  windowStart: number;
  blockedUntil: number;
}

const KEY = "s";

export class AuthLimiter extends DurableObject {
  // Record one authentication outcome and say whether this client is blocked.
  // A success never clears the count: it may be for a different feed than the
  // one being guessed at.
  async hit(ok: boolean, policy: LimiterPolicy): Promise<LimiterVerdict> {
    const now = Math.floor(Date.now() / 1000);
    const s = (await this.ctx.storage.get<State>(KEY)) ?? {
      count: 0,
      windowStart: now,
      blockedUntil: 0,
    };
    if (s.blockedUntil > now) {
      return { blocked: true, retryAfter: s.blockedUntil - now };
    }
    if (ok) return { blocked: false, retryAfter: 0 };

    if (now - s.windowStart >= policy.windowSec) {
      s.count = 0;
      s.windowStart = now;
    }
    s.count += 1;
    let verdict: LimiterVerdict = { blocked: false, retryAfter: 0 };
    if (s.count > policy.limit) {
      s.count = 0;
      s.windowStart = now;
      s.blockedUntil = now + policy.blockSec;
      verdict = { blocked: true, retryAfter: policy.blockSec };
    }
    await this.ctx.storage.put(KEY, s);
    const expiry = Math.max(s.windowStart + policy.windowSec, s.blockedUntil);
    await this.ctx.storage.setAlarm((expiry + 1) * 1000);
    return verdict;
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
  }
}

// Failed-auth throttle: one small Durable Object per client address.
//
// A feed's id and auth key are both derived from the channel password, so a
// request to an unknown feed or with a wrong MAC is a password guess. Each
// address may make `limit` failures per `windowSec`; one more blocks it for
// `blockSec`. While blocked, every feed request from that address gets 429,
// including one that would have succeeded, so a blocked client cannot learn
// that a guess was right.
//
// The object stores one record and deletes itself (alarm) once the window and
// any block have passed, so idle addresses cost nothing.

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
const OPEN: LimiterVerdict = { blocked: false, retryAfter: 0 };

export class AuthLimiter extends DurableObject {
  // Is this address blocked right now? Reads only.
  async check(): Promise<LimiterVerdict> {
    const s = await this.ctx.storage.get<State>(KEY);
    const now = Math.floor(Date.now() / 1000);
    if (s !== undefined && s.blockedUntil > now) {
      return { blocked: true, retryAfter: s.blockedUntil - now };
    }
    return OPEN;
  }

  // Record one failed attempt. Returns blocked when this failure crossed the
  // limit (or the address was already blocked).
  async fail(policy: LimiterPolicy): Promise<LimiterVerdict> {
    const now = Math.floor(Date.now() / 1000);
    const s = (await this.ctx.storage.get<State>(KEY)) ?? {
      count: 0,
      windowStart: now,
      blockedUntil: 0,
    };
    if (s.blockedUntil > now) {
      return { blocked: true, retryAfter: s.blockedUntil - now };
    }
    if (now - s.windowStart >= policy.windowSec) {
      s.count = 0;
      s.windowStart = now;
    }
    s.count += 1;
    let verdict = OPEN;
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

// Relay error mapping. Mirrors nomnom.py's handling: GET 404 on a post means
// "not on the relay" (returned as null, not thrown); 409/413/401 are hard errors.

export class RelayError extends Error {
  constructor(
    readonly status: number,
    readonly reason: string,
  ) {
    super(`relay ${status}: ${reason}`);
    this.name = "RelayError";
  }
}

/** The relay does not know this channel (or these keys). Retrying cannot help
 * and each try counts against this network's address, so loops stop on it. */
export function isAuthFailure(e: unknown): boolean {
  return e instanceof RelayError && e.status === 401 && e.reason === "unauthorized";
}

/** The relay is throttling this network's address. Loops wait, then retry. */
export function isThrottled(e: unknown): boolean {
  return e instanceof RelayError && e.status === 429;
}

/** A friendlier message for the few statuses a user can actually act on. */
export function friendlyRelayMessage(e: unknown): string {
  if (!(e instanceof RelayError)) return e instanceof Error ? e.message : String(e);
  switch (e.status) {
    case 401:
      if (e.reason === "clock-skew") {
        return "relay rejected the request: your system clock is off by more than 5 minutes.";
      }
      // One answer for a wrong password and for a channel that does not exist:
      // the relay does not say which.
      if (e.reason === "unauthorized") {
        return "no channel for that password on this relay. check the password, or create the channel first.";
      }
      return "relay rejected the request (wrong relay secret?).";
    case 429:
      return "too many failed attempts from this network. wait about 15 minutes and try again.";
    case 409:
      // The relay's `error` reason is the stable vocabulary; status is the fallback.
      if (e.reason === "feed-full") return "the channel is full (64 devices).";
      if (e.reason === "feed-exists") {
        return "a channel with this password already exists. join it instead.";
      }
      if (e.reason === "rev-conflict") {
        return "this post was changed on another device, so your edit was not saved. check the new version and try again.";
      }
      return "a post with that id already exists on the relay. retry.";
    case 413:
      return "that is too large for the relay (100 MB at most).";
    case 502:
    case 503:
      return "the relay is having trouble. try again in a moment.";
    case 507:
      return "the channel is full: the relay's storage limit for it is reached. delete some posts to make room.";
    default:
      return e.message;
  }
}

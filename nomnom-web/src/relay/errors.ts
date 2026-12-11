// Relay error mapping. Mirrors nomnom.py's handling: GET 404 on a post means
// "not on the relay" (returned as null, not thrown); 409/413/401 are hard errors.

export class RelayError extends Error {
  constructor(
    readonly status: number,
    readonly reason: string,
    /** Seconds the relay asked us to wait (429 only). */
    readonly retryAfter?: number,
  ) {
    super(`relay ${status}: ${reason}`);
    this.name = "RelayError";
  }
}

/** Build the error for a failed response. The relay answers with JSON
 * `{error, retry_after?}`; anything else is used as the reason verbatim. */
export async function relayError(res: Response, fallback: string): Promise<RelayError> {
  let text = "";
  try {
    text = (await res.text()).trim();
  } catch {
    // no body
  }
  if (text.startsWith("{")) {
    try {
      const obj = JSON.parse(text) as { error?: unknown; retry_after?: unknown };
      if (typeof obj.error === "string") {
        const wait = typeof obj.retry_after === "number" && obj.retry_after > 0 ? obj.retry_after : undefined;
        return new RelayError(res.status, obj.error, wait);
      }
    } catch {
      // fall through to the raw text
    }
  }
  return new RelayError(res.status, text || fallback);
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

/** Worth trying again unchanged: the network dropped, the relay is having a
 * bad moment, or it is throttling us. Everything else needs the user. */
export function isTransient(e: unknown): boolean {
  if (e instanceof RelayError) return e.status === 429 || (e.status >= 500 && e.status !== 507);
  // fetch and WebSocket report a lost connection as a TypeError.
  return e instanceof TypeError;
}

/** "about 15 minutes", "about a minute". */
function waitText(seconds: number | undefined): string {
  const minutes = Math.ceil((seconds ?? 900) / 60);
  return minutes <= 1 ? "about a minute" : `about ${minutes} minutes`;
}

/** A message for the person at the screen. */
export function friendlyRelayMessage(e: unknown): string {
  if (e instanceof TypeError) return "Could not reach the relay. Check your connection.";
  if (!(e instanceof RelayError)) return e instanceof Error ? e.message : String(e);
  switch (e.status) {
    case 401:
      if (e.reason === "clock-skew") {
        return "The relay rejected the request: this device's clock is off by more than 5 minutes.";
      }
      // One answer for a wrong password and for a channel that does not exist:
      // the relay does not say which.
      if (e.reason === "unauthorized") {
        return "No channel for that password. Check the password, or create the channel first.";
      }
      return "The relay rejected the request. Check the relay secret.";
    case 429:
      return `Too many failed attempts from this network. Wait ${waitText(e.retryAfter)} and try again.`;
    case 409:
      // The relay's `error` reason is the stable vocabulary; status is the fallback.
      if (e.reason === "feed-full") return "The channel is full (64 devices).";
      if (e.reason === "feed-exists") {
        return "A channel with this password already exists. Join it instead.";
      }
      if (e.reason === "rev-conflict") {
        return "This post was changed on another device, so your edit was not saved. Check the new version and try again.";
      }
      return "A post with that id already exists on the relay. Try again.";
    case 413:
      return "That is too large for the relay (100 MB at most).";
    case 502:
    case 503:
      return "The relay is having trouble. Try again in a moment.";
    case 507:
      return "The channel is full: the relay's storage limit for it is reached. Delete some posts to make room.";
    default:
      return e.message;
  }
}

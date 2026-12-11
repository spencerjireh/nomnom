import { useState } from "react";
import { useStore } from "../state/store";
import { joinChannel } from "../state/actions";
import { friendlyRelayMessage } from "../relay/errors";
import { CHANNEL_MIN_PASSWORD } from "../crypto/constants";
import { DEFAULT_RELAY_URL } from "../config";
import { guessDeviceName } from "../util/device";
import { CreateChannelDialog } from "./CreateChannelDialog";

/** True once a password is long enough to be a channel password. Counted the
 * way the key derivation counts it (NFKC, by code point). */
export function longEnough(password: string): boolean {
  return [...password.normalize("NFKC")].length >= CHANNEL_MIN_PASSWORD;
}

/** What a device with no channel sees. Joining takes the channel password and
 * a name for this device, nothing else. Creating a channel is a separate,
 * one-time step behind a link. */
export function JoinScreen() {
  const identity = useStore((s) => s.identity);
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [name, setName] = useState(() =>
    identity && identity.name !== "web-guest" ? identity.name : guessDeviceName(),
  );
  const [relayUrl, setRelayUrl] = useState("");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  const ready = !working && longEnough(password) && name.trim() !== "";

  async function join() {
    if (!ready) return;
    setError(null);
    setWorking(true);
    try {
      // Named first, so the card this device puts on the roster carries it.
      useStore.getState().setName(name.trim());
      await joinChannel(password, relayUrl);
    } catch (e) {
      setError(friendlyRelayMessage(e));
      setWorking(false);
    }
  }

  return (
    <main className="join">
      <div className="join-card">
        <div>
          <h1>Open your channel</h1>
          <p className="muted">Enter your channel password. That is all this device needs.</p>
        </div>

        <form
          className="join-form"
          onSubmit={(e) => {
            e.preventDefault();
            void join();
          }}
        >
          <div className="field">
            <label htmlFor="join-password">Channel password</label>
            <div className="input-row">
              <input
                id="join-password"
                className="input"
                type={show ? "text" : "password"}
                autoComplete="current-password"
                autoCapitalize="off"
                spellCheck={false}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={working}
              />
              <button
                type="button"
                className="btn"
                aria-pressed={show}
                onClick={() => setShow((s) => !s)}
              >
                {show ? "Hide" : "Show"}
              </button>
            </div>
          </div>

          <div className="field">
            <label htmlFor="join-name">Name for this device</label>
            <input
              id="join-name"
              className="input"
              value={name}
              maxLength={64}
              onChange={(e) => setName(e.target.value)}
              disabled={working}
            />
          </div>

          {import.meta.env.DEV && (
            <div className="field">
              <label htmlFor="join-relay">Relay (development only)</label>
              <input
                id="join-relay"
                className="input"
                placeholder={DEFAULT_RELAY_URL}
                autoCapitalize="off"
                spellCheck={false}
                value={relayUrl}
                onChange={(e) => setRelayUrl(e.target.value)}
                disabled={working}
              />
            </div>
          )}

          {working && (
            <div role="status">
              <div className="meter busy">
                <div />
              </div>
              <p className="small muted">
                Stretching your password. This takes a few seconds on purpose: it is what makes
                guessing slow.
              </p>
            </div>
          )}

          {error && (
            <p className="notice error" role="alert">
              {error}
            </p>
          )}

          <button type="submit" className="btn primary" disabled={!ready}>
            {working ? "Opening…" : "Open"}
          </button>
        </form>

        <p className="join-foot small muted">
          No channel yet?{" "}
          <button type="button" className="link" onClick={() => setCreating(true)} disabled={working}>
            Create one
          </button>
        </p>
      </div>

      {creating && <CreateChannelDialog deviceName={name} onClose={() => setCreating(false)} />}
    </main>
  );
}

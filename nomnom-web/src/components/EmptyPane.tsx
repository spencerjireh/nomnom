import { useState } from "react";
import { useStore, useSending } from "../state/store";
import { openChannel, joinChannel, defaultJoinRelayUrl } from "../state/actions";
import { friendlyRelayMessage } from "../relay/errors";
import { CHANNEL_MIN_PASSWORD } from "../crypto/constants";

/** Bootstrap pane shown when this device has no channel yet. Joining takes the
 * channel password and nothing else. Creating a channel (once, by whoever owns
 * the relay) takes a password typed twice plus the relay secret from settings. */
export function EmptyPane({ onNeedRelay }: { onNeedRelay: () => void }) {
  const relay = useStore((s) => s.relay);
  const sending = useSending();

  const [password, setPassword] = useState("");
  const [relayUrl, setRelayUrl] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [working, setWorking] = useState<null | "open" | "join">(null);
  const [error, setError] = useState<string | null>(null);

  const blocked = sending || working !== null;
  const longEnough = (p: string) => [...p.normalize("NFKC")].length >= CHANNEL_MIN_PASSWORD;
  const mismatch = confirm.length > 0 && confirm !== newPassword;

  async function run(kind: "open" | "join", fn: () => Promise<unknown>) {
    setError(null);
    setWorking(kind);
    try {
      await fn();
    } catch (e) {
      setError(friendlyRelayMessage(e));
    } finally {
      setWorking(null);
    }
  }

  return (
    <div className="empty-pane">
      <header className="empty-head">
        <h1 className="empty-title">open your channel</h1>
        <p className="empty-sub dim">
          enter your channel password. that is all this device needs.
        </p>
      </header>

      <form
        className="empty-form"
        onSubmit={(e) => {
          e.preventDefault();
          if (!blocked && longEnough(password)) {
            void run("join", () => joinChannel(password, relayUrl));
          }
        }}
      >
        <label className="field-label" htmlFor="join-password">
          channel password
        </label>
        <input
          id="join-password"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          disabled={blocked}
        />
        <button type="submit" className="btn primary" disabled={blocked || !longEnough(password)}>
          {working === "join" ? "opening…" : "open"}
        </button>
        <details className="empty-advanced">
          <summary className="dim small">advanced</summary>
          <label className="field-label" htmlFor="join-relay">
            relay
          </label>
          <input
            id="join-relay"
            placeholder={defaultJoinRelayUrl()}
            value={relayUrl}
            onChange={(e) => setRelayUrl(e.target.value)}
            disabled={blocked}
            autoCapitalize="off"
            spellCheck={false}
          />
        </details>
      </form>

      <form
        className="empty-form"
        onSubmit={(e) => {
          e.preventDefault();
          if (!blocked && relay && longEnough(newPassword) && confirm === newPassword) {
            void run("open", () => openChannel(newPassword));
          }
        }}
      >
        <span className="field-label">no channel yet?</span>
        {relay ? (
          <>
            <p className="dim small">
              choose a password of at least {CHANNEL_MIN_PASSWORD} characters. it cannot be
              changed or recovered later, and anyone who guesses it can read the channel, so
              make it long.
            </p>
            <label className="field-label" htmlFor="new-password">
              new channel password
            </label>
            <input
              id="new-password"
              type="password"
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              disabled={blocked}
            />
            <label className="field-label" htmlFor="new-password-confirm">
              again, to confirm
            </label>
            <input
              id="new-password-confirm"
              type="password"
              autoComplete="new-password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              disabled={blocked}
            />
            {mismatch && <p className="err small">the two passwords do not match.</p>}
            <button
              type="submit"
              className="btn"
              disabled={blocked || !longEnough(newPassword) || confirm !== newPassword}
            >
              {working === "open" ? "creating…" : "create a channel (you host)"}
            </button>
          </>
        ) : (
          <p className="dim small">
            creating a channel needs a relay.{" "}
            <button type="button" className="linklike" onClick={onNeedRelay}>
              set one up →
            </button>
          </p>
        )}
      </form>

      {error && (
        <p className="err" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

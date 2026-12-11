import { useState } from "react";
import { createChannel } from "../state/actions";
import { useStore } from "../state/store";
import { friendlyRelayMessage } from "../relay/errors";
import { CHANNEL_MIN_PASSWORD } from "../crypto/constants";
import { DEFAULT_RELAY_URL } from "../config";
import { Dialog } from "./Dialog";
import { longEnough } from "./JoinScreen";

/** Create a channel: done once, by whoever runs the relay. It takes the
 * relay's secret (used for this one request and not kept) and a new password
 * typed twice. Every other device then only needs the password. */
export function CreateChannelDialog({
  deviceName,
  onClose,
}: {
  /** The name typed on the join screen: what this device is called on the
   * new channel. */
  deviceName: string;
  onClose: () => void;
}) {
  const [url, setUrl] = useState(DEFAULT_RELAY_URL);
  const [secret, setSecret] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const mismatch = confirm.length > 0 && confirm !== password;
  const ready =
    !working && secret.trim() !== "" && longEnough(password) && confirm === password;

  async function create() {
    if (!ready) return;
    setError(null);
    setWorking(true);
    try {
      if (deviceName.trim() !== "") useStore.getState().setName(deviceName.trim());
      await createChannel({ url, secret }, password);
      // The app switches to the feed; this dialog unmounts with the join screen.
    } catch (e) {
      setError(friendlyRelayMessage(e));
      setWorking(false);
    }
  }

  return (
    <Dialog title="Create a channel" onClose={onClose}>
      <form
        className="dialog-section"
        onSubmit={(e) => {
          e.preventDefault();
          void create();
        }}
      >
        <p className="muted">
          You do this once, on the relay you run. Your other devices then join with the
          password alone.
        </p>

        <div className="field">
          <label htmlFor="create-relay">Relay address</label>
          <input
            id="create-relay"
            className="input"
            autoCapitalize="off"
            spellCheck={false}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            disabled={working}
          />
        </div>

        <div className="field">
          <label htmlFor="create-secret">Relay secret</label>
          <input
            id="create-secret"
            className="input"
            type="password"
            autoComplete="off"
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
            disabled={working}
          />
          <p className="small muted">
            The secret you set when deploying the relay. It is used to create the channel and is
            not saved in this browser.
          </p>
        </div>

        <div className="field">
          <label htmlFor="create-password">New channel password</label>
          <input
            id="create-password"
            className="input"
            type="password"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            disabled={working}
          />
          <p className="small muted">
            At least {CHANNEL_MIN_PASSWORD} characters. It cannot be changed or recovered, and
            anyone who guesses it can read the channel, so make it long.
          </p>
        </div>

        <div className="field">
          <label htmlFor="create-confirm">Password again</label>
          <input
            id="create-confirm"
            className="input"
            type="password"
            autoComplete="new-password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            disabled={working}
          />
          {mismatch && <p className="small error">The two passwords do not match.</p>}
        </div>

        {error && (
          <p className="notice error" role="alert">
            {error}
          </p>
        )}

        <button type="submit" className="btn primary" disabled={!ready}>
          {working ? "Creating…" : "Create channel"}
        </button>
      </form>
    </Dialog>
  );
}

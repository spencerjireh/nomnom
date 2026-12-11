import { APP_VERSION } from "../config";
import { useState } from "react";
import { useStore } from "../state/store";
import { leaveChannel, removeDevice, renameDevice, resetDevice } from "../state/actions";
import { friendlyRelayMessage } from "../relay/errors";
import { useStorageUsage } from "../hooks";
import { Dialog } from "./Dialog";
import { Fingerprint } from "./Fingerprint";
import { StorageMeter } from "./StorageMeter";
import type { ThemePref } from "../types";

const THEMES: { value: ThemePref; label: string }[] = [
  { value: "system", label: "System" },
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
];

/** Settings: this device's name, light or dark, how full the channel is, its
 * devices, and the two ways out (leave the channel, wipe this browser). */
export function Settings({ onClose }: { onClose: () => void }) {
  const identity = useStore((s) => s.identity);
  const channel = useStore((s) => s.channel);
  const theme = useStore((s) => s.theme);
  const setTheme = useStore((s) => s.setTheme);
  const usage = useStorageUsage();

  const [name, setName] = useState(identity?.name ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  // What is being confirmed: a device's member id, "leave" or "reset".
  const [confirming, setConfirming] = useState<string | null>(null);

  async function run(action: () => Promise<void>, done?: string) {
    setBusy(true);
    setError(null);
    setNote(null);
    try {
      await action();
      if (done) setNote(done);
    } catch (e) {
      setError(friendlyRelayMessage(e));
    } finally {
      setBusy(false);
      setConfirming(null);
    }
  }

  const devices = channel?.members_cache ?? [];
  const newName = name.trim();

  return (
    <Dialog title="Settings" onClose={onClose}>
      {(error || note) && (
        <p className={error ? "notice error" : "notice"} role={error ? "alert" : "status"}>
          {error ?? note}
        </p>
      )}

      <section className="dialog-section" aria-label="This device">
        <h3>This device</h3>
        <div className="field">
          <label htmlFor="settings-name">Name</label>
          <div className="input-row">
            <input
              id="settings-name"
              className="input"
              value={name}
              maxLength={64}
              onChange={(e) => setName(e.target.value)}
            />
            <button
              type="button"
              className="btn"
              disabled={busy || newName === "" || newName === identity?.name}
              onClick={() => run(() => renameDevice(newName), "Name saved.")}
            >
              Save
            </button>
          </div>
        </div>
        {identity && (
          <p className="small muted">
            Key fingerprint <Fingerprint hex={identity.sig_pub} />
          </p>
        )}
      </section>

      <section className="dialog-section" aria-label="Appearance">
        <h3>Appearance</h3>
        <div className="segmented" role="group" aria-label="Theme">
          {THEMES.map((t) => (
            <button key={t.value} type="button" aria-pressed={theme === t.value} onClick={() => setTheme(t.value)}>
              {t.label}
            </button>
          ))}
        </div>
      </section>

      {channel && (
        <>
          {usage && (
            <section className="dialog-section" aria-label="Storage">
              <h3>Storage</h3>
              <StorageMeter usage={usage} />
              <p className="small muted">
                Posts are kept on the relay until you delete them. A full channel refuses new
                posts.
              </p>
            </section>
          )}

          <section className="dialog-section" aria-label="Devices">
            <h3>Devices ({devices.length})</h3>
            <ul className="settings-devices">
              {devices.map((m) => {
                const mine = m.member_id === channel.member_id;
                return (
                  <li key={m.member_id}>
                    <span className="who">
                      <span>
                        {m.name || "(no name)"}
                        {mine && <span className="muted"> (this device)</span>}
                      </span>
                      <Fingerprint hex={m.identity_pubkey} />
                    </span>
                    {!mine &&
                      (confirming === m.member_id ? (
                        <>
                          <button type="button" className="btn compact" disabled={busy} onClick={() => setConfirming(null)}>
                            Keep
                          </button>
                          <button
                            type="button"
                            className="btn compact danger"
                            disabled={busy}
                            onClick={() => run(() => removeDevice(m.member_id), `Removed ${m.name || "the device"}.`)}
                          >
                            Remove
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="btn compact"
                          aria-label={`Remove ${m.name || "device"}`}
                          disabled={busy}
                          onClick={() => setConfirming(m.member_id)}
                        >
                          Remove
                        </button>
                      ))}
                  </li>
                );
              })}
            </ul>
            <p className="small muted">
              To add a device, open nomnom on it and enter the channel password. Removing a
              device takes it off this list; it still knows the password and can join again.
            </p>
          </section>

          <section className="dialog-section" aria-label="Leave the channel">
            <h3>Leave the channel</h3>
            <p className="small muted">
              Removes the channel from this browser. Its posts stay on the relay and on your other
              devices; join again with the password to get them back.
            </p>
            {confirming === "leave" ? (
              <div className="post-row">
                <span className="small error">Leave the channel on this device?</span>
                <span className="spacer" />
                <button type="button" className="btn compact" disabled={busy} onClick={() => setConfirming(null)}>
                  Stay
                </button>
                <button type="button" className="btn compact danger" disabled={busy} onClick={() => run(leaveChannel)}>
                  Leave
                </button>
              </div>
            ) : (
              <div>
                <button type="button" className="btn danger" disabled={busy} onClick={() => setConfirming("leave")}>
                  Leave channel
                </button>
              </div>
            )}
          </section>
        </>
      )}

      <section className="dialog-section" aria-label="Reset this device">
        <h3>Reset this device</h3>
        <p className="small muted">
          Wipes this browser's identity, the channel, and its cached posts. The posts stay on the
          relay: join again with the channel password to get them back.
        </p>
        {confirming === "reset" ? (
          <div className="post-row">
            <span className="small error">Wipe everything in this browser?</span>
            <span className="spacer" />
            <button type="button" className="btn compact" disabled={busy} onClick={() => setConfirming(null)}>
              Keep it
            </button>
            <button type="button" className="btn compact danger" disabled={busy} onClick={() => run(resetDevice)}>
              Wipe everything
            </button>
          </div>
        ) : (
          <div>
            <button type="button" className="btn danger" disabled={busy} onClick={() => setConfirming("reset")}>
              Reset this device
            </button>
          </div>
        )}
      </section>
      <p className="small muted">nomnom {APP_VERSION}</p>
    </Dialog>
  );
}

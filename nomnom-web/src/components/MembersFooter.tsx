import { useState } from "react";
import { useStore } from "../state/store";
import { useSending } from "../state/store";
import { leaveChannel } from "../state/actions";
import { Fingerprint } from "./Fingerprint";
import type { Feed } from "../types";

/** Collapsible footer under the timeline: device list, auto-save toggle, how
 * to add a device, leave. Pure channel metadata — kept out of the timeline
 * so transfers stay the visual focus. */
export function MembersFooter({ channel }: { channel: Feed }) {
  const setAutoSave = useStore((s) => s.setAutoSave);
  const sending = useSending();
  const [confirmLeave, setConfirmLeave] = useState(false);

  const members = channel.members_cache ?? [];

  return (
    <details className="members-footer">
      <summary>devices ({members.length})</summary>

      <div className="members-grid">
        <ul className="member-list">
          {members.map((m) => (
            <li key={m.member_id} className="member small">
              <span>{m.name || "(no name)"}</span>
              {m.member_id === channel.member_id && <span className="dim"> · you</span>}{" "}
              <Fingerprint hex={m.identity_pubkey} />
            </li>
          ))}
        </ul>

        <label className="member-toggle">
          <input
            type="checkbox"
            checked={channel.auto_save}
            onChange={(e) => setAutoSave(e.target.checked)}
          />
          <span>auto-save files from this channel</span>
          <span className="dim small">
            off: every incoming file holds for [save] / [discard]. on: files write
            straight to Downloads.
          </span>
        </label>

        <p className="member-url dim small">
          to add a device, open nomnom on it and enter your channel password. relay:{" "}
          <code className="feed-url">{new URL(channel.relay_url).host}</code>
        </p>

        {confirmLeave ? (
          <div className="member-leave">
            <span className="err small">leave the channel on this device?</span>
            <button type="button" className="chip" onClick={() => setConfirmLeave(false)}>
              keep it
            </button>
            <button
              type="button"
              className="chip danger"
              onClick={() => leaveChannel()}
              disabled={sending}
            >
              leave
            </button>
          </div>
        ) : (
          <button
            type="button"
            className="chip danger member-leave-trigger"
            onClick={() => setConfirmLeave(true)}
            disabled={sending}
          >
            leave channel
          </button>
        )}
      </div>
    </details>
  );
}

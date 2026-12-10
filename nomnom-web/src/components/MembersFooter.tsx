import { useState } from "react";
import { useSending } from "../state/store";
import { leaveChannel } from "../state/actions";
import { Fingerprint } from "./Fingerprint";
import type { Feed } from "../types";

/** Collapsible footer under the feed: device list, how to add a device,
 * leave. Channel metadata, kept out of the way of the posts. */
export function MembersFooter({ channel }: { channel: Feed }) {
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

        <p className="member-url dim small">
          to add a device, open nomnom on it and enter your channel password. relay:{" "}
          <code className="feed-url">{new URL(channel.relay_url).host}</code>
        </p>

        {confirmLeave ? (
          <div className="member-leave">
            <span className="err small">
              leave the channel on this device? its posts stay on the relay and on your other
              devices.
            </span>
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

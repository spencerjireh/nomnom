import { useStore } from "../state/store";
import { Composer } from "./Composer";
import { Feed } from "./Feed";
import { MembersFooter } from "./MembersFooter";
import type { Feed as Channel } from "../types";

/** Right pane: header, composer, the feed, devices footer. */
export function ChannelView({ channel }: { channel: Channel }) {
  const channelError = useStore((s) => s.channelError);
  const others = (channel.members_cache ?? []).filter(
    (m) => m.member_id !== channel.member_id,
  ).length;

  return (
    <section className="feed-view" aria-label="your channel">
      <header className="feed-head">
        <h2 className="feed-title">your channel</h2>
        <span className="dim small">
          {others} other device{others === 1 ? "" : "s"}
        </span>
      </header>

      {channelError && (
        <p className="err small channel-error" role="alert">
          {channelError}
        </p>
      )}

      <Composer />
      <Feed />
      <MembersFooter channel={channel} />
    </section>
  );
}

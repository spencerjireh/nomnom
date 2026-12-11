import { useEffect, useState } from "react";
import { useStore } from "../state/store";
import { startSync } from "../state/actions";
import { useMediaQuery } from "../hooks";
import { Composer } from "./Composer";
import { ConnectionStatus } from "./ConnectionStatus";
import { Feed } from "./Feed";
import { Icon } from "./Icon";
import { SearchBox } from "./SearchBox";
import { Settings } from "./Settings";
import { Sidebar } from "./Sidebar";

/** The app once this device has a channel: a sidebar beside the feed on wide
 * screens, a top bar above it on narrow ones. Owns the search text (typed in
 * one place, applied in another) and keeps the channel syncing. */
export function Shell() {
  const channelFeedId = useStore((s) => s.channel?.feed_id);
  const channelError = useStore((s) => s.channelError);
  const applyUpdate = useStore((s) => s.applyUpdate);
  const wide = useMediaQuery("(min-width: 800px)");
  const [query, setQuery] = useState("");
  const [settingsOpen, setSettingsOpen] = useState(false);

  // Sync for as long as the channel is on screen. Keyed on the id alone:
  // roster updates replace the channel object and must not restart the loop.
  useEffect(() => {
    const channel = useStore.getState().channel;
    if (!channel) return;
    const abort = new AbortController();
    void startSync(channel, abort.signal);
    return () => abort.abort();
  }, [channelFeedId]);

  return (
    <div className={wide ? "shell wide" : "shell"}>
      {wide ? (
        <Sidebar query={query} onQuery={setQuery} onOpenSettings={() => setSettingsOpen(true)} />
      ) : (
        <header className="topbar">
          <span className="brand">nomnom</span>
          <ConnectionStatus compact />
          <SearchBox value={query} onChange={setQuery} />
          <button
            type="button"
            className="btn quiet icon"
            aria-label="Settings"
            onClick={() => setSettingsOpen(true)}
          >
            <Icon name="settings" />
          </button>
        </header>
      )}

      <main className="column" aria-label="Your channel">
        {channelError && (
          <p className="notice error" role="alert">
            {channelError}
          </p>
        )}
        {applyUpdate && (
          <p className="notice">
            A new version of nomnom is ready.{" "}
            <button type="button" className="link" onClick={applyUpdate}>
              Reload to update
            </button>
          </p>
        )}
        <Composer />
        <Feed query={query} onClearQuery={() => setQuery("")} />
      </main>

      {settingsOpen && <Settings onClose={() => setSettingsOpen(false)} />}
    </div>
  );
}

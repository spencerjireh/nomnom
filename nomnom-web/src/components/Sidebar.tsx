import { useStore } from "../state/store";
import { useStorageUsage } from "../hooks";
import { ConnectionStatus } from "./ConnectionStatus";
import { Icon } from "./Icon";
import { SearchBox } from "./SearchBox";
import { StorageMeter } from "./StorageMeter";

/** The left column on wide screens: search, the channel's devices, how full
 * it is, and the way into Settings. */
export function Sidebar({
  query,
  onQuery,
  onOpenSettings,
}: {
  query: string;
  onQuery: (q: string) => void;
  onOpenSettings: () => void;
}) {
  const channel = useStore((s) => s.channel);
  const usage = useStorageUsage();
  const devices = channel?.members_cache ?? [];

  return (
    <aside className="sidebar" aria-label="Channel">
      <div className="side-head">
        <span className="brand">nomnom</span>
        <ConnectionStatus />
      </div>

      <SearchBox value={query} onChange={onQuery} />

      <section className="side-section" aria-label="Devices">
        <h2 className="side-title">Devices ({devices.length})</h2>
        <ul className="device-list">
          {devices.map((m) => (
            <li key={m.member_id}>
              {m.name || "(no name)"}
              {m.member_id === channel?.member_id && <span className="muted"> (this device)</span>}
            </li>
          ))}
        </ul>
      </section>

      {usage && (
        <section className="side-section" aria-label="Storage">
          <h2 className="side-title">Storage</h2>
          <StorageMeter usage={usage} />
        </section>
      )}

      <div className="sidebar-foot">
        <button type="button" className="btn quiet" onClick={onOpenSettings}>
          <Icon name="settings" />
          Settings
        </button>
      </div>
    </aside>
  );
}

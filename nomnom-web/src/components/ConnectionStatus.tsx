import { useStore } from "../state/store";
import { useOnline } from "../hooks";

/** One short line saying whether this device is in step with the others:
 * live, catching up, offline (posts are kept and sent later), or paused by
 * the relay. `compact` shows only the dot, for the phone's top bar; the words
 * are still there for screen readers. */
export function ConnectionStatus({ compact = false }: { compact?: boolean }) {
  const link = useStore((s) => s.link);
  const gone = useStore((s) => s.channelError !== null && s.link !== "throttled");
  const waiting = useStore((s) => s.pending.length);
  const online = useOnline();

  let tone: "ok" | "busy" | "off" = "busy";
  let label = "Connecting…";
  if (gone) {
    tone = "off";
    label = "Not connected";
  } else if (link === "throttled") {
    tone = "off";
    label = "Paused by the relay";
  } else if (!online) {
    tone = "off";
    label = "Offline";
  } else if (link === "live") {
    tone = "ok";
    label = "Up to date";
  } else if (link === "reconnecting") {
    label = "Reconnecting…";
  }
  const queued =
    waiting > 0 && tone !== "ok" ? `${waiting} post${waiting === 1 ? "" : "s"} will send when connected` : "";

  return (
    <p className={`link-status ${tone}`} role="status" title={compact ? label : undefined}>
      <span className="link-dot" aria-hidden="true" />
      <span className={compact ? "visually-hidden" : undefined}>
        {label}
        {queued && <span className="muted"> · {queued}</span>}
      </span>
    </p>
  );
}

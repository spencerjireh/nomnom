import { fmtSize } from "../util/format";

/** How much of the relay's storage limit the channel uses. */
export function StorageMeter({ usage }: { usage: { used: number; quota: number } }) {
  const pct = usage.quota > 0 ? Math.min(100, (usage.used / usage.quota) * 100) : 0;
  return (
    <>
      <div
        className="meter"
        role="progressbar"
        aria-label="Channel storage used"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(pct)}
      >
        <div style={{ width: `${pct}%` }} />
      </div>
      <p className="small muted">
        {fmtSize(usage.used)} of {fmtSize(usage.quota)} used
      </p>
    </>
  );
}

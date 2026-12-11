// Small React hooks shared by the components.

import { useEffect, useState } from "react";
import { storageUsage } from "./state/actions";
import { useSending, useStore } from "./state/store";

/** Whether a CSS media query matches, kept current. */
export function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const mq = window.matchMedia(query);
    const onChange = () => setMatches(mq.matches);
    onChange();
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, [query]);
  return matches;
}

/** A clock that ticks once a minute, for relative times. */
export function useMinute(): number {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 60_000);
    return () => window.clearInterval(t);
  }, []);
  return now;
}

/** How full the channel is on the relay, or null while unknown. Asked when
 * the component mounts and again each time a post finishes going out. */
export function useStorageUsage(): { used: number; quota: number } | null {
  const feedId = useStore((s) => s.channel?.feed_id);
  const sending = useSending();
  const [usage, setUsage] = useState<{ used: number; quota: number } | null>(null);
  useEffect(() => {
    if (!feedId || sending) return;
    let gone = false;
    void storageUsage().then((u) => !gone && u && setUsage(u));
    return () => {
      gone = true;
    };
  }, [feedId, sending]);
  return usage;
}

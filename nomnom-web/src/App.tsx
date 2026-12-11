import { useEffect } from "react";
import { useStore } from "./state/store";
import { JoinScreen } from "./components/JoinScreen";
import { Shell } from "./components/Shell";

/** A device with a channel sees its feed; one without sees the join screen.
 * `hydrate` reads what this browser has stored (and makes an identity on the
 * first run), so nothing renders until it has. */
export function App() {
  const identity = useStore((s) => s.identity);
  const hasChannel = useStore((s) => s.channel !== null);

  useEffect(() => {
    useStore.getState().hydrate();
  }, []);

  if (!identity) return null;
  return hasChannel ? <Shell /> : <JoinScreen />;
}

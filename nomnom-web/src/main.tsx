import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { registerServiceWorker } from "./pwa";
import { persistence } from "./state/persistence";
import { useStore } from "./state/store";
import { applyTheme } from "./theme";
import "./styles/index.css";

// Before the first paint, so a pinned theme never flashes the other one.
applyTheme(persistence.loadTheme());

registerServiceWorker((apply) => useStore.getState().setApplyUpdate(apply));

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </StrictMode>,
);

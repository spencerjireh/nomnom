import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { persistence } from "./state/persistence";
import { applyTheme } from "./theme";
import "./styles/index.css";

// Before the first paint, so a pinned theme never flashes the other one.
applyTheme(persistence.loadTheme());

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </StrictMode>,
);

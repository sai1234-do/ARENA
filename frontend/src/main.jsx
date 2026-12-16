import { Component, StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.css";
import App from "./App.jsx";

class ArenaErrorBoundary extends Component {
  state = { hasError: false };

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  componentDidCatch(error) {
    // Keep the browser UI generic; do not log raw exception messages or component data.
    console.error("ARENA interface rendering failed", { errorType: error?.name || "UnknownError" });
  }

  render() {
    if (this.state.hasError) {
      return (
        <main role="alert" style={{ minHeight: "100vh", display: "grid", placeContent: "center", padding: "2rem", textAlign: "center", background: "#080d17", color: "#e8edf5" }}>
          <h1>ARENA is temporarily unavailable</h1>
          <p style={{ maxWidth: "34rem", lineHeight: 1.6, color: "#aab6c8" }}>An unexpected interface error occurred. Your saved assessments have not been intentionally cleared. Refresh the page to try again.</p>
          <button type="button" onClick={() => window.location.reload()} style={{ justifySelf: "center", marginTop: "1rem", padding: "0.75rem 1.1rem", borderRadius: "0.6rem", border: "1px solid #344256", background: "#172235", color: "inherit", cursor: "pointer" }}>Refresh ARENA</button>
        </main>
      );
    }

    return this.props.children;
  }
}

createRoot(document.getElementById("root")).render(
  <StrictMode>
    <ArenaErrorBoundary>
      <App />
    </ArenaErrorBoundary>
  </StrictMode>,
);

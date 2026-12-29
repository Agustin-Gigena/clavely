import { useEffect, useState } from "preact/hooks";
import { ApiError, getSession } from "../api/client";
import type { SessionInfo } from "../api/types";
import { AppShell } from "../app";
import { Logo } from "./Logo";

type SessionState =
  | { status: "loading" }
  | { status: "locked" }
  | { status: "error"; message: string }
  | { status: "ready"; info: SessionInfo };

export function SessionGate() {
  const [state, setState] = useState<SessionState>({ status: "loading" });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let active = true;
    getSession().then(
      (info) => {
        if (active) setState({ status: "ready", info });
      },
      (error: unknown) => {
        if (!active) return;
        if (error instanceof ApiError && error.status === 401) {
          setState({ status: "locked" });
          return;
        }
        const message =
          error instanceof Error ? error.message : "Unable to reach the clavely server";
        setState({ status: "error", message });
      }
    );
    return () => {
      active = false;
    };
  }, [attempt]);

  if (state.status === "ready") {
    return <AppShell info={state.info} />;
  }

  const retry = () => {
    setState({ status: "loading" });
    setAttempt((value) => value + 1);
  };

  return (
    <main class="gate">
      <div class="gate-panel">
        <Logo />
        {state.status === "loading" && (
          <p class="gate-status" role="status">
            Loading session…
          </p>
        )}
        {state.status === "locked" && (
          <>
            <h1>Session locked</h1>
            <p>
              Run <code>clavely ui</code> again from your terminal to start a new owner session.
            </p>
          </>
        )}
        {state.status === "error" && (
          <>
            <h1>Could not load session</h1>
            <p class="gate-error" role="alert">
              {state.message}
            </p>
            <button type="button" class="btn btn-primary" onClick={retry}>
              Retry
            </button>
          </>
        )}
      </div>
    </main>
  );
}

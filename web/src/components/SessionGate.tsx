import { useEffect, useState } from "preact/hooks";
import { ApiError, getSession, loginOwner } from "../api/client";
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
  const [password, setPassword] = useState("");
  const [loginBusy, setLoginBusy] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);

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

  const handleLogin = async (event: Event) => {
    event.preventDefault();
    if (loginBusy) return;
    if (!password) {
      setLoginError("Enter the owner password.");
      return;
    }
    setLoginBusy(true);
    setLoginError(null);
    try {
      const info = await loginOwner(password);
      setPassword("");
      setState({ status: "ready", info });
    } catch (error: unknown) {
      setPassword("");
      if (error instanceof ApiError && error.status === 403) {
        setLoginError("Owner password was not accepted.");
      } else {
        setLoginError(error instanceof Error ? error.message : "Unable to unlock the console");
      }
    } finally {
      setLoginBusy(false);
    }
  };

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
            <h1>Unlock owner session</h1>
            <p>
              Enter the owner password to unlock this loopback console. The password is checked
              by the local clavely process.
            </p>
            <form class="form" onSubmit={handleLogin}>
              <div class="field">
                <label for="owner-password">Owner password</label>
                <input
                  id="owner-password"
                  type="password"
                  autocomplete="current-password"
                  value={password}
                  onInput={(event) => setPassword((event.target as HTMLInputElement).value)}
                  disabled={loginBusy}
                  required
                />
              </div>
              {loginError && (
                <p class="error-banner" role="alert">
                  {loginError}
                </p>
              )}
              <div class="form-actions">
                <button type="submit" class="btn btn-primary" disabled={loginBusy}>
                  {loginBusy ? "Unlocking…" : "Unlock console"}
                </button>
              </div>
            </form>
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

import { useState } from "preact/hooks";
import { changePassword } from "../api/client";
import type { SessionInfo } from "../api/types";
import { PageHeader } from "../components/PageHeader";

function describeError(error: unknown, nextStep: string): string {
  const raw = error instanceof Error && error.message ? error.message : "Request failed";
  return `${raw.replace(/[.!?]+$/, "")}. ${nextStep}`;
}

export function SettingsPage({ info }: { info: SessionInfo }) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const submitPassword = async (event: Event) => {
    event.preventDefault();
    if (busy) return;
    setError(null);
    setNotice(null);
    if (currentPassword === "") {
      setError("Current password is required. Enter it and try again.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("New password and confirmation do not match. Re-enter them and try again.");
      return;
    }
    if (newPassword.length < 12) {
      setError("New password must be at least 12 characters. Choose a longer password and try again.");
      return;
    }
    setBusy(true);
    try {
      await changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setNotice("Owner password updated.");
    } catch (failure) {
      setError(describeError(failure, "Check the current password and try again."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section class="page" aria-labelledby="page-title">
      <PageHeader
        kicker="Console settings"
        title="Settings"
        subtitle="Session defaults and owner credentials."
      />

      <div class="stack">
        <section class="panel" aria-labelledby="session-info-title">
          <div class="section-head">
            <div>
              <h2 id="session-info-title" class="section-title">
                Session
              </h2>
              <p class="section-sub">Read-only information about this vault session.</p>
            </div>
          </div>
          <dl class="detail-list">
            <dt>Version</dt>
            <dd class="mono">{info.version}</dd>
            <dt>Storage</dt>
            <dd>{info.storage_mode}</dd>
            <dt>Default approval</dt>
            <dd>{info.default_approval}</dd>
          </dl>
        </section>

        <section class="panel" aria-labelledby="owner-password-title">
          <div class="section-head">
            <div>
              <h2 id="owner-password-title" class="section-title">
                Owner password
              </h2>
              <p class="section-sub">Credentials for unlocking the vault from the CLI.</p>
            </div>
          </div>
          <p class="hint">
            Changing the owner password requires the current password. The new password must be at
            least 12 characters.
          </p>
          <form class="form" onSubmit={submitPassword}>
            <div class="form-grid">
              <div class="field">
                <label for="settings-current-password">Current password</label>
                <input
                  id="settings-current-password"
                  type="password"
                  autocomplete="current-password"
                  value={currentPassword}
                  disabled={busy}
                  onInput={(event) => setCurrentPassword(event.currentTarget.value)}
                />
              </div>
              <div class="field">
                <label for="settings-new-password">New password</label>
                <input
                  id="settings-new-password"
                  type="password"
                  autocomplete="new-password"
                  value={newPassword}
                  disabled={busy}
                  onInput={(event) => setNewPassword(event.currentTarget.value)}
                />
              </div>
              <div class="field">
                <label for="settings-confirm-password">Confirm new password</label>
                <input
                  id="settings-confirm-password"
                  type="password"
                  autocomplete="new-password"
                  value={confirmPassword}
                  disabled={busy}
                  onInput={(event) => setConfirmPassword(event.currentTarget.value)}
                />
              </div>
            </div>
            {error && (
              <p class="error-banner" role="alert">
                {error}
              </p>
            )}
            {notice && (
              <p class="notice" role="status">
                {notice}
              </p>
            )}
            <div class="form-actions">
              <button type="submit" class="btn btn-primary" disabled={busy}>
                Change password
              </button>
            </div>
          </form>
        </section>
      </div>
    </section>
  );
}

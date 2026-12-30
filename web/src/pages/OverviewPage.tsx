import { useEffect, useState } from "preact/hooks";
import { getFolders, getHistory, listKeys, listSecrets } from "../api/client";
import type {
  ApiKeySummary,
  FolderSummary,
  SecretMetadata,
  SessionInfo,
  UsageRecord,
} from "../api/types";
import { PageHeader } from "../components/PageHeader";
import { navigateClick } from "../navigation";

interface OverviewData {
  secrets: SecretMetadata[];
  folders: FolderSummary[];
  keys: ApiKeySummary[];
  history: UsageRecord[];
}

const APPROVAL_LABELS = { ask: "Ask", auto: "Auto" } as const;
const SOURCE_LABELS = { local: "Local", bitwarden: "Bitwarden" } as const;

function formatTimestamp(seconds: number): string {
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) return String(seconds);
  return `${date.toISOString().replace("T", " ").slice(0, 19)} UTC`;
}

function formatAge(seconds: number): string {
  const delta = Math.max(0, Math.floor(Date.now() / 1000) - seconds);
  if (delta < 60) return "just now";
  const minutes = Math.floor(delta / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  const days = Math.floor(hours / 24);
  return `${days} d ago`;
}

function describeError(error: unknown): string {
  const raw = error instanceof Error && error.message ? error.message : "Request failed";
  return `${raw.replace(/[.!?]+$/, "")}. Check the server and try again.`;
}

function displayFolder(folder: string): string {
  return folder === "" ? "Root" : folder;
}

function PlusIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true">
      <path d="M12 5v14M5 12h14" />
    </svg>
  );
}

function MoreIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true">
      <circle cx="5" cy="12" r="1" />
      <circle cx="12" cy="12" r="1" />
      <circle cx="19" cy="12" r="1" />
    </svg>
  );
}

function KeyScope({ keySummary }: { keySummary: ApiKeySummary }) {
  if (keySummary.folders.length === 0 && keySummary.secrets.length === 0) {
    return <span class="key-scope empty-inline">No grants</span>;
  }
  return (
    <span class="key-scope">
      {keySummary.folders.map((folder) => (
        <span class="tag tag-folder" key={`folder-${folder}`}>
          Folder <code>{displayFolder(folder)}</code>
        </span>
      ))}
      {keySummary.secrets.map((secret) => (
        <span class="tag tag-secret" key={`secret-${secret}`}>
          Secret <code>{secret}</code>
        </span>
      ))}
    </span>
  );
}

export function OverviewPage({
  onNavigate,
}: {
  info: SessionInfo;
  onNavigate: (href: string) => void;
}) {
  const [data, setData] = useState<OverviewData | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let active = true;
    setLoadError(null);
    Promise.all([listSecrets(), getFolders(), listKeys(), getHistory()]).then(
      ([secrets, folders, keys, history]) => {
        if (!active) return;
        setData({ secrets, folders, keys, history });
      },
      (error: unknown) => {
        if (!active) return;
        setLoadError(describeError(error));
      }
    );
    return () => {
      active = false;
    };
  }, [attempt]);

  return (
    <section class="page" aria-labelledby="page-title">
      <PageHeader
        kicker="Owner console"
        title="Vault overview"
        subtitle="Secrets, folders and API key access on this machine."
      >
        <a
          class="btn btn-ghost"
          href="/api-keys"
          onClick={(event) => navigateClick(event, "/api-keys", onNavigate)}
        >
          <PlusIcon />
          Create API key
        </a>
        <a
          class="btn btn-primary"
          href="/secrets"
          onClick={(event) => navigateClick(event, "/secrets", onNavigate)}
        >
          <PlusIcon />
          New secret
        </a>
      </PageHeader>

      {loadError ? (
        <div class="panel error-panel">
          <p class="error-banner" role="alert">
            {loadError}
          </p>
          <button type="button" class="btn" onClick={() => setAttempt((value) => value + 1)}>
            Retry
          </button>
        </div>
      ) : data === null ? (
        <p class="loading-state" role="status">
          Loading overview…
        </p>
      ) : (
        <>
          <div class="summary">
            <span class="summary-item summary-secrets">
              <strong>{data.secrets.length}</strong>{" "}
              {data.secrets.length === 1 ? "secret" : "secrets"}
            </span>
            <span class="summary-item summary-folders">
              <strong>{data.folders.length}</strong>{" "}
              {data.folders.length === 1 ? "folder" : "folders"}
            </span>
            <span class="summary-item summary-keys">
              <strong>{data.keys.length}</strong>{" "}
              {data.keys.length === 1 ? "API key" : "API keys"}
            </span>
          </div>

          <div class="overview-grid">
            <section class="section section-secrets" aria-labelledby="overview-secrets-title">
              <div class="section-head">
                <div>
                  <h2 id="overview-secrets-title" class="section-title">
                    Secrets
                  </h2>
                  <p class="section-sub">
                    Names, folders and access rules; values are never shown.
                  </p>
                </div>
                <a
                  class="link"
                  href="/secrets"
                  onClick={(event) => navigateClick(event, "/secrets", onNavigate)}
                >
                  View all
                </a>
              </div>
              {data.secrets.length === 0 ? (
                <p class="empty-state section-empty">
                  No secrets stored yet.{" "}
                  <a
                    class="link"
                    href="/secrets"
                    onClick={(event) => navigateClick(event, "/secrets", onNavigate)}
                  >
                    Create the first secret
                  </a>
                  .
                </p>
              ) : (
                <div class="table-wrap">
                  <table class="table">
                    <thead>
                      <tr>
                        <th>Secret</th>
                        <th>Folder</th>
                        <th>Approval</th>
                        <th>Source</th>
                        <th class="cell-actions">
                          <span class="sr-only">Actions</span>
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.secrets.map((secret) => (
                        <tr key={secret.name}>
                          <td data-label="Secret">
                            <span class="secret-name">{secret.name}</span>
                            <span class="secret-desc">{secret.description || "No description"}</span>
                          </td>
                          <td data-label="Folder">
                            <span class="folder">{displayFolder(secret.folder)}</span>
                          </td>
                          <td data-label="Approval">
                            <span class={`state-${secret.approval}`}>
                              {APPROVAL_LABELS[secret.approval]}
                            </span>
                          </td>
                          <td data-label="Source">
                            <span class={`source-${secret.source === "local" ? "local" : "bw"}`}>
                              {SOURCE_LABELS[secret.source]}
                            </span>
                          </td>
                          <td class="cell-actions" data-label="">
                            <a
                              class="row-more"
                              href="/secrets"
                              aria-label={`Open secrets for ${secret.name}`}
                              onClick={(event) => navigateClick(event, "/secrets", onNavigate)}
                            >
                              <MoreIcon />
                            </a>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section class="section section-keys" aria-labelledby="overview-keys-title">
              <div class="section-head">
                <div>
                  <h2 id="overview-keys-title" class="section-title">
                    API keys
                  </h2>
                  <p class="section-sub">Scoped access held by agents.</p>
                </div>
                <a
                  class="link"
                  href="/api-keys"
                  onClick={(event) => navigateClick(event, "/api-keys", onNavigate)}
                >
                  Manage
                </a>
              </div>
              {data.keys.length === 0 ? (
                <p class="empty-state section-empty">No API keys issued yet.</p>
              ) : (
                <div class="key-list">
                  {data.keys.map((key) => (
                    <div class="key-row" key={key.name}>
                      <span class="key-name">{key.name}</span>
                      <span class="key-age">created {formatAge(key.created_at)}</span>
                      <KeyScope keySummary={key} />
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>

          <section class="section usage section-history" aria-labelledby="overview-history-title">
            <div class="section-head">
              <div>
                <h2 id="overview-history-title" class="section-title">
                  Recent usage
                </h2>
                <p class="section-sub">
                  Last runs that injected a secret. Values are not stored.
                </p>
              </div>
              <a
                class="link"
                href="/history"
                onClick={(event) => navigateClick(event, "/history", onNavigate)}
              >
                Open history
              </a>
            </div>
            {data.history.length === 0 ? (
              <p class="empty-state section-empty">No secret usage recorded yet.</p>
            ) : (
              <div class="activity-grid">
                {data.history.slice(0, 3).map((entry, index) => (
                  <div class="activity-item" key={`${entry.secret}-${entry.used_at}-${index}`}>
                    <div class="activity-title">
                      <span class="secret-name">{entry.secret}</span> used by{" "}
                      <strong>{entry.api_key ?? "owner"}</strong>
                    </div>
                    <div class="activity-meta">{formatTimestamp(entry.used_at)}</div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </section>
  );
}

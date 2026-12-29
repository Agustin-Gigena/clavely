import { useEffect, useState } from "preact/hooks";
import { getFolders, getHistory, listKeys, listSecrets } from "../api/client";
import type {
  ApiKeySummary,
  FolderSummary,
  SecretMetadata,
  SessionInfo,
  UsageRecord,
} from "../api/types";

interface OverviewData {
  secrets: SecretMetadata[];
  folders: FolderSummary[];
  keys: ApiKeySummary[];
  history: UsageRecord[];
}

function formatTimestamp(seconds: number): string {
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) return String(seconds);
  return `${date.toISOString().replace("T", " ").slice(0, 19)} UTC`;
}

function describeError(error: unknown): string {
  const raw = error instanceof Error && error.message ? error.message : "Request failed";
  return `${raw.replace(/[.!?]+$/, "")}. Check the server and try again.`;
}

export function OverviewPage({ info }: { info: SessionInfo }) {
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
      <div class="page-header">
        <div>
          <h1 id="page-title">Overview</h1>
          <p class="page-subtitle">
            Owner console for your clavely vault. Storage: {info.storage_mode}.
          </p>
        </div>
      </div>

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
        <div class="stack">
          <p class="summary-line">
            {data.secrets.length} {data.secrets.length === 1 ? "secret" : "secrets"} ·{" "}
            {data.folders.length} {data.folders.length === 1 ? "folder" : "folders"} ·{" "}
            {data.keys.length} {data.keys.length === 1 ? "API key" : "API keys"}
          </p>

          <div class="overview-grid">
            <section class="panel overview-secrets" aria-labelledby="overview-secrets-title">
              <div class="panel-header">
                <h2 id="overview-secrets-title">Secrets</h2>
                <span class="badge">{data.secrets.length}</span>
              </div>
              {data.secrets.length === 0 ? (
                <p class="empty-state">No secrets stored yet.</p>
              ) : (
                <div class="table-wrap">
                  <table class="table">
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Description</th>
                        <th>Folder</th>
                        <th>Approval</th>
                        <th>Source</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.secrets.map((secret) => (
                        <tr key={secret.name}>
                          <td>{secret.name}</td>
                          <td>{secret.description || "—"}</td>
                          <td>{secret.folder === "" ? "Root" : secret.folder}</td>
                          <td>{secret.approval}</td>
                          <td>{secret.source}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section class="panel overview-keys" aria-labelledby="overview-keys-title">
              <div class="panel-header">
                <h2 id="overview-keys-title">API keys</h2>
                <span class="badge">{data.keys.length}</span>
              </div>
              {data.keys.length === 0 ? (
                <p class="empty-state">No API keys issued yet.</p>
              ) : (
                <div class="table-wrap">
                  <table class="table">
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Secrets</th>
                        <th>Folders</th>
                        <th>Created</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.keys.map((key) => (
                        <tr key={key.name}>
                          <td>{key.name}</td>
                          <td>{key.secrets.length}</td>
                          <td>{key.folders.length}</td>
                          <td>{formatTimestamp(key.created_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section class="panel overview-history" aria-labelledby="overview-history-title">
              <div class="panel-header">
                <h2 id="overview-history-title">Recent history</h2>
                <span class="badge">{data.history.length}</span>
              </div>
              {data.history.length === 0 ? (
                <p class="empty-state">No secret usage recorded yet.</p>
              ) : (
                <div class="table-wrap">
                  <table class="table">
                    <thead>
                      <tr>
                        <th>Secret</th>
                        <th>Accessed by</th>
                        <th>Used at</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.history.slice(0, 10).map((entry, index) => (
                        <tr key={`${entry.secret}-${entry.used_at}-${index}`}>
                          <td>{entry.secret}</td>
                          <td>{entry.api_key ?? "Owner session"}</td>
                          <td>{formatTimestamp(entry.used_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        </div>
      )}
    </section>
  );
}

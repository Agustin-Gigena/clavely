import { useEffect, useState } from "preact/hooks";
import { getFolders, getHistory } from "../api/client";
import type { FolderSummary, UsageRecord } from "../api/types";
import { PageHeader } from "../components/PageHeader";

const OWNER_FILTER = "__owner__";
const ROOT_FILTER = "/";

interface HistoryFilters {
  secret: string;
  folder: string;
  actor: string;
  from: string;
  to: string;
}

const EMPTY_FILTERS: HistoryFilters = {
  secret: "",
  folder: "",
  actor: "",
  from: "",
  to: "",
};

function describeError(error: unknown): string {
  const raw = error instanceof Error && error.message ? error.message : "Request failed";
  return `${raw.replace(/[.!?]+$/, "")}. Check the server and try again.`;
}

function formatTimestamp(seconds: number): string {
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) return String(seconds);
  return `${date.toISOString().replace("T", " ").slice(0, 19)} UTC`;
}

function dateKey(seconds: number): string {
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) return "";
  return date.toISOString().slice(0, 10);
}

function displayFolder(folder: string): string {
  return folder === "" ? "Root" : folder;
}

export function HistoryPage() {
  const [history, setHistory] = useState<UsageRecord[] | null>(null);
  const [folders, setFolders] = useState<FolderSummary[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [filters, setFilters] = useState<HistoryFilters>(EMPTY_FILTERS);

  useEffect(() => {
    let active = true;
    setLoadError(null);
    setHistory(null);
    Promise.all([getHistory(), getFolders()]).then(
      ([entries, folderList]) => {
        if (!active) return;
        setHistory(entries);
        setFolders(folderList);
      },
      (error: unknown) => {
        if (active) setLoadError(describeError(error));
      }
    );
    return () => {
      active = false;
    };
  }, [attempt]);

  const updateFilter = (key: keyof HistoryFilters, value: string) => {
    setFilters((previous) => ({ ...previous, [key]: value }));
  };

  const secretToFolder = new Map<string, string>();
  folders.forEach((summary) => {
    summary.secrets.forEach((name) => secretToFolder.set(name, summary.folder));
  });

  const secretOptions = Array.from(
    new Set([
      ...folders.flatMap((summary) => summary.secrets),
      ...(history ?? []).map((entry) => entry.secret),
    ])
  ).sort((a, b) => a.localeCompare(b));

  const folderSet = new Set(folders.map((summary) => summary.folder));
  (history ?? []).forEach((entry) => folderSet.add(secretToFolder.get(entry.secret) ?? ""));
  const folderOptions = Array.from(folderSet).sort((a, b) => {
    if (a === "") return -1;
    if (b === "") return 1;
    return a.localeCompare(b);
  });

  const actorNames = Array.from(
    new Set(
      (history ?? [])
        .map((entry) => entry.api_key)
        .filter((name): name is string => name !== null)
    )
  ).sort((a, b) => a.localeCompare(b));
  const hasOwnerActivity = (history ?? []).some((entry) => entry.api_key === null);

  const filtered = (history ?? []).filter((entry) => {
    if (filters.secret !== "" && entry.secret !== filters.secret) return false;
    if (filters.actor !== "") {
      if (filters.actor === OWNER_FILTER) {
        if (entry.api_key !== null) return false;
      } else if (entry.api_key !== filters.actor) {
        return false;
      }
    }
    if (filters.folder !== "") {
      const folder = secretToFolder.get(entry.secret) ?? "";
      if (filters.folder === ROOT_FILTER) {
        if (folder !== "") return false;
      } else if (!(folder === filters.folder || folder.startsWith(`${filters.folder}/`))) {
        return false;
      }
    }
    const entryDate = dateKey(entry.used_at);
    if (filters.from !== "" && entryDate < filters.from) return false;
    if (filters.to !== "" && entryDate > filters.to) return false;
    return true;
  });

  const activeFilterCount = Object.values(filters).filter((value) => value !== "").length;

  return (
    <section class="page" aria-labelledby="page-title">
      <PageHeader
        kicker="Audit trail"
        title="History"
        subtitle="Recorded secret usage, newest first. Values are never stored."
      />

      <div class="stack">
        <section class="panel filter-panel" aria-label="History filters">
          <div class="filter-panel-head">
            <div>
              <h2 class="section-title">Filters</h2>
              <p class="section-sub">Narrow usage by date, actor, secret, or folder. Dates use UTC.</p>
            </div>
            <button
              type="button"
              class="btn btn-ghost"
              onClick={() => setFilters(EMPTY_FILTERS)}
              disabled={activeFilterCount === 0}
            >
              Clear filters
            </button>
          </div>

          <div class="filter-grid">
            <div class="field">
              <label for="history-secret-filter">Filter by secret</label>
              <select
                id="history-secret-filter"
                value={filters.secret}
                onChange={(event) => updateFilter("secret", event.currentTarget.value)}
              >
                <option value="">All secrets</option>
                {secretOptions.map((secret) => (
                  <option key={secret} value={secret}>
                    {secret}
                  </option>
                ))}
              </select>
            </div>
            <div class="field">
              <label for="history-folder-filter">Filter by folder</label>
              <select
                id="history-folder-filter"
                value={filters.folder}
                onChange={(event) => updateFilter("folder", event.currentTarget.value)}
              >
                <option value="">All folders</option>
                {folderOptions.map((folder) => (
                  <option key={folder || ROOT_FILTER} value={folder === "" ? ROOT_FILTER : folder}>
                    {displayFolder(folder)}
                  </option>
                ))}
              </select>
            </div>
            <div class="field">
              <label for="history-actor-filter">Filter by API key</label>
              <select
                id="history-actor-filter"
                value={filters.actor}
                onChange={(event) => updateFilter("actor", event.currentTarget.value)}
              >
                <option value="">All actors</option>
                {actorNames.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
                {hasOwnerActivity && <option value={OWNER_FILTER}>Owner session</option>}
              </select>
            </div>
            <div class="field">
              <label for="history-from-filter">From date (UTC)</label>
              <input
                id="history-from-filter"
                type="date"
                value={filters.from}
                onChange={(event) => updateFilter("from", event.currentTarget.value)}
              />
            </div>
            <div class="field">
              <label for="history-to-filter">To date (UTC)</label>
              <input
                id="history-to-filter"
                type="date"
                value={filters.to}
                onChange={(event) => updateFilter("to", event.currentTarget.value)}
              />
            </div>
          </div>

          {history !== null && (
            <p class="filter-count" role="status">
              Showing <strong>{filtered.length}</strong> of <strong>{history.length}</strong>{" "}
              {history.length === 1 ? "entry" : "entries"}
            </p>
          )}
        </section>

        {loadError ? (
          <div class="panel error-panel">
            <p class="error-banner" role="alert">
              {loadError}
            </p>
            <button type="button" class="btn" onClick={() => setAttempt((value) => value + 1)}>
              Retry
            </button>
          </div>
        ) : history === null ? (
          <p class="loading-state" role="status">
            Loading history…
          </p>
        ) : history.length === 0 ? (
          <p class="panel empty-state">No secret usage recorded yet.</p>
        ) : filtered.length === 0 ? (
          <p class="panel empty-state">No usage matches the current filters.</p>
        ) : (
          <div class="section">
            <div class="table-wrap">
              <table class="table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Secret</th>
                    <th>Folder</th>
                    <th>Actor</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((entry, index) => (
                    <tr key={`${entry.secret}-${entry.used_at}-${index}`}>
                      <td class="timestamp" data-label="Timestamp">
                        {formatTimestamp(entry.used_at)}
                      </td>
                      <td data-label="Secret">
                        <span class="secret-name">{entry.secret}</span>
                      </td>
                      <td data-label="Folder">
                        <span class="folder">
                          {displayFolder(secretToFolder.get(entry.secret) ?? "")}
                        </span>
                      </td>
                      <td data-label="Actor">
                        <span class={entry.api_key === null ? "actor-owner" : "actor-key"}>
                          {entry.api_key ?? "Owner session"}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

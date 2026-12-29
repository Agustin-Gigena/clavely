import { useEffect, useState } from "preact/hooks";
import { getHistory } from "../api/client";
import type { UsageRecord } from "../api/types";
import { PageHeader } from "../components/PageHeader";

function describeError(error: unknown): string {
  const raw = error instanceof Error && error.message ? error.message : "Request failed";
  return `${raw.replace(/[.!?]+$/, "")}. Check the server and try again.`;
}

function formatTimestamp(seconds: number): string {
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) return String(seconds);
  return `${date.toISOString().replace("T", " ").slice(0, 19)} UTC`;
}

export function HistoryPage() {
  const [history, setHistory] = useState<UsageRecord[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [filterInput, setFilterInput] = useState("");
  const [appliedSecret, setAppliedSecret] = useState("");

  useEffect(() => {
    let active = true;
    setLoadError(null);
    setHistory(null);
    getHistory(appliedSecret === "" ? undefined : appliedSecret).then(
      (entries) => {
        if (active) setHistory(entries);
      },
      (error: unknown) => {
        if (active) setLoadError(describeError(error));
      }
    );
    return () => {
      active = false;
    };
  }, [attempt, appliedSecret]);

  const applyFilter = (value: string) => {
    setAppliedSecret(value);
    setAttempt((current) => current + 1);
  };

  const submitFilter = (event: Event) => {
    event.preventDefault();
    if (history === null && loadError === null) return;
    applyFilter(filterInput.trim());
  };

  return (
    <section class="page" aria-labelledby="page-title">
      <PageHeader
        kicker="Audit trail"
        title="History"
        subtitle="Recorded secret usage, newest first. Values are never stored."
      />

      <div class="stack">
        <form class="toolbar" onSubmit={submitFilter}>
          <div class="field search-field">
            <label for="history-secret-filter">Filter by secret</label>
            <input
              id="history-secret-filter"
              type="search"
              placeholder="Secret name"
              value={filterInput}
              onInput={(event) => setFilterInput(event.currentTarget.value)}
            />
          </div>
          <div class="form-actions">
            <button
              type="submit"
              class="btn btn-primary"
              disabled={history === null && loadError === null}
            >
              Filter
            </button>
            <button
              type="button"
              class="btn btn-ghost"
              onClick={() => {
                setFilterInput("");
                applyFilter("");
              }}
              disabled={filterInput === "" && appliedSecret === ""}
            >
              Clear
            </button>
          </div>
        </form>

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
          <p class="panel empty-state">
            {appliedSecret === ""
              ? "No secret usage recorded yet."
              : `No usage recorded for "${appliedSecret}".`}
          </p>
        ) : (
          <div class="section">
            <div class="table-wrap">
              <table class="table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Secret</th>
                    <th>Actor</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((entry, index) => (
                    <tr key={`${entry.secret}-${entry.used_at}-${index}`}>
                      <td>{formatTimestamp(entry.used_at)}</td>
                      <td>{entry.secret}</td>
                      <td>{entry.api_key ?? "Owner session"}</td>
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

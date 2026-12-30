import { useEffect, useRef, useState } from "preact/hooks";
import { createSecret, deleteSecret, listSecrets, updateSecret } from "../api/client";
import type {
  Approval,
  CreateSecretInput,
  SecretMetadata,
  SessionInfo,
} from "../api/types";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { PageHeader } from "../components/PageHeader";

const APPROVAL_LABELS: Record<Approval, string> = { ask: "Ask", auto: "Auto" };
const SOURCE_LABELS: Record<SecretMetadata["source"], string> = {
  local: "Local",
  bitwarden: "Bitwarden",
};

type Filter = "all" | "local" | "bitwarden" | "ask" | "auto";

const FILTERS: { value: Filter; label: string }[] = [
  { value: "all", label: "All" },
  { value: "local", label: "Local" },
  { value: "bitwarden", label: "Bitwarden" },
  { value: "ask", label: "Ask" },
  { value: "auto", label: "Auto" },
];

interface CreateFormState {
  name: string;
  description: string;
  folder: string;
  approval: Approval;
  value: string;
  bwRef: string;
}

interface DetailFormState {
  name: string;
  description: string;
  folder: string;
  approval: Approval;
}

interface ReplaceFormState {
  value: string;
  bwRef: string;
}

function describeError(error: unknown, nextStep: string): string {
  const raw = error instanceof Error && error.message ? error.message : "Request failed";
  const message = raw.replace(/[.!?]+$/, "");
  return `${message}. ${nextStep}`;
}

function matchesFilter(secret: SecretMetadata, filter: Filter): boolean {
  if (filter === "all") return true;
  if (filter === "local" || filter === "bitwarden") return secret.source === filter;
  return secret.approval === filter;
}

function displayFolder(folder: string): string {
  return folder === "" ? "Root" : folder;
}

function readFolderQuery(): string {
  return new URLSearchParams(window.location.search).get("folder") ?? "";
}

function folderMatches(filter: string, folder: string): boolean {
  if (filter === "") return true;
  return folder === filter || folder.startsWith(`${filter}/`);
}

function buildFolderOptions(secrets: SecretMetadata[], current: string): string[] {
  const values = new Set<string>([""]);
  secrets.forEach((secret) => values.add(secret.folder));
  if (current !== "") values.add(current);
  return Array.from(values).sort((a, b) => {
    if (a === "") return -1;
    if (b === "") return 1;
    return a.localeCompare(b);
  });
}

function buildSource(form: ReplaceFormState): { value: string } | { bw_ref: string } | null {
  const hasValue = form.value.length > 0;
  const hasBwRef = form.bwRef.trim().length > 0;
  if (hasValue === hasBwRef) return null;
  return hasValue ? { value: form.value } : { bw_ref: form.bwRef.trim() };
}

function upsertSecret(list: SecretMetadata[], secret: SecretMetadata): SecretMetadata[] {
  return list
    .filter((item) => item.name !== secret.name)
    .concat(secret)
    .sort((a, b) => a.name.localeCompare(b.name));
}

export function SecretsPage({ info, folder }: { info: SessionInfo; folder?: string }) {
  const [secrets, setSecrets] = useState<SecretMetadata[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [folderFilter, setFolderFilter] = useState(() =>
    folder === undefined ? readFolderQuery() : folder
  );

  useEffect(() => {
    if (folder !== undefined) setFolderFilter(folder);
  }, [folder]);

  const [selectedName, setSelectedName] = useState<string | null>(null);
  const [detail, setDetail] = useState<DetailFormState | null>(null);

  const [createForm, setCreateForm] = useState<CreateFormState | null>(null);
  const [replaceForm, setReplaceForm] = useState<ReplaceFormState | null>(null);
  const [confirmReplace, setConfirmReplace] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<SecretMetadata | null>(null);
  const [dialogError, setDialogError] = useState<string | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const pageTitleRef = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    let active = true;
    setLoadError(null);
    listSecrets().then(
      (secretList) => {
        if (!active) return;
        setSecrets(secretList);
      },
      (loadFailure: unknown) => {
        if (!active) return;
        setLoadError(describeError(loadFailure, "Check the server and try again."));
      }
    );
    return () => {
      active = false;
    };
  }, [attempt]);

  const selected = secrets?.find((secret) => secret.name === selectedName) ?? null;

  const visibleSecrets = (secrets ?? []).filter((secret) => {
    if (!matchesFilter(secret, filter)) return false;
    if (!folderMatches(folderFilter, secret.folder)) return false;
    const needle = query.trim().toLowerCase();
    if (needle === "") return true;
    return (
      secret.name.toLowerCase().includes(needle) ||
      secret.description.toLowerCase().includes(needle) ||
      secret.folder.toLowerCase().includes(needle)
    );
  });

  const selectSecret = (secret: SecretMetadata) => {
    if (busy) return;
    setSelectedName(secret.name);
    setDetail({
      name: secret.name,
      description: secret.description,
      folder: secret.folder,
      approval: secret.approval,
    });
    setCreateForm(null);
    setReplaceForm(null);
    setConfirmReplace(false);
    setDeleteTarget(null);
    setDialogError(null);
    setError(null);
    setNotice(null);
  };

  const openCreate = () => {
    setSelectedName(null);
    setDetail(null);
    setReplaceForm(null);
    setConfirmReplace(false);
    setDeleteTarget(null);
    setDialogError(null);
    setError(null);
    setNotice(null);
    setCreateForm({
      name: "",
      description: "",
      folder: "",
      approval: info.default_approval,
      value: "",
      bwRef: "",
    });
  };

  const closeDetails = () => {
    if (busy) return;
    setSelectedName(null);
    setDetail(null);
    setReplaceForm(null);
    setConfirmReplace(false);
    setError(null);
    setNotice(null);
  };

  const submitCreate = async (event: Event) => {
    event.preventDefault();
    if (!createForm || busy) return;
    const name = createForm.name.trim();
    if (name === "") {
      setError("Secret name is required. Enter a name and try again.");
      return;
    }
    if ((secrets ?? []).some((secret) => secret.name === name)) {
      setError(
        `Secret "${name}" already exists. Select it from the list and use Replace value to change its value.`
      );
      return;
    }
    const source = buildSource(createForm);
    if (!source) {
      setError(
        "Provide exactly one of a secret value or a Bitwarden reference. Adjust the form and try again."
      );
      return;
    }
    const input: CreateSecretInput = {
      name,
      description: createForm.description,
      folder: createForm.folder,
      approval: createForm.approval,
      ...source,
    };
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const created = await createSecret(input);
      setSecrets((previous) => upsertSecret(previous ?? [], created));
      setCreateForm(null);
      setNotice(`Created secret "${created.name}".`);
    } catch (createFailure) {
      setCreateForm((previous) => (previous ? { ...previous, value: "" } : previous));
      setError(describeError(createFailure, "Check the form and try again."));
    } finally {
      setBusy(false);
    }
  };

  const submitDetail = async (event: Event) => {
    event.preventDefault();
    if (!selected || !detail || busy) return;
    const name = selected.name;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await updateSecret(name, {
        description: detail.description,
        folder: detail.folder,
        approval: detail.approval,
      });
      setSecrets((previous) => upsertSecret(previous ?? [], updated));
      setDetail((previous) =>
        previous && previous.name === name
          ? {
              name: updated.name,
              description: updated.description,
              folder: updated.folder,
              approval: updated.approval,
            }
          : previous
      );
      setNotice(`Saved changes to "${updated.name}".`);
    } catch (updateFailure) {
      setError(describeError(updateFailure, "Adjust the fields and try again."));
    } finally {
      setBusy(false);
    }
  };

  const openReplace = () => {
    setReplaceForm({ value: "", bwRef: "" });
    setConfirmReplace(false);
    setError(null);
    setNotice(null);
  };

  const submitReplaceForm = (event: Event) => {
    event.preventDefault();
    if (!selected || !replaceForm || busy) return;
    if (!buildSource(replaceForm)) {
      setError(
        "Provide exactly one of a new secret value or a Bitwarden reference. Adjust the form and try again."
      );
      return;
    }
    setError(null);
    setDialogError(null);
    setConfirmReplace(true);
  };

  const confirmReplaceValue = async () => {
    if (!selected || !replaceForm || busy) return;
    const source = buildSource(replaceForm);
    if (!source) return;
    const name = selected.name;
    setBusy(true);
    setDialogError(null);
    setError(null);
    setNotice(null);
    try {
      const updated = await createSecret({ name, ...source });
      setSecrets((previous) => upsertSecret(previous ?? [], updated));
      setReplaceForm(null);
      setConfirmReplace(false);
      setNotice(`Replaced the value for "${updated.name}".`);
    } catch (replaceFailure) {
      setConfirmReplace(false);
      setReplaceForm((previous) => (previous ? { ...previous, value: "" } : previous));
      setError(describeError(replaceFailure, "Enter the value again and retry."));
    } finally {
      setBusy(false);
    }
  };

  const openDelete = (secret: SecretMetadata) => {
    setDeleteTarget(secret);
    setDialogError(null);
    setConfirmReplace(false);
    setError(null);
    setNotice(null);
  };

  const confirmDeleteSecret = async () => {
    if (!deleteTarget || busy) return;
    const name = deleteTarget.name;
    setBusy(true);
    setDialogError(null);
    setError(null);
    setNotice(null);
    try {
      await deleteSecret(name);
      setSecrets((previous) => (previous ?? []).filter((secret) => secret.name !== name));
      if (selectedName === name) {
        setSelectedName(null);
        setDetail(null);
        setReplaceForm(null);
      }
      setDeleteTarget(null);
      setNotice(`Deleted secret "${name}".`);
    } catch (deleteFailure) {
      setDialogError(describeError(deleteFailure, "Close the dialog and try again."));
    } finally {
      setBusy(false);
    }
  };

  const folderOptions = buildFolderOptions(
    secrets ?? [],
    createForm?.folder ?? detail?.folder ?? ""
  );
  const folderSuggestions = folderOptions.filter((option) => option !== "");
  const filterFolderOptions = buildFolderOptions(secrets ?? [], folderFilter);
  const filterCount = (value: Filter) =>
    (secrets ?? []).filter((secret) => matchesFilter(secret, value)).length;

  return (
    <section class="page" aria-labelledby="page-title">
      <PageHeader
        kicker="Secret inventory"
        title="Secrets"
        subtitle="Manage names, descriptions, folders and access rules. Values are write-only."
        titleRef={pageTitleRef}
        titleTabIndex={-1}
      >
        <button
          type="button"
          class="btn btn-primary"
          onClick={openCreate}
          disabled={busy || secrets === null}
        >
          New secret
        </button>
      </PageHeader>

      <div class="stack">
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

        {loadError ? (
          <div class="panel error-panel">
            <p class="error-banner" role="alert">
              {loadError}
            </p>
            <button
              type="button"
              class="btn"
              onClick={() => setAttempt((value) => value + 1)}
            >
              Retry
            </button>
          </div>
        ) : secrets === null ? (
          <p class="loading-state" role="status">
            Loading secrets…
          </p>
        ) : (
          <>
            <datalist id="secret-folder-options">
              {folderSuggestions.map((folder) => (
                <option key={folder} value={folder} />
              ))}
            </datalist>
            {createForm && (
              <section class="panel form-panel" aria-labelledby="new-secret-title">
                <div class="section-head">
                  <div>
                    <h2 id="new-secret-title" class="section-title">
                      New secret
                    </h2>
                    <p class="section-sub">
                      Provide either a local value or a Bitwarden reference.
                    </p>
                  </div>
                </div>
                <form class="form" onSubmit={submitCreate}>
                  <div class="form-grid">
                    <div class="field">
                      <label for="new-secret-name">Secret name</label>
                      <input
                        id="new-secret-name"
                        type="text"
                        value={createForm.name}
                        onInput={(event) =>
                          setCreateForm((previous) =>
                            previous ? { ...previous, name: event.currentTarget.value } : previous
                          )
                        }
                      />
                    </div>
                    <div class="field">
                      <label for="new-secret-folder">Folder</label>
                      <input
                        id="new-secret-folder"
                        type="text"
                        list="secret-folder-options"
                        placeholder="Root (leave empty) or path"
                        value={createForm.folder}
                        onInput={(event) =>
                          setCreateForm((previous) =>
                            previous
                              ? { ...previous, folder: event.currentTarget.value }
                              : previous
                          )
                        }
                      />
                    </div>
                    <div class="field">
                      <label for="new-secret-approval">Approval</label>
                      <select
                        id="new-secret-approval"
                        value={createForm.approval}
                        onChange={(event) =>
                          setCreateForm((previous) =>
                            previous
                              ? {
                                  ...previous,
                                  approval: event.currentTarget.value as Approval,
                                }
                              : previous
                          )
                        }
                      >
                        {(Object.keys(APPROVAL_LABELS) as Approval[]).map((approval) => (
                          <option key={approval} value={approval}>
                            {APPROVAL_LABELS[approval]}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div class="field">
                      <label for="new-secret-description">Description</label>
                      <input
                        id="new-secret-description"
                        type="text"
                        value={createForm.description}
                        onInput={(event) =>
                          setCreateForm((previous) =>
                            previous
                              ? { ...previous, description: event.currentTarget.value }
                              : previous
                          )
                        }
                      />
                    </div>
                    <div class="field">
                      <label for="new-secret-value">Secret value</label>
                      <input
                        id="new-secret-value"
                        type="password"
                        autocomplete="new-password"
                        value={createForm.value}
                        onInput={(event) =>
                          setCreateForm((previous) =>
                            previous
                              ? { ...previous, value: event.currentTarget.value }
                              : previous
                          )
                        }
                      />
                    </div>
                    <div class="field">
                      <label for="new-secret-bw-ref">Bitwarden reference</label>
                      <input
                        id="new-secret-bw-ref"
                        type="text"
                        placeholder="bw:item/field"
                        value={createForm.bwRef}
                        onInput={(event) =>
                          setCreateForm((previous) =>
                            previous
                              ? { ...previous, bwRef: event.currentTarget.value }
                              : previous
                          )
                        }
                      />
                    </div>
                  </div>
                  <p class="hint">
                    Provide either a secret value or a Bitwarden reference. The value is
                    write-only and is never displayed again.
                  </p>
                  <div class="form-actions">
                    <button type="submit" class="btn btn-primary" disabled={busy}>
                      Create secret
                    </button>
                    <button
                      type="button"
                      class="btn btn-ghost"
                      onClick={() => {
                        setCreateForm(null);
                        setError(null);
                      }}
                      disabled={busy}
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              </section>
            )}

            <div class="toolbar">
              <div class="search">
                <svg
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="1.7"
                  aria-hidden="true"
                >
                  <circle cx="11" cy="11" r="6" />
                  <path d="M16 16l4 4" />
                </svg>
                <label class="sr-only" for="secrets-search">
                  Search secrets
                </label>
                <input
                  id="secrets-search"
                  type="search"
                  placeholder="Search secrets, descriptions, folders…"
                  value={query}
                  onInput={(event) => setQuery(event.currentTarget.value)}
                />
              </div>
              <div class="field folder-filter-field">
                <label class="sr-only" for="secrets-folder-filter">
                  Filter by folder
                </label>
                <select
                  id="secrets-folder-filter"
                  value={folderFilter}
                  onChange={(event) => setFolderFilter(event.currentTarget.value)}
                >
                  {filterFolderOptions.map((folderOption) => (
                    <option key={folderOption} value={folderOption}>
                      {folderOption === "" ? "All folders" : folderOption}
                    </option>
                  ))}
                </select>
              </div>
              <div class="filter-group" role="group" aria-label="Filter secrets">
                {FILTERS.map((item) => (
                  <button
                    key={item.value}
                    type="button"
                    class="filter-btn"
                    aria-pressed={filter === item.value}
                    onClick={() => setFilter(item.value)}
                  >
                    {item.label} {filterCount(item.value)}
                  </button>
                ))}
              </div>
            </div>

            {secrets.length === 0 ? (
              <p class="panel empty-state">
                No secrets yet. Use New secret to store your first secret.
              </p>
            ) : visibleSecrets.length === 0 ? (
              <p class="panel empty-state">No secrets match the current search and filters.</p>
            ) : (
              <div class="secrets-layout">
                <div class="section">
                  <div class="table-wrap">
                    <table class="table">
                      <thead>
                        <tr>
                          <th>Secret</th>
                          <th>Folder</th>
                          <th>Approval</th>
                          <th>Source</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visibleSecrets.map((secret) => (
                          <tr
                            key={secret.name}
                            class={selectedName === secret.name ? "row-selected" : undefined}
                          >
                            <td data-label="Secret">
                              <button
                                type="button"
                                class="table-link secret-name"
                                aria-pressed={selectedName === secret.name}
                                onClick={() => selectSecret(secret)}
                                disabled={busy}
                              >
                                {secret.name}
                              </button>
                              <span class="secret-desc">
                                {secret.description || "No description"}
                              </span>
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
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                {selected && detail && (
                  <section class="detail-panel" aria-labelledby="secret-detail-title">
                    <div class="detail-head">
                      <div>
                        <h2 id="secret-detail-title" class="detail-name">
                          {selected.name}
                        </h2>
                        <p class="detail-desc">{selected.description || "No description"}</p>
                      </div>
                      <button
                        type="button"
                        class="close"
                        aria-label="Close details"
                        onClick={closeDetails}
                        disabled={busy}
                      >
                        ×
                      </button>
                    </div>
                    <form class="form" onSubmit={submitDetail}>
                      <div class="field">
                        <label for="detail-folder">Folder</label>
                        <input
                          id="detail-folder"
                          type="text"
                          list="secret-folder-options"
                          placeholder="Root (leave empty) or path"
                          value={detail.folder}
                          disabled={busy}
                          onInput={(event) =>
                            setDetail((previous) =>
                              previous
                                ? { ...previous, folder: event.currentTarget.value }
                                : previous
                            )
                          }
                        />
                      </div>
                      <div class="field">
                        <label for="detail-approval">Approval</label>
                        <select
                          id="detail-approval"
                          value={detail.approval}
                          disabled={busy}
                          onChange={(event) =>
                            setDetail((previous) =>
                              previous
                                ? {
                                    ...previous,
                                    approval: event.currentTarget.value as Approval,
                                  }
                                : previous
                            )
                          }
                        >
                          {(Object.keys(APPROVAL_LABELS) as Approval[]).map((approval) => (
                            <option key={approval} value={approval}>
                              {APPROVAL_LABELS[approval]}
                            </option>
                          ))}
                        </select>
                      </div>
                      <div class="field">
                        <label>Source</label>
                        <div class="source-static">
                          <span
                            class={`source-${
                              selected.source === "local" ? "local" : "bw"
                            }`}
                          >
                            {SOURCE_LABELS[selected.source]}
                          </span>
                          <span class="source-detail">
                            {selected.source === "local"
                              ? "XChaCha20-Poly1305"
                              : "Bitwarden reference"}
                          </span>
                        </div>
                      </div>
                      <div class="field">
                        <label for="detail-description">Description</label>
                        <input
                          id="detail-description"
                          type="text"
                          value={detail.description}
                          disabled={busy}
                          onInput={(event) =>
                            setDetail((previous) =>
                              previous
                                ? { ...previous, description: event.currentTarget.value }
                                : previous
                            )
                          }
                        />
                      </div>
                      <div class="secret-state">
                        <div class="state-title">
                          <svg
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="1.8"
                            aria-hidden="true"
                          >
                            <path d="M7 11V8a5 5 0 0 1 10 0v3" />
                            <rect x="5" y="11" width="14" height="10" rx="2" />
                          </svg>
                          Value is write-only
                        </div>
                        <p>
                          The UI never reads or displays this value. Replacing it sends a new
                          value once over localhost, and the vault encrypts it on disk.
                        </p>
                      </div>
                      <div class="detail-actions">
                        <button type="submit" class="btn" disabled={busy}>
                          Save changes
                        </button>
                        <button
                          type="button"
                          class="btn btn-primary"
                          onClick={openReplace}
                          disabled={busy}
                        >
                          Replace value
                        </button>
                        <button
                          type="button"
                          class="btn btn-danger"
                          onClick={() => openDelete(selected)}
                          disabled={busy}
                        >
                          Delete secret
                        </button>
                      </div>
                    </form>

                    {replaceForm && (
                      <form
                        class="form replace-form"
                        aria-labelledby="replace-value-title"
                        onSubmit={submitReplaceForm}
                      >
                        <h3 id="replace-value-title">Replace value for {selected.name}</h3>
                        <div class="form-grid">
                          <div class="field">
                            <label for="replace-secret-value">New secret value</label>
                            <input
                              id="replace-secret-value"
                              type="password"
                              autocomplete="new-password"
                              value={replaceForm.value}
                              onInput={(event) =>
                                setReplaceForm((previous) =>
                                  previous
                                    ? { ...previous, value: event.currentTarget.value }
                                    : previous
                                )
                              }
                            />
                          </div>
                          <div class="field">
                            <label for="replace-secret-bw-ref">Bitwarden reference</label>
                            <input
                              id="replace-secret-bw-ref"
                              type="text"
                              placeholder="bw:item/field"
                              value={replaceForm.bwRef}
                              onInput={(event) =>
                                setReplaceForm((previous) =>
                                  previous
                                    ? { ...previous, bwRef: event.currentTarget.value }
                                    : previous
                                )
                              }
                            />
                          </div>
                        </div>
                        <p class="hint">
                          Provide exactly one source. The replacement value is write-only.
                        </p>
                        <div class="form-actions">
                          <button type="submit" class="btn btn-primary" disabled={busy}>
                            Replace secret value
                          </button>
                          <button
                            type="button"
                            class="btn btn-ghost"
                            onClick={() => {
                              setReplaceForm(null);
                              setError(null);
                            }}
                            disabled={busy}
                          >
                            Cancel
                          </button>
                        </div>
                      </form>
                    )}
                  </section>
                )}
              </div>
            )}
          </>
        )}
      </div>

      {deleteTarget && (
        <ConfirmDialog
          title={`Delete secret "${deleteTarget.name}"?`}
          confirmLabel="Delete secret"
          busy={busy}
          error={dialogError}
          fallbackFocus={() => pageTitleRef.current}
          onConfirm={confirmDeleteSecret}
          onCancel={() => {
            if (busy) return;
            setDeleteTarget(null);
            setDialogError(null);
          }}
        >
          <p>This removes the secret from the vault and cannot be undone.</p>
        </ConfirmDialog>
      )}

      {confirmReplace && selected && (
        <ConfirmDialog
          title={`Replace value for "${selected.name}"?`}
          confirmLabel="Replace value"
          busy={busy}
          error={dialogError}
          fallbackFocus={() => pageTitleRef.current}
          onConfirm={confirmReplaceValue}
          onCancel={() => {
            if (busy) return;
            setConfirmReplace(false);
            setDialogError(null);
          }}
        >
          <p>This overwrites the stored value. The previous value cannot be recovered.</p>
        </ConfirmDialog>
      )}
    </section>
  );
}

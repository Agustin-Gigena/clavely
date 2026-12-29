import { useEffect, useRef, useState } from "preact/hooks";
import { createKey, deleteKey, grantKey, listKeys, revokeKey, rotateKey } from "../api/client";
import type { ApiKeySummary, GrantInput } from "../api/types";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { TokenModal } from "../components/TokenModal";

interface ScopeState {
  secrets: string[];
  folders: string[];
}

interface CreateState extends ScopeState {
  name: string;
}

function describeError(error: unknown, nextStep: string): string {
  const raw = error instanceof Error && error.message ? error.message : "Request failed";
  return `${raw.replace(/[.!?]+$/, "")}. ${nextStep}`;
}

function formatTimestamp(seconds: number): string {
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) return String(seconds);
  return `${date.toISOString().replace("T", " ").slice(0, 19)} UTC`;
}

function displayFolder(folder: string): string {
  return folder === "" ? "Root" : folder;
}

function emptyScope(): ScopeState {
  return { secrets: [""], folders: [""] };
}

function emptyCreate(): CreateState {
  return { name: "", secrets: [""], folders: [""] };
}

function normalizeScope(scope: ScopeState): GrantInput | null {
  const secrets = scope.secrets.map((value) => value.trim()).filter((value) => value !== "");
  const folders = scope.folders.map((value) => value.trim()).filter((value) => value !== "");
  if (secrets.length === 0 && folders.length === 0) return null;
  return { secrets, folders };
}

function upsertKey(list: ApiKeySummary[], key: ApiKeySummary): ApiKeySummary[] {
  return list
    .filter((item) => item.name !== key.name)
    .concat(key)
    .sort((a, b) => a.name.localeCompare(b.name));
}

function ScopeFields({
  idPrefix,
  context,
  secrets,
  folders,
  disabled,
  onChange,
}: {
  idPrefix: string;
  context: string;
  secrets: string[];
  folders: string[];
  disabled: boolean;
  onChange: (next: ScopeState) => void;
}) {
  const renderGroup = (kind: "secret" | "folder") => {
    const values = kind === "secret" ? secrets : folders;
    const title = kind === "secret" ? "Secrets" : "Folders";
    const singular = kind === "secret" ? "Secret" : "Folder";

    const update = (index: number, value: string) => {
      const next = values.map((item, current) => (current === index ? value : item));
      onChange(kind === "secret" ? { secrets: next, folders } : { secrets, folders: next });
    };
    const remove = (index: number) => {
      const next = values.filter((_, current) => current !== index);
      onChange(kind === "secret" ? { secrets: next, folders } : { secrets, folders: next });
    };
    const add = () => {
      const next = [...values, ""];
      onChange(kind === "secret" ? { secrets: next, folders } : { secrets, folders: next });
    };

    return (
      <fieldset class="scope-group">
        <legend>{title}</legend>
        {values.length === 0 ? (
          <p class="hint">No {title.toLowerCase()} added.</p>
        ) : (
          <div class="scope-list">
            {values.map((value, index) => (
              <div class="scope-row" key={index}>
                <div class="field">
                  <label for={`${idPrefix}-${kind}-${index}`}>
                    {context} {singular.toLowerCase()} {index + 1}
                  </label>
                  <input
                    id={`${idPrefix}-${kind}-${index}`}
                    type="text"
                    value={value}
                    disabled={disabled}
                    onInput={(event) => update(index, event.currentTarget.value)}
                  />
                </div>
                <button
                  type="button"
                  class="btn btn-ghost"
                  onClick={() => remove(index)}
                  disabled={disabled}
                  aria-label={`Remove ${context.toLowerCase()} ${singular.toLowerCase()} ${index + 1}`}
                >
                  Remove
                </button>
              </div>
            ))}
          </div>
        )}
        <div class="form-actions">
          <button type="button" class="btn" onClick={add} disabled={disabled}>
            Add {singular.toLowerCase()}
          </button>
        </div>
      </fieldset>
    );
  };

  return (
    <div class="scope-fields">
      {renderGroup("secret")}
      {renderGroup("folder")}
    </div>
  );
}

export function ApiKeysPage() {
  const [keys, setKeys] = useState<ApiKeySummary[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  const [selectedName, setSelectedName] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [createForm, setCreateForm] = useState<CreateState>(emptyCreate);
  const [createError, setCreateError] = useState<string | null>(null);
  const [grantForm, setGrantForm] = useState<ScopeState>(emptyScope);
  const [revokeForm, setRevokeForm] = useState<ScopeState>(emptyScope);

  const [rotateTarget, setRotateTarget] = useState<ApiKeySummary | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<ApiKeySummary | null>(null);
  const [tokenModal, setTokenModal] = useState<{ keyName: string; token: string } | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [dialogError, setDialogError] = useState<string | null>(null);
  const pageTitleRef = useRef<HTMLHeadingElement>(null);
  const createNameRef = useRef<HTMLInputElement>(null);
  const createDialogRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let active = true;
    setLoadError(null);
    listKeys().then(
      (keyList) => {
        if (active) setKeys(keyList);
      },
      (loadFailure: unknown) => {
        if (active) setLoadError(describeError(loadFailure, "Check the server and try again."));
      }
    );
    return () => {
      active = false;
    };
  }, [attempt]);

  useEffect(() => {
    if (createOpen) createNameRef.current?.focus();
  }, [createOpen]);

  const selected = keys?.find((key) => key.name === selectedName) ?? null;

  const selectKey = (key: ApiKeySummary) => {
    if (busy) return;
    setSelectedName(key.name);
    setGrantForm(emptyScope());
    setRevokeForm(emptyScope());
    setRotateTarget(null);
    setDeleteTarget(null);
    setDialogError(null);
    setError(null);
    setNotice(null);
  };

  const openCreate = () => {
    if (busy) return;
    setCreateOpen(true);
    setCreateForm(emptyCreate());
    setCreateError(null);
    setError(null);
    setNotice(null);
  };

  const closeCreate = () => {
    if (busy) return;
    setCreateOpen(false);
    setCreateError(null);
  };

  const handleCreateKeyDown = (event: KeyboardEvent) => {
    if (event.key === "Escape") {
      if (!busy) {
        event.preventDefault();
        closeCreate();
      }
      return;
    }
    if (event.key !== "Tab") return;
    const container = createDialogRef.current;
    if (!container) return;
    const focusable = Array.from(
      container.querySelectorAll<HTMLElement>(
        'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
      )
    );
    if (focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    const active = document.activeElement;
    if (event.shiftKey) {
      if (active === first || !container.contains(active)) {
        event.preventDefault();
        last.focus();
      }
    } else if (active === last || !container.contains(active)) {
      event.preventDefault();
      first.focus();
    }
  };

  const submitCreate = async (event: Event) => {
    event.preventDefault();
    if (busy) return;
    const name = createForm.name.trim();
    if (name === "") {
      setCreateError("Key name is required. Enter a name and try again.");
      return;
    }
    const scope = normalizeScope(createForm);
    if (!scope) {
      setCreateError("Add at least one secret or folder grant. Enter a grant and try again.");
      return;
    }
    setBusy(true);
    setCreateError(null);
    setError(null);
    setNotice(null);
    try {
      const result = await createKey({
        name,
        secrets: scope.secrets ?? [],
        folders: scope.folders ?? [],
      });
      setKeys((previous) => upsertKey(previous ?? [], result.key));
      setCreateOpen(false);
      setCreateForm(emptyCreate());
      setTokenModal({ keyName: result.key.name, token: result.token });
      setNotice(`Created API key "${result.key.name}".`);
    } catch (createFailure) {
      setCreateError(
        describeError(createFailure, "Check the key name and grants and try again.")
      );
    } finally {
      setBusy(false);
    }
  };

  const submitGrant = async (event: Event) => {
    event.preventDefault();
    if (!selected || busy) return;
    const scope = normalizeScope(grantForm);
    if (!scope) {
      setError("Add at least one secret or folder grant. Enter a grant and try again.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await grantKey(selected.name, scope);
      setKeys((previous) => upsertKey(previous ?? [], updated));
      setGrantForm(emptyScope());
      setNotice(`Granted access for "${updated.name}".`);
    } catch (grantFailure) {
      setError(describeError(grantFailure, "Check the grants and try again."));
    } finally {
      setBusy(false);
    }
  };

  const submitRevoke = async (event: Event) => {
    event.preventDefault();
    if (!selected || busy) return;
    const scope = normalizeScope(revokeForm);
    if (!scope) {
      setError("Add at least one secret or folder grant. Enter a grant and try again.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await revokeKey(selected.name, scope);
      setKeys((previous) => upsertKey(previous ?? [], updated));
      setRevokeForm(emptyScope());
      setNotice(`Revoked access for "${updated.name}".`);
    } catch (revokeFailure) {
      setError(describeError(revokeFailure, "Check the grants and try again."));
    } finally {
      setBusy(false);
    }
  };

  const openRotate = (key: ApiKeySummary) => {
    setRotateTarget(key);
    setDeleteTarget(null);
    setDialogError(null);
    setError(null);
    setNotice(null);
  };

  const confirmRotate = async () => {
    if (!rotateTarget || busy) return;
    const name = rotateTarget.name;
    setBusy(true);
    setDialogError(null);
    setError(null);
    setNotice(null);
    try {
      const result = await rotateKey(name);
      setKeys((previous) => upsertKey(previous ?? [], result.key));
      setRotateTarget(null);
      setTokenModal({ keyName: result.key.name, token: result.token });
      setNotice(`Rotated API key "${result.key.name}".`);
    } catch (rotateFailure) {
      setDialogError(describeError(rotateFailure, "Close the dialog and try again."));
    } finally {
      setBusy(false);
    }
  };

  const openDelete = (key: ApiKeySummary) => {
    setDeleteTarget(key);
    setRotateTarget(null);
    setDialogError(null);
    setError(null);
    setNotice(null);
  };

  const confirmDelete = async () => {
    if (!deleteTarget || busy) return;
    const name = deleteTarget.name;
    setBusy(true);
    setDialogError(null);
    setError(null);
    setNotice(null);
    try {
      await deleteKey(name);
      setKeys((previous) => (previous ?? []).filter((key) => key.name !== name));
      if (selectedName === name) {
        setSelectedName(null);
        setGrantForm(emptyScope());
        setRevokeForm(emptyScope());
      }
      setDeleteTarget(null);
      setNotice(`Deleted API key "${name}".`);
    } catch (deleteFailure) {
      setDialogError(describeError(deleteFailure, "Close the dialog and try again."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section class="page" aria-labelledby="page-title">
      <div class="page-header">
        <div>
          <h1 id="page-title" ref={pageTitleRef} tabIndex={-1}>
            API keys
          </h1>
          <p class="page-subtitle">
            Scoped tokens. Tokens are shown once at creation and never listed.
          </p>
        </div>
        <button
          type="button"
          class="btn btn-primary"
          onClick={openCreate}
          disabled={busy || keys === null}
        >
          New key
        </button>
      </div>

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
        ) : keys === null ? (
          <p class="loading-state" role="status">
            Loading API keys…
          </p>
        ) : keys.length === 0 ? (
          <p class="panel empty-state">No API keys yet. Use New key to create one.</p>
        ) : (
          <div class="secrets-layout">
            <div class="panel table-panel">
              <div class="table-wrap">
                <table class="table">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Created</th>
                      <th>Secrets</th>
                      <th>Folders</th>
                    </tr>
                  </thead>
                  <tbody>
                    {keys.map((key) => (
                      <tr
                        key={key.name}
                        class={selectedName === key.name ? "row-selected" : undefined}
                      >
                        <td>
                          <button
                            type="button"
                            class="table-link"
                            aria-pressed={selectedName === key.name}
                            onClick={() => selectKey(key)}
                            disabled={busy}
                          >
                            {key.name}
                          </button>
                        </td>
                        <td>{formatTimestamp(key.created_at)}</td>
                        <td>{key.secrets.length > 0 ? key.secrets.join(", ") : "—"}</td>
                        <td>
                          {key.folders.length > 0
                            ? key.folders.map(displayFolder).join(", ")
                            : "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {selected && (
              <section class="panel detail-panel" aria-labelledby="key-detail-title">
                <div class="panel-header">
                  <h2 id="key-detail-title">{selected.name}</h2>
                  <span class="badge">
                    {selected.secrets.length + selected.folders.length} grants
                  </span>
                </div>
                <p class="summary-line">Created {formatTimestamp(selected.created_at)}</p>
                <p class="summary-line">
                  Secrets: {selected.secrets.length > 0 ? selected.secrets.join(", ") : "None"}
                </p>
                <p class="summary-line">
                  Folders:{" "}
                  {selected.folders.length > 0
                    ? selected.folders.map(displayFolder).join(", ")
                    : "None"}
                </p>

                <form class="form" onSubmit={submitGrant} aria-labelledby="grant-title">
                  <h3 id="grant-title">Grant access</h3>
                  <ScopeFields
                    idPrefix="grant"
                    context="Grant"
                    secrets={grantForm.secrets}
                    folders={grantForm.folders}
                    disabled={busy}
                    onChange={setGrantForm}
                  />
                  <div class="form-actions">
                    <button type="submit" class="btn btn-primary" disabled={busy}>
                      Grant access
                    </button>
                  </div>
                </form>

                <form class="form" onSubmit={submitRevoke} aria-labelledby="revoke-title">
                  <h3 id="revoke-title">Revoke access</h3>
                  <ScopeFields
                    idPrefix="revoke"
                    context="Revoke"
                    secrets={revokeForm.secrets}
                    folders={revokeForm.folders}
                    disabled={busy}
                    onChange={setRevokeForm}
                  />
                  <div class="form-actions">
                    <button type="submit" class="btn" disabled={busy}>
                      Revoke access
                    </button>
                  </div>
                </form>

                <div class="form-actions">
                  <button
                    type="button"
                    class="btn"
                    onClick={() => openRotate(selected)}
                    disabled={busy}
                  >
                    Rotate key
                  </button>
                  <button
                    type="button"
                    class="btn btn-danger"
                    onClick={() => openDelete(selected)}
                    disabled={busy}
                  >
                    Delete key
                  </button>
                </div>
              </section>
            )}
          </div>
        )}
      </div>

      {createOpen && (
        <div class="dialog-backdrop">
          <div
            ref={createDialogRef}
            class="dialog dialog-wide"
            role="dialog"
            aria-modal="true"
            aria-labelledby="create-key-title"
            onKeyDown={handleCreateKeyDown}
          >
            <h2 id="create-key-title" class="dialog-title">
              New API key
            </h2>
            <form class="form" onSubmit={submitCreate}>
              <div class="field">
                <label for="create-key-name">Key name</label>
                <input
                  ref={createNameRef}
                  id="create-key-name"
                  type="text"
                  value={createForm.name}
                  disabled={busy}
                  onInput={(event) =>
                    setCreateForm((previous) => ({
                      ...previous,
                      name: event.currentTarget.value,
                    }))
                  }
                />
              </div>
              <ScopeFields
                idPrefix="create"
                context="New key"
                secrets={createForm.secrets}
                folders={createForm.folders}
                disabled={busy}
                onChange={(next) => setCreateForm((previous) => ({ ...previous, ...next }))}
              />
              <p class="hint">Use / for the root folder grant.</p>
              {createError && (
                <p class="error-banner" role="alert">
                  {createError}
                </p>
              )}
              <div class="dialog-actions">
                <button type="button" class="btn btn-ghost" onClick={closeCreate} disabled={busy}>
                  Cancel
                </button>
                <button type="submit" class="btn btn-primary" disabled={busy}>
                  Create key
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {rotateTarget && (
        <ConfirmDialog
          title={`Rotate key "${rotateTarget.name}"?`}
          confirmLabel="Rotate key"
          busy={busy}
          error={dialogError}
          fallbackFocus={() => pageTitleRef.current}
          onConfirm={confirmRotate}
          onCancel={() => {
            if (busy) return;
            setRotateTarget(null);
            setDialogError(null);
          }}
        >
          <p>
            This replaces the current token immediately. The old token stops working; the new
            token is shown once.
          </p>
        </ConfirmDialog>
      )}

      {deleteTarget && (
        <ConfirmDialog
          title={`Delete API key "${deleteTarget.name}"?`}
          confirmLabel="Delete key"
          busy={busy}
          error={dialogError}
          fallbackFocus={() => pageTitleRef.current}
          onConfirm={confirmDelete}
          onCancel={() => {
            if (busy) return;
            setDeleteTarget(null);
            setDialogError(null);
          }}
        >
          <p>This removes the key and its grants immediately and cannot be undone.</p>
        </ConfirmDialog>
      )}

      {tokenModal && (
        <TokenModal
          keyName={tokenModal.keyName}
          token={tokenModal.token}
          onClose={() => setTokenModal(null)}
        />
      )}
    </section>
  );
}

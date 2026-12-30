import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import {
  createKey,
  deleteKey,
  getFolders,
  grantKey,
  listKeys,
  revokeKey,
  rotateKey,
} from "../api/client";
import type { ApiKeySummary, FolderSummary, GrantInput } from "../api/types";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { PageHeader } from "../components/PageHeader";
import { TokenModal } from "../components/TokenModal";
import { buildFolderTree } from "../folderTree";
import type { FolderNode } from "../folderTree";

interface ScopeState {
  secrets: string[];
  folders: string[];
}

interface CreateState extends ScopeState {
  name: string;
}

interface SecretOption {
  name: string;
  folder: string;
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

function RemoveIcon() {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="1.8"
      stroke-linecap="round"
      aria-hidden="true"
    >
      <path d="M7 7l10 10M17 7L7 17" />
    </svg>
  );
}

function emptyScope(): ScopeState {
  return { secrets: [], folders: [] };
}

function emptyCreate(): CreateState {
  return { name: "", secrets: [], folders: [] };
}

function normalizeScope(scope: ScopeState): GrantInput | null {
  const secrets = Array.from(new Set(scope.secrets));
  const folders = Array.from(new Set(scope.folders));
  if (secrets.length === 0 && folders.length === 0) return null;
  return { secrets, folders };
}

function secretOptions(summaries: FolderSummary[]): SecretOption[] {
  const byName = new Map<string, string>();
  summaries.forEach((summary) => {
    summary.secrets.forEach((name) => byName.set(name, summary.folder));
  });
  return Array.from(byName, ([name, folder]) => ({ name, folder })).sort((a, b) =>
    a.name.localeCompare(b.name)
  );
}

function toggleValue(values: string[], value: string): string[] {
  return values.includes(value)
    ? values.filter((item) => item !== value)
    : [...values, value];
}

function folderSubtree(node: FolderNode, folder: string): string[] {
  if (node.folder === folder) {
    return [
      node.folder,
      ...node.children.flatMap((child) => folderSubtree(child, child.folder)),
    ];
  }
  for (const child of node.children) {
    const subtree = folderSubtree(child, folder);
    if (subtree.length > 0) return subtree;
  }
  return [];
}

function ancestorFolders(folder: string): string[] {
  const segments = folder.split("/");
  const ancestors = [""];
  for (let i = 1; i < segments.length; i += 1) {
    ancestors.push(segments.slice(0, i).join("/"));
  }
  return ancestors;
}

function toggleFolderValues(
  folderTree: FolderNode,
  selected: string[],
  folder: string
): string[] {
  const subtree = folderSubtree(folderTree, folder);
  if (selected.includes(folder)) {
    const ancestors = ancestorFolders(folder);
    return selected.filter((item) => !subtree.includes(item) && !ancestors.includes(item));
  }
  return Array.from(new Set([...selected, ...subtree]));
}

function sameValues(left: string[], right: string[]): boolean {
  if (left.length !== right.length) return false;
  const set = new Set(left);
  return right.every((value) => set.has(value));
}

function filterFolderTree(node: FolderNode, query: string): FolderNode | null {
  if (query === "") return node;
  const matches = displayFolder(node.folder).toLowerCase().includes(query);
  const children = node.children
    .map((child) => filterFolderTree(child, query))
    .filter((child): child is FolderNode => child !== null);
  if (!matches && children.length === 0) return null;
  return { ...node, children: matches ? node.children : children };
}

function upsertKey(list: ApiKeySummary[], key: ApiKeySummary): ApiKeySummary[] {
  return list
    .filter((item) => item.name !== key.name)
    .concat(key)
    .sort((a, b) => a.name.localeCompare(b.name));
}

function FilterableDropdown({
  context,
  label,
  placeholder,
  selectedLabels,
  disabled,
  children,
}: {
  context: string;
  label: string;
  placeholder: string;
  selectedLabels: string[];
  disabled: boolean;
  children: (filter: string) => ComponentChildren;
}) {
  const [open, setOpen] = useState(false);
  const [filter, setFilter] = useState("");
  const [menuPosition, setMenuPosition] = useState<{
    left: number;
    width: number;
    top?: number;
    bottom?: number;
    maxHeight: number;
  } | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const menuId = `scope-menu-${context.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-${label.toLowerCase()}`;

  const updatePosition = () => {
    const rect = inputRef.current?.getBoundingClientRect();
    if (!rect) return;
    const margin = 8;
    const gap = 4;
    const width = Math.min(Math.max(rect.width, 240), window.innerWidth - margin * 2);
    const left = Math.min(Math.max(rect.left, margin), window.innerWidth - margin - width);
    const spaceBelow = window.innerHeight - rect.bottom - margin - gap;
    const spaceAbove = rect.top - margin - gap;
    const openAbove = spaceBelow < 180 && spaceAbove > spaceBelow;
    const maxHeight = Math.max(120, Math.min(280, openAbove ? spaceAbove : spaceBelow));
    setMenuPosition(
      openAbove
        ? {
            left,
            width,
            bottom: window.innerHeight - rect.top + gap,
            maxHeight,
          }
        : {
            left,
            width,
            top: rect.bottom + gap,
            maxHeight,
          }
    );
  };

  useEffect(() => {
    if (!open) return;
    updatePosition();
    const handlePointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
        setFilter("");
      }
    };
    const handleLayout = () => updatePosition();
    document.addEventListener("mousedown", handlePointerDown);
    window.addEventListener("resize", handleLayout);
    window.addEventListener("scroll", handleLayout, true);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      window.removeEventListener("resize", handleLayout);
      window.removeEventListener("scroll", handleLayout, true);
    };
  }, [open]);

  const openMenu = () => {
    if (disabled || open) return;
    setFilter("");
    updatePosition();
    setOpen(true);
  };

  const close = () => {
    setOpen(false);
    setFilter("");
  };

  const summary = selectedLabels.length > 0 ? selectedLabels.join(", ") : "";
  const placeholderText =
    open && selectedLabels.length > 0
      ? `${selectedLabels.length} selected — filter`
      : placeholder;

  return (
    <div
      class="scope-field"
      ref={containerRef}
      onKeyDown={(event) => {
        if (event.key === "Escape" && open) {
          event.preventDefault();
          event.stopPropagation();
          close();
        }
      }}
    >
      <input
        ref={inputRef}
        type="text"
        class="scope-select-input"
        role="combobox"
        aria-autocomplete="list"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={`${context} ${label.toLowerCase()}`}
        autoComplete="off"
        spellcheck={false}
        disabled={disabled}
        placeholder={placeholderText}
        value={open ? filter : summary}
        onFocus={openMenu}
        onClick={openMenu}
        onInput={(event) => {
          if (!open) setOpen(true);
          setFilter(event.currentTarget.value);
        }}
      />
      <span class="scope-field-label">{label}</span>
      <span class="scope-select-arrow" aria-hidden="true">
        ▾
      </span>
      {open && (
        <div
          id={menuId}
          class="scope-select-menu"
          role="listbox"
          aria-multiselectable="true"
          aria-label={`${context} ${label.toLowerCase()}`}
          style={
            menuPosition
              ? {
                  left: `${menuPosition.left}px`,
                  width: `${menuPosition.width}px`,
                  maxHeight: `${menuPosition.maxHeight}px`,
                  ...(menuPosition.top !== undefined
                    ? { top: `${menuPosition.top}px` }
                    : { bottom: `${menuPosition.bottom ?? 0}px` }),
                }
              : undefined
          }
        >
          {children(filter)}
        </div>
      )}
    </div>
  );
}

function SecretOptions({
  context,
  options,
  selected,
  disabled,
  filter,
  onToggle,
}: {
  context: string;
  options: SecretOption[];
  selected: string[];
  disabled: boolean;
  filter: string;
  onToggle: (name: string) => void;
}) {
  if (options.length === 0) {
    return (
      <p class="hint scope-select-empty">No secrets available yet. Create a secret first.</p>
    );
  }
  const query = filter.trim().toLowerCase();
  const visible =
    query === ""
      ? options
      : options.filter(
          (secret) =>
            secret.name.toLowerCase().includes(query) ||
            displayFolder(secret.folder).toLowerCase().includes(query)
        );
  if (visible.length === 0) {
    return <p class="hint scope-select-empty">No matches.</p>;
  }
  return (
    <>
      {visible.map((secret) => {
        const isSelected = selected.includes(secret.name);
        return (
          <button
            key={secret.name}
            type="button"
            class={`scope-option${isSelected ? " is-selected" : ""}`}
            role="option"
            aria-selected={isSelected}
            aria-label={`${context} secret ${secret.name}`}
            disabled={disabled}
            onMouseDown={(event) => event.preventDefault()}
            onClick={() => onToggle(secret.name)}
          >
            <span class="scope-option-check" aria-hidden="true">
              {isSelected ? "✓" : ""}
            </span>
            <span class="scope-option-label">{secret.name}</span>
            {secret.folder !== "" && (
              <span class="scope-option-meta">{secret.folder}</span>
            )}
          </button>
        );
      })}
    </>
  );
}

function FolderTreeOptions({
  node,
  context,
  selected,
  disabled,
  onToggle,
}: {
  node: FolderNode;
  context: string;
  selected: string[];
  disabled: boolean;
  onToggle: (folder: string) => void;
}) {
  const path = displayFolder(node.folder);
  const isSelected = selected.includes(node.folder);
  return (
    <li class="scope-tree-node" role="none">
      <button
        type="button"
        class={`scope-option${isSelected ? " is-selected" : ""}`}
        role="option"
        aria-selected={isSelected}
        aria-label={`${context} folder ${path}`}
        disabled={disabled}
        onMouseDown={(event) => event.preventDefault()}
        onClick={() => onToggle(node.folder)}
      >
        <span class="scope-option-check" aria-hidden="true">
          {isSelected ? "✓" : ""}
        </span>
        <span class="scope-option-label">{node.label}</span>
      </button>
      {node.children.length > 0 && (
        <ul class="scope-tree" role="group">
          {node.children.map((child) => (
            <FolderTreeOptions
              key={child.folder}
              node={child}
              context={context}
              selected={selected}
              disabled={disabled}
              onToggle={onToggle}
            />
          ))}
        </ul>
      )}
    </li>
  );
}

function ScopeFields({
  context,
  selectedSecrets,
  selectedFolders,
  availableSecrets,
  availableFolders,
  disabled,
  onChange,
  showHint = true,
  addMode = false,
}: {
  context: string;
  selectedSecrets: string[];
  selectedFolders: string[];
  availableSecrets: SecretOption[];
  availableFolders: FolderSummary[];
  disabled: boolean;
  onChange: (next: ScopeState) => void;
  showHint?: boolean;
  addMode?: boolean;
}) {
  const folderTree = buildFolderTree(availableFolders);
  const toggleSecret = (name: string) => {
    onChange({
      secrets: toggleValue(selectedSecrets, name),
      folders: selectedFolders,
    });
  };
  const toggleFolder = (folder: string) => {
    onChange({
      secrets: selectedSecrets,
      folders: toggleFolderValues(folderTree, selectedFolders, folder),
    });
  };

  return (
    <div class="scope-fields">
      <FilterableDropdown
        context={context}
        label="Secrets"
        placeholder={addMode ? "Add secrets" : "Select secrets"}
        selectedLabels={addMode ? [] : selectedSecrets}
        disabled={disabled}
      >
        {(filter) => (
          <SecretOptions
            context={context}
            options={availableSecrets}
            selected={selectedSecrets}
            disabled={disabled}
            filter={filter}
            onToggle={toggleSecret}
          />
        )}
      </FilterableDropdown>
      <FilterableDropdown
        context={context}
        label="Folders"
        placeholder={addMode ? "Add folders" : "Select folders"}
        selectedLabels={addMode ? [] : selectedFolders.map(displayFolder)}
        disabled={disabled}
      >
        {(filter) => {
          const filteredTree = filterFolderTree(folderTree, filter.trim().toLowerCase());
          return filteredTree ? (
            <ul class="scope-tree" role="group">
              <FolderTreeOptions
                node={filteredTree}
                context={context}
                selected={selectedFolders}
                disabled={disabled}
                onToggle={toggleFolder}
              />
            </ul>
          ) : (
            <p class="hint scope-select-empty">No matches.</p>
          );
        }}
      </FilterableDropdown>
      {showHint && (
        <p class="hint scope-hint">
          Selecting a folder selects its subfolders. Root covers every folder.
        </p>
      )}
    </div>
  );
}

export function ApiKeysPage() {
  const [keys, setKeys] = useState<ApiKeySummary[] | null>(null);
  const [folders, setFolders] = useState<FolderSummary[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  const [selectedName, setSelectedName] = useState<string | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [createForm, setCreateForm] = useState<CreateState>(emptyCreate);
  const [createError, setCreateError] = useState<string | null>(null);
  const [accessForm, setAccessForm] = useState<ScopeState>(emptyScope);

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
    Promise.all([listKeys(), getFolders()]).then(
      ([keyList, folderList]) => {
        if (!active) return;
        setKeys(keyList);
        setFolders(folderList);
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
  const catalogFolders = folders ?? [];
  const availableSecrets = secretOptions(catalogFolders);
  const accessChanged =
    selected !== null &&
    (!sameValues(accessForm.secrets, selected.secrets) ||
      !sameValues(accessForm.folders, selected.folders));

  const selectKey = (key: ApiKeySummary) => {
    if (busy) return;
    setSelectedName(key.name);
    setAccessForm({ secrets: key.secrets, folders: key.folders });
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
      setCreateError("Select at least one secret or folder and try again.");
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

  const toggleDraftSecret = (name: string) => {
    setAccessForm((previous) => ({
      ...previous,
      secrets: toggleValue(previous.secrets, name),
    }));
  };

  const toggleDraftFolder = (folder: string) => {
    const folderTree = buildFolderTree(catalogFolders);
    setAccessForm((previous) => ({
      ...previous,
      folders: toggleFolderValues(folderTree, previous.folders, folder),
    }));
  };

  const submitAccess = async (event: Event) => {
    event.preventDefault();
    if (!selected || busy || !accessChanged) return;
    const addedSecrets = accessForm.secrets.filter((name) => !selected.secrets.includes(name));
    const removedSecrets = selected.secrets.filter((name) => !accessForm.secrets.includes(name));
    const addedFolders = accessForm.folders.filter((folder) => !selected.folders.includes(folder));
    const removedFolders = selected.folders.filter(
      (folder) => !accessForm.folders.includes(folder)
    );
    setBusy(true);
    setError(null);
    setNotice(null);
    let updated = selected;
    try {
      if (addedSecrets.length > 0 || addedFolders.length > 0) {
        updated = await grantKey(selected.name, {
          secrets: addedSecrets,
          folders: addedFolders,
        });
      }
      if (removedSecrets.length > 0 || removedFolders.length > 0) {
        updated = await revokeKey(selected.name, {
          secrets: removedSecrets,
          folders: removedFolders,
        });
      }
      setKeys((previous) => upsertKey(previous ?? [], updated));
      setAccessForm({ secrets: updated.secrets, folders: updated.folders });
      setNotice(`Saved access for "${updated.name}".`);
    } catch (saveFailure) {
      if (updated !== selected) {
        setKeys((previous) => upsertKey(previous ?? [], updated));
      }
      setError(describeError(saveFailure, "Check the access list and try again."));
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
        setAccessForm(emptyScope());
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
      <PageHeader
        kicker="Scoped access"
        title="API keys"
        subtitle="Scoped tokens. Tokens are shown once at creation and never listed."
        titleRef={pageTitleRef}
        titleTabIndex={-1}
      >
        <button
          type="button"
          class="btn btn-primary"
          onClick={openCreate}
          disabled={busy || keys === null}
        >
          New key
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
                        <td data-label="Name">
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
                        <td data-label="Created">{formatTimestamp(key.created_at)}</td>
                        <td data-label="Secrets">
                          {key.secrets.length > 0 ? key.secrets.join(", ") : "—"}
                        </td>
                        <td data-label="Folders">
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
                  <div class="detail-heading">
                    <h2 id="key-detail-title">{selected.name}</h2>
                    <p class="detail-meta">Created {formatTimestamp(selected.created_at)}</p>
                  </div>
                  <span class="badge badge-indigo">
                    {accessForm.secrets.length + accessForm.folders.length} grants
                  </span>
                </div>

                <form class="form detail-block" onSubmit={submitAccess} aria-labelledby="access-title">
                  <div class="detail-block-head">
                    <h3 id="access-title">Access</h3>
                    <p class="detail-hint">
                      Secrets and folders this key can use. Add or remove entries, then save.
                      Folders include their subfolders; Root covers every folder.
                    </p>
                  </div>

                  <div class="access-editor">
                    <div class="access-group">
                      <div class="access-group-head">
                        <span class="access-group-label">Secrets</span>
                        <span class="access-count">{accessForm.secrets.length}</span>
                      </div>
                      {accessForm.secrets.length > 0 ? (
                        <ul class="grant-chips" aria-label="Selected secrets">
                          {accessForm.secrets.map((secret) => (
                            <li key={secret} class="grant-chip chip-secret">
                              <span>{secret}</span>
                              <button
                                type="button"
                                class="chip-remove"
                                aria-label={`Remove secret ${secret}`}
                                onClick={() => toggleDraftSecret(secret)}
                                disabled={busy}
                              >
                                <RemoveIcon />
                              </button>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p class="empty-inline">No secrets selected.</p>
                      )}
                    </div>

                    <div class="access-group">
                      <div class="access-group-head">
                        <span class="access-group-label">Folders</span>
                        <span class="access-count">{accessForm.folders.length}</span>
                      </div>
                      {accessForm.folders.length > 0 ? (
                        <ul class="grant-chips" aria-label="Selected folders">
                          {accessForm.folders.map((folder) => (
                            <li key={folder} class="grant-chip chip-folder">
                              <span>{displayFolder(folder)}</span>
                              <button
                                type="button"
                                class="chip-remove"
                                aria-label={`Remove folder ${displayFolder(folder)}`}
                                onClick={() => toggleDraftFolder(folder)}
                                disabled={busy}
                              >
                                <RemoveIcon />
                              </button>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p class="empty-inline">No folders selected.</p>
                      )}
                    </div>

                    <ScopeFields
                      context="Key access"
                      addMode
                      selectedSecrets={accessForm.secrets}
                      selectedFolders={accessForm.folders}
                      availableSecrets={availableSecrets}
                      availableFolders={catalogFolders}
                      disabled={busy}
                      onChange={setAccessForm}
                      showHint={false}
                    />
                  </div>

                  <p
                    class={`detail-save-status${accessChanged ? " is-dirty" : ""}`}
                    role="status"
                  >
                    {accessChanged
                      ? "You have unsaved access changes."
                      : "Access matches the saved grants."}
                  </p>
                  <div class="form-actions">
                    <button
                      type="submit"
                      class="btn btn-primary"
                      disabled={busy || !accessChanged}
                    >
                      Save changes
                    </button>
                  </div>
                </form>

                <div class="detail-block detail-danger">
                  <div class="detail-block-head">
                    <h3>Key actions</h3>
                    <p class="detail-hint">Rotate the token or remove this key permanently.</p>
                  </div>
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
                context="New key"
                selectedSecrets={createForm.secrets}
                selectedFolders={createForm.folders}
                availableSecrets={availableSecrets}
                availableFolders={catalogFolders}
                disabled={busy}
                onChange={(next) => setCreateForm((previous) => ({ ...previous, ...next }))}
              />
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

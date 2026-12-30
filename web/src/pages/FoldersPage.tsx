import { useEffect, useState } from "preact/hooks";
import { getFolders } from "../api/client";
import type { FolderSummary } from "../api/types";
import { PageHeader } from "../components/PageHeader";
import { buildFolderTree } from "../folderTree";
import type { FolderNode } from "../folderTree";

function describeError(error: unknown): string {
  const raw = error instanceof Error && error.message ? error.message : "Request failed";
  return `${raw.replace(/[.!?]+$/, "")}. Check the server and try again.`;
}

function folderHref(folder: string): string {
  return `/secrets?folder=${encodeURIComponent(folder)}`;
}

function navigateClick(
  event: MouseEvent,
  href: string,
  onNavigate: (href: string) => void
) {
  if (
    event.defaultPrevented ||
    event.button !== 0 ||
    event.metaKey ||
    event.ctrlKey ||
    event.shiftKey ||
    event.altKey
  ) {
    return;
  }
  event.preventDefault();
  onNavigate(href);
}

function FolderIcon() {
  return (
    <svg
      class="folder-icon"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="1.7"
      aria-hidden="true"
    >
      <path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />
    </svg>
  );
}

function ChevronIcon({ open }: { open: boolean }) {
  return (
    <svg
      class={`folder-chevron${open ? " is-open" : ""}`}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="1.8"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
    >
      <path d="M9 6l6 6-6 6" />
    </svg>
  );
}

function subtreeSecretCount(node: FolderNode): number {
  return (
    node.secrets.length +
    node.children.reduce((total, child) => total + subtreeSecretCount(child), 0)
  );
}

function FolderTreeItem({
  node,
  onNavigate,
  collapsed,
  onToggle,
}: {
  node: FolderNode;
  onNavigate: (href: string) => void;
  collapsed: Set<string>;
  onToggle: (folder: string) => void;
}) {
  const href = folderHref(node.folder);
  const secretCount = subtreeSecretCount(node);
  const hasChildren = node.children.length > 0;
  const open = !hasChildren || !collapsed.has(node.folder);
  return (
    <li class="folder-tree-item">
      <div class="folder-row">
        {hasChildren ? (
          <button
            type="button"
            class="folder-toggle"
            aria-expanded={open}
            aria-label={`${open ? "Collapse" : "Expand"} folder ${node.label}`}
            onClick={() => onToggle(node.folder)}
          >
            <ChevronIcon open={open} />
          </button>
        ) : (
          <span class="folder-toggle-spacer" aria-hidden="true" />
        )}
        <a
          href={href}
          class="table-link folder-link"
          onClick={(event) => navigateClick(event, href, onNavigate)}
        >
          <FolderIcon />
          <span>{node.label}</span>
        </a>
        <span class="badge folder-count">
          {secretCount} {secretCount === 1 ? "secret" : "secrets"}
        </span>
      </div>
      {open && secretCount > 0 && (
        <ul class="folder-secret-list" aria-label={`Secrets in ${node.label}`}>
          {node.secrets.map((secret) => (
            <li key={secret}>
              <span class="secret-chip">{secret}</span>
            </li>
          ))}
        </ul>
      )}
      {open && hasChildren && (
        <ul class="folder-tree">
          {node.children.map((child) => (
            <FolderTreeItem
              key={child.folder}
              node={child}
              onNavigate={onNavigate}
              collapsed={collapsed}
              onToggle={onToggle}
            />
          ))}
        </ul>
      )}
    </li>
  );
}

export function FoldersPage({ onNavigate }: { onNavigate: (href: string) => void }) {
  const [folders, setFolders] = useState<FolderSummary[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [collapsed, setCollapsed] = useState<Set<string>>(() => new Set());
  const toggleFolder = (folder: string) => {
    setCollapsed((previous) => {
      const next = new Set(previous);
      if (next.has(folder)) next.delete(folder);
      else next.add(folder);
      return next;
    });
  };

  useEffect(() => {
    let active = true;
    setLoadError(null);
    getFolders().then(
      (folderList) => {
        if (active) setFolders(folderList);
      },
      (error: unknown) => {
        if (active) setLoadError(describeError(error));
      }
    );
    return () => {
      active = false;
    };
  }, [attempt]);

  return (
    <section class="page" aria-labelledby="page-title">
      <PageHeader
        kicker="Vault structure"
        title="Folders"
        subtitle="Folder summaries grouped by path. Select a folder to view its secrets."
      />

      {loadError ? (
        <div class="panel error-panel">
          <p class="error-banner" role="alert">
            {loadError}
          </p>
          <button type="button" class="btn" onClick={() => setAttempt((value) => value + 1)}>
            Retry
          </button>
        </div>
      ) : folders === null ? (
        <p class="loading-state" role="status">
          Loading folders…
        </p>
      ) : folders.length === 0 ? (
        <p class="panel empty-state">
          No folders or secrets yet. Create a secret to organize it in a folder.
        </p>
      ) : (
        <div class="panel">
          <div class="section-head">
            <div>
              <h2 class="section-title">Folder tree</h2>
              <p class="section-sub">Paths are created by placing secrets in folders.</p>
            </div>
          </div>
          <ul class="folder-tree">
            <FolderTreeItem
              node={buildFolderTree(folders)}
              onNavigate={onNavigate}
              collapsed={collapsed}
              onToggle={toggleFolder}
            />
          </ul>
        </div>
      )}
    </section>
  );
}

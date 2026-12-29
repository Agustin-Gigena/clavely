import { useEffect, useState } from "preact/hooks";
import { getFolders } from "../api/client";
import type { FolderSummary } from "../api/types";
import { PageHeader } from "../components/PageHeader";

interface FolderNode {
  folder: string;
  label: string;
  secrets: string[];
  children: FolderNode[];
}

function describeError(error: unknown): string {
  const raw = error instanceof Error && error.message ? error.message : "Request failed";
  return `${raw.replace(/[.!?]+$/, "")}. Check the server and try again.`;
}

function folderHref(folder: string): string {
  return `/secrets?folder=${encodeURIComponent(folder)}`;
}

function buildFolderTree(summaries: FolderSummary[]): FolderNode {
  const nodes = new Map<string, FolderNode>();
  const ensure = (folder: string): FolderNode => {
    const existing = nodes.get(folder);
    if (existing) return existing;
    const segments = folder === "" ? [] : folder.split("/");
    const node: FolderNode = {
      folder,
      label: folder === "" ? "Root" : segments[segments.length - 1],
      secrets: [],
      children: [],
    };
    nodes.set(folder, node);
    if (segments.length > 0) {
      ensure(segments.slice(0, -1).join("/")).children.push(node);
    }
    return node;
  };
  const root = ensure("");
  summaries.forEach((summary) => {
    ensure(summary.folder).secrets = [...summary.secrets].sort((a, b) => a.localeCompare(b));
  });
  const sortChildren = (node: FolderNode) => {
    node.children.sort((a, b) => a.label.localeCompare(b.label));
    node.children.forEach(sortChildren);
  };
  sortChildren(root);
  return root;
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

function FolderTreeItem({
  node,
  onNavigate,
}: {
  node: FolderNode;
  onNavigate: (href: string) => void;
}) {
  const href = folderHref(node.folder);
  const secretCount = node.secrets.length;
  return (
    <li class="folder-tree-item">
      <div class="folder-row">
        <a
          href={href}
          class="table-link"
          onClick={(event) => navigateClick(event, href, onNavigate)}
        >
          {node.label}
        </a>
        <span class="badge">
          {secretCount} {secretCount === 1 ? "secret" : "secrets"}
        </span>
      </div>
      {secretCount > 0 && <p class="folder-secrets">{node.secrets.join(", ")}</p>}
      {node.children.length > 0 && (
        <ul class="folder-tree">
          {node.children.map((child) => (
            <FolderTreeItem key={child.folder} node={child} onNavigate={onNavigate} />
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
            <FolderTreeItem node={buildFolderTree(folders)} onNavigate={onNavigate} />
          </ul>
        </div>
      )}
    </section>
  );
}

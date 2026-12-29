import type { FolderSummary } from "./api/types";

export interface FolderNode {
  folder: string;
  label: string;
  secrets: string[];
  children: FolderNode[];
}

export function buildFolderTree(summaries: FolderSummary[]): FolderNode {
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

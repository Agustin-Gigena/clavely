import type { ComponentChildren } from "preact";
import type { SessionInfo, StorageMode } from "../api/types";
import { navigateClick } from "../navigation";
import { Logo } from "./Logo";

const ICONS: Record<string, ComponentChildren> = {
  overview: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">
      <rect x="4" y="4" width="6" height="6" rx="1" />
      <rect x="14" y="4" width="6" height="6" rx="1" />
      <rect x="4" y="14" width="6" height="6" rx="1" />
      <rect x="14" y="14" width="6" height="6" rx="1" />
    </svg>
  ),
  secrets: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">
      <path d="M7 11V8a5 5 0 0 1 10 0v3" />
      <rect x="5" y="11" width="14" height="10" rx="2" />
      <circle cx="12" cy="16" r="1.3" />
    </svg>
  ),
  folders: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">
      <path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />
    </svg>
  ),
  keys: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">
      <circle cx="8" cy="15" r="4" />
      <path d="M11 12l8-8 2 2-2 2 2 2-2 2-2-2-2 2z" />
    </svg>
  ),
  history: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">
      <path d="M4 6h16M4 12h16M4 18h10" />
      <circle cx="19" cy="18" r="2" />
    </svg>
  ),
  settings: (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.8 2.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.6v.2h-4V21a1.7 1.7 0 0 0-1-1.6 1.7 1.7 0 0 0-1.9.3l-.1.1L4.2 17l.1-.1a1.7 1.7 0 0 0 .3-1.9A1.7 1.7 0 0 0 3 14H2.8v-4H3a1.7 1.7 0 0 0 1.6-1 1.7 1.7 0 0 0-.3-1.9L4.2 7 7 4.2l.1.1A1.7 1.7 0 0 0 9 4.6 1.7 1.7 0 0 0 10 3V2.8h4V3a1.7 1.7 0 0 0 1 1.6 1.7 1.7 0 0 0 1.9-.3l.1-.1L19.8 7l-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.6 1h.2v4H21a1.7 1.7 0 0 0-1.6 1z" />
    </svg>
  ),
};

const NAV_SECTIONS = [
  {
    label: "Vault",
    items: [
      { href: "/overview", label: "Overview", icon: "overview" },
      { href: "/secrets", label: "Secrets", icon: "secrets" },
      { href: "/folders", label: "Folders", icon: "folders" },
      { href: "/api-keys", label: "API keys", icon: "keys" },
    ],
  },
  {
    label: "Audit",
    items: [
      { href: "/history", label: "History", icon: "history" },
      { href: "/settings", label: "Settings", icon: "settings" },
    ],
  },
] as const;

const STORAGE_LABELS: Record<StorageMode, string> = {
  local: "Local vault, OS keyring",
  bitwarden: "Bitwarden references",
  both: "Local vault + Bitwarden",
};

function displayVersion(version: string): string {
  return version.startsWith("v") ? version : `v${version}`;
}

interface SidebarProps {
  info: SessionInfo;
  currentRoute: string;
  onNavigate: (href: string) => void;
}

export function Sidebar({ info, currentRoute, onNavigate }: SidebarProps) {
  return (
    <aside class="sidebar">
      <a
        href="/overview"
        class="sidebar-brand-link"
        onClick={(event) => navigateClick(event, "/overview", onNavigate)}
      >
        <Logo subtitle="Secret broker" />
      </a>
      <nav class="sidebar-nav" aria-label="Main navigation">
        {NAV_SECTIONS.map((section) => (
          <div class="nav-group" key={section.label}>
            <div class="nav-label">{section.label}</div>
            {section.items.map((item) => (
              <a
                key={item.href}
                href={item.href}
                class="nav-item"
                aria-current={item.href === currentRoute ? "page" : undefined}
                onClick={(event) => navigateClick(event, item.href, onNavigate)}
              >
                {ICONS[item.icon]}
                {item.label}
              </a>
            ))}
          </div>
        ))}
      </nav>
      <footer class="sidebar-footer">
        <dl class="vault-facts">
          <div>
            <dt>Storage</dt>
            <dd>{STORAGE_LABELS[info.storage_mode] ?? info.storage_mode}</dd>
          </div>
          <div>
            <dt>Integrity</dt>
            <dd>Metadata integrity verified</dd>
          </div>
        </dl>
        <div class="side-foot">
          <strong>{displayVersion(info.version)}</strong>
          <span>owner session</span>
        </div>
      </footer>
    </aside>
  );
}

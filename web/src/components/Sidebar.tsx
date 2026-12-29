import type { SessionInfo } from "../api/types";
import { Logo } from "./Logo";

export const NAV_ITEMS = [
  { href: "/overview", label: "Overview" },
  { href: "/secrets", label: "Secrets" },
  { href: "/folders", label: "Folders" },
  { href: "/api-keys", label: "API keys" },
  { href: "/history", label: "History" },
  { href: "/settings", label: "Settings" },
] as const;

interface SidebarProps {
  info: SessionInfo;
  currentRoute: string;
  onNavigate: (href: string) => void;
}

export function Sidebar({ info, currentRoute, onNavigate }: SidebarProps) {
  const handleClick = (event: MouseEvent, href: string) => {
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
  };

  return (
    <aside class="sidebar">
      <a
        href="/overview"
        class="sidebar-brand-link"
        onClick={(event) => handleClick(event, "/overview")}
      >
        <Logo />
      </a>
      <nav class="sidebar-nav" aria-label="Primary">
        {NAV_ITEMS.map((item) => (
          <a
            key={item.href}
            href={item.href}
            class="nav-item"
            aria-current={item.href === currentRoute ? "page" : undefined}
            onClick={(event) => handleClick(event, item.href)}
          >
            {item.label}
          </a>
        ))}
      </nav>
      <footer class="sidebar-footer">
        <p class="sidebar-session">Owner session active</p>
        <p>Storage: {info.storage_mode}</p>
        <p>
          Version: <span class="mono">{info.version}</span>
        </p>
      </footer>
    </aside>
  );
}

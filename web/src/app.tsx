import { useCallback, useEffect, useState } from "preact/hooks";
import type { SessionInfo } from "./api/types";
import { SessionGate } from "./components/SessionGate";
import { Sidebar } from "./components/Sidebar";
import { ApiKeysPage } from "./pages/ApiKeysPage";
import { FoldersPage } from "./pages/FoldersPage";
import { HistoryPage } from "./pages/HistoryPage";
import { OverviewPage } from "./pages/OverviewPage";
import { SecretsPage } from "./pages/SecretsPage";
import { SettingsPage } from "./pages/SettingsPage";

interface LocationState {
  path: string;
  search: string;
}

function normalizePath(pathname: string): string {
  if (pathname === "" || pathname === "/") return "/overview";
  const trimmed = pathname.replace(/\/+$/, "");
  return trimmed === "" ? "/overview" : trimmed;
}

function readLocation(): LocationState {
  return {
    path: normalizePath(window.location.pathname),
    search: window.location.search,
  };
}

function folderFromSearch(search: string): string {
  return new URLSearchParams(search).get("folder") ?? "";
}

export function AppShell({ info }: { info: SessionInfo }) {
  const [location, setLocation] = useState<LocationState>(readLocation);

  useEffect(() => {
    const onPopState = () => setLocation(readLocation());
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const navigate = useCallback((href: string) => {
    const url = new URL(href, window.location.origin);
    const next = url.pathname + url.search + url.hash;
    const current = window.location.pathname + window.location.search + window.location.hash;
    if (next !== current) window.history.pushState(null, "", next);
    setLocation({ path: normalizePath(url.pathname), search: url.search });
  }, []);

  let content;
  if (location.path === "/overview") {
    content = <OverviewPage info={info} onNavigate={navigate} />;
  } else if (location.path === "/secrets") {
    content = <SecretsPage info={info} folder={folderFromSearch(location.search)} />;
  } else if (location.path === "/folders") {
    content = <FoldersPage onNavigate={navigate} />;
  } else if (location.path === "/api-keys") {
    content = <ApiKeysPage />;
  } else if (location.path === "/history") {
    content = <HistoryPage />;
  } else if (location.path === "/settings") {
    content = <SettingsPage info={info} />;
  } else {
    content = (
      <section class="page" aria-labelledby="page-title">
        <h1 id="page-title">Page not found</h1>
        <p class="page-placeholder">
          No screen is available at <code>{location.path}</code>.
        </p>
      </section>
    );
  }

  return (
    <div class="app-shell">
      <Sidebar info={info} currentRoute={location.path} onNavigate={navigate} />
      <main class="shell-main">{content}</main>
    </div>
  );
}

export function App() {
  return <SessionGate />;
}

import { useCallback, useEffect, useState } from "preact/hooks";
import type { SessionInfo } from "./api/types";
import { SessionGate } from "./components/SessionGate";
import { NAV_ITEMS, Sidebar } from "./components/Sidebar";
import { OverviewPage } from "./pages/OverviewPage";
import { SecretsPage } from "./pages/SecretsPage";

function normalizePath(pathname: string): string {
  if (pathname === "" || pathname === "/") return "/overview";
  const trimmed = pathname.replace(/\/+$/, "");
  return trimmed === "" ? "/overview" : trimmed;
}

export function AppShell({ info }: { info: SessionInfo }) {
  const [route, setRoute] = useState(() => normalizePath(window.location.pathname));

  useEffect(() => {
    const onPopState = () => setRoute(normalizePath(window.location.pathname));
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const navigate = useCallback((href: string) => {
    const url = new URL(href, window.location.origin);
    const next = url.pathname + url.search + url.hash;
    const current = window.location.pathname + window.location.search + window.location.hash;
    if (next !== current) window.history.pushState(null, "", next);
    setRoute(normalizePath(url.pathname));
  }, []);

  const page = NAV_ITEMS.find((item) => item.href === route);
  let content;
  if (route === "/overview") {
    content = <OverviewPage info={info} />;
  } else if (route === "/secrets") {
    content = <SecretsPage info={info} />;
  } else if (page) {
    content = (
      <section class="page" aria-labelledby="page-title">
        <h1 id="page-title">{page.label}</h1>
        <p class="page-placeholder">
          <code>{route}</code>
        </p>
      </section>
    );
  } else {
    content = (
      <section class="page" aria-labelledby="page-title">
        <h1 id="page-title">Page not found</h1>
        <p class="page-placeholder">
          No screen is available at <code>{route}</code>.
        </p>
      </section>
    );
  }

  return (
    <div class="app-shell">
      <Sidebar info={info} currentRoute={route} onNavigate={navigate} />
      <main class="shell-main">{content}</main>
    </div>
  );
}

export function App() {
  return <SessionGate />;
}

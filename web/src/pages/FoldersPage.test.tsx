import { cleanup, fireEvent, render, screen } from "@testing-library/preact";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { FolderSummary, SecretMetadata, SessionInfo } from "../api/types";
import { FoldersPage } from "./FoldersPage";
import { SecretsPage } from "./SecretsPage";

const api = vi.hoisted(() => ({
  getFolders: vi.fn(),
  listSecrets: vi.fn(),
  createSecret: vi.fn(),
  updateSecret: vi.fn(),
  deleteSecret: vi.fn(),
}));

vi.mock("../api/client", () => api);

const session: SessionInfo = {
  authenticated: true,
  csrf_token: "csrf",
  version: "0.1.0",
  storage_mode: "local",
  default_approval: "ask",
};

function metadata(name: string, folder: string): SecretMetadata {
  return {
    name,
    description: "",
    folder,
    approval: "ask",
    source: "local",
    bw_ref: null,
  };
}

beforeEach(() => {
  api.getFolders.mockReset();
  api.listSecrets.mockReset();
  window.history.replaceState({}, "", "/");
});

afterEach(() => {
  cleanup();
  window.history.replaceState({}, "", "/");
});

describe("FoldersPage", () => {
  test("renders folders hierarchically and navigates with an encoded folder query", async () => {
    const folders: FolderSummary[] = [
      { folder: "", secrets: ["root-secret"] },
      { folder: "work", secrets: ["work-secret"] },
      { folder: "work/clients", secrets: ["client-secret"] },
    ];
    api.getFolders.mockResolvedValue(folders);
    const onNavigate = vi.fn();

    render(<FoldersPage onNavigate={onNavigate} />);

    const clientsLink = await screen.findByRole("link", { name: "clients" });
    expect(clientsLink.getAttribute("href")).toBe("/secrets?folder=work%2Fclients");
    expect(screen.getByRole("link", { name: "Root" }).getAttribute("href")).toBe(
      "/secrets?folder="
    );
    expect(screen.getByRole("link", { name: "work" })).toBeTruthy();
    expect(screen.getByText("client-secret")).toBeTruthy();

    fireEvent.click(clientsLink);
    expect(onNavigate).toHaveBeenCalledWith("/secrets?folder=work%2Fclients");
  });

  test("collapses and expands nested folders", async () => {
    api.getFolders.mockResolvedValue([
      { folder: "work", secrets: ["work-secret"] },
      { folder: "work/clients", secrets: ["client-secret"] },
    ]);

    render(<FoldersPage onNavigate={vi.fn()} />);

    await screen.findByRole("link", { name: "clients" });
    expect(screen.getByText("client-secret")).toBeTruthy();
    expect(screen.getByText("work-secret")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Root" }).closest(".folder-row")?.textContent).toContain(
      "2 secrets"
    );
    expect(screen.getByRole("link", { name: "work" }).closest(".folder-row")?.textContent).toContain(
      "2 secrets"
    );

    fireEvent.click(screen.getByRole("button", { name: "Collapse folder work" }));
    expect(screen.queryByText("client-secret")).toBeNull();
    expect(screen.queryByText("work-secret")).toBeNull();
    expect(screen.getByRole("button", { name: "Expand folder work" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Expand folder work" }));
    expect(screen.getByText("client-secret")).toBeTruthy();
    expect(screen.getByText("work-secret")).toBeTruthy();
  });

  test("SecretsPage initializes its folder filter from the query string", async () => {
    window.history.replaceState({}, "", "/secrets?folder=work");
    api.listSecrets.mockResolvedValue([
      metadata("root-secret", ""),
      metadata("work-secret", "work"),
      metadata("client-secret", "work/clients"),
      metadata("other-secret", "other"),
    ]);

    render(<SecretsPage info={session} />);

    await screen.findByRole("button", { name: "work-secret" });
    expect(screen.getByRole("button", { name: "client-secret" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "root-secret" })).toBeNull();
    expect(screen.queryByRole("button", { name: "other-secret" })).toBeNull();
    expect((screen.getByLabelText("Filter by folder") as HTMLSelectElement).value).toBe("work");
  });
});

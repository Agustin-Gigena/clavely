import { cleanup, fireEvent, render, screen } from "@testing-library/preact";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { SessionInfo } from "../api/types";
import { OverviewPage } from "./OverviewPage";

const api = vi.hoisted(() => ({
  listSecrets: vi.fn(),
  getFolders: vi.fn(),
  listKeys: vi.fn(),
  getHistory: vi.fn(),
}));

vi.mock("../api/client", () => api);

const session: SessionInfo = {
  authenticated: true,
  csrf_token: "csrf",
  version: "0.6.0",
  storage_mode: "local",
  default_approval: "ask",
};

beforeEach(() => {
  api.listSecrets.mockReset().mockResolvedValue([
    {
      name: "OPENAI_API_KEY",
      description: "OpenAI API key",
      folder: "work",
      approval: "ask",
      source: "local",
      bw_ref: null,
    },
  ]);
  api.getFolders.mockReset().mockResolvedValue([{ folder: "work", secrets: ["OPENAI_API_KEY"] }]);
  api.listKeys.mockReset().mockResolvedValue([
    { name: "agent-cursor", created_at: 1700000000, secrets: ["OPENAI_API_KEY"], folders: [] },
  ]);
  api.getHistory.mockReset().mockResolvedValue([
    { secret: "OPENAI_API_KEY", api_key: "agent-cursor", used_at: 1700000000 },
  ]);
});

afterEach(() => {
  cleanup();
});

describe("OverviewPage", () => {
  test("renders the summary, secrets table, API key list and recent usage", async () => {
    render(<OverviewPage info={session} onNavigate={vi.fn()} />);

    expect(screen.getByText("Owner console")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Vault overview" })).toBeTruthy();

    expect((await screen.findAllByText("OPENAI_API_KEY")).length).toBeGreaterThanOrEqual(3);
    expect(screen.getByText("OpenAI API key")).toBeTruthy();
    expect(screen.getByText("work")).toBeTruthy();
    expect(screen.getAllByText("agent-cursor")).toHaveLength(2);
    expect(screen.getByText("2023-11-14 22:13:20 UTC")).toBeTruthy();
    const summary = document.querySelector(".summary")?.textContent ?? "";
    expect(summary).toMatch(/1\s*secret/);
    expect(summary).toMatch(/1\s*folder/);
    expect(summary).toMatch(/1\s*API key/);
  });

  test("header actions navigate to the secrets and API keys screens", async () => {
    const onNavigate = vi.fn();
    render(<OverviewPage info={session} onNavigate={onNavigate} />);

    await screen.findAllByText("OPENAI_API_KEY");
    fireEvent.click(screen.getByRole("link", { name: "New secret" }));
    expect(onNavigate).toHaveBeenCalledWith("/secrets");

    fireEvent.click(screen.getByRole("link", { name: "Create API key" }));
    expect(onNavigate).toHaveBeenCalledWith("/api-keys");
  });
});

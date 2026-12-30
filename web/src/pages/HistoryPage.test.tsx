import { cleanup, fireEvent, render, screen, within } from "@testing-library/preact";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { FolderSummary, UsageRecord } from "../api/types";
import { HistoryPage } from "./HistoryPage";

const api = vi.hoisted(() => ({
  getHistory: vi.fn(),
  getFolders: vi.fn(),
}));

vi.mock("../api/client", () => api);

const folders: FolderSummary[] = [
  { folder: "", secrets: ["DEPLOY_TOKEN"] },
  { folder: "work", secrets: [] },
  { folder: "work/ai", secrets: ["OPENAI_API_KEY"] },
];

const entries: UsageRecord[] = [
  { secret: "OPENAI_API_KEY", api_key: "agent-cursor", used_at: 1700000000 },
  { secret: "DEPLOY_TOKEN", api_key: null, used_at: 1700086400 },
  { secret: "OPENAI_API_KEY", api_key: "agent-ci", used_at: 1700259200 },
];

beforeEach(() => {
  api.getHistory.mockReset().mockResolvedValue(entries);
  api.getFolders.mockReset().mockResolvedValue(folders);
});

afterEach(() => {
  cleanup();
});

describe("HistoryPage", () => {
  test("filters by secret, folder, API key, and UTC date range", async () => {
    render(<HistoryPage />);

    await screen.findByRole("table");
    expect(screen.getByText(/Showing/).textContent).toContain("3");

    fireEvent.change(screen.getByLabelText("Filter by secret"), {
      target: { value: "OPENAI_API_KEY" },
    });
    let table = screen.getByRole("table");
    expect(within(table).queryByText("DEPLOY_TOKEN")).toBeNull();
    expect(within(table).getAllByText("OPENAI_API_KEY")).toHaveLength(2);

    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    fireEvent.change(screen.getByLabelText("Filter by folder"), {
      target: { value: "work" },
    });
    table = screen.getByRole("table");
    expect(within(table).queryByText("DEPLOY_TOKEN")).toBeNull();
    expect(within(table).getAllByText("OPENAI_API_KEY")).toHaveLength(2);

    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    fireEvent.change(screen.getByLabelText("Filter by API key"), {
      target: { value: "__owner__" },
    });
    table = screen.getByRole("table");
    expect(within(table).getByText("DEPLOY_TOKEN")).toBeTruthy();
    expect(within(table).queryByText("agent-cursor")).toBeNull();
    expect(within(table).queryByText("agent-ci")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    fireEvent.change(screen.getByLabelText("From date (UTC)"), {
      target: { value: "2023-11-15" },
    });
    table = screen.getByRole("table");
    expect(within(table).queryByText("2023-11-14 22:13:20 UTC")).toBeNull();
    expect(within(table).getByText("DEPLOY_TOKEN")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("To date (UTC)"), {
      target: { value: "2023-11-15" },
    });
    table = screen.getByRole("table");
    expect(within(table).queryByText("2023-11-17 22:13:20 UTC")).toBeNull();
    expect(within(table).getByText("DEPLOY_TOKEN")).toBeTruthy();
    expect(within(table).queryByText("OPENAI_API_KEY")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(screen.getByText(/Showing/).textContent).toContain("3");
  });

  test("shows a filter-specific empty state", async () => {
    render(<HistoryPage />);
    await screen.findByRole("table");

    fireEvent.change(screen.getByLabelText("Filter by folder"), {
      target: { value: "/" },
    });
    let table = screen.getByRole("table");
    expect(within(table).getByText("DEPLOY_TOKEN")).toBeTruthy();
    expect(within(table).queryByText("OPENAI_API_KEY")).toBeNull();

    fireEvent.change(screen.getByLabelText("From date (UTC)"), {
      target: { value: "2030-01-01" },
    });
    expect(screen.getByText("No usage matches the current filters.")).toBeTruthy();
  });
});

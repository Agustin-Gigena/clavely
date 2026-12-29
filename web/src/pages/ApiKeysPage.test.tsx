import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/preact";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { ApiKeySummary } from "../api/types";
import { ApiKeysPage } from "./ApiKeysPage";

const api = vi.hoisted(() => ({
  listKeys: vi.fn(),
  createKey: vi.fn(),
  grantKey: vi.fn(),
  revokeKey: vi.fn(),
  rotateKey: vi.fn(),
  deleteKey: vi.fn(),
}));

vi.mock("../api/client", () => api);

function keySummary(overrides: Partial<ApiKeySummary> = {}): ApiKeySummary {
  return {
    name: "agent",
    created_at: 1700000000,
    secrets: ["openai"],
    folders: ["ai"],
    ...overrides,
  };
}

let writeText = vi.fn();

beforeEach(() => {
  api.listKeys.mockReset().mockResolvedValue([keySummary()]);
  api.createKey.mockReset();
  api.grantKey.mockReset();
  api.revokeKey.mockReset();
  api.rotateKey.mockReset();
  api.deleteKey.mockReset().mockResolvedValue(undefined);
  writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText },
  });
  window.localStorage.clear();
  window.sessionStorage.clear();
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("ApiKeysPage", () => {
  test("creating a key shows the token once and never logs or persists it", async () => {
    const token = `clv_${"a".repeat(64)}`;
    const created = keySummary({ name: "ci", secrets: ["openai", "github"] });
    api.listKeys.mockResolvedValue([
      { ...keySummary(), token: "clv_listed_token_leak", token_hash: "hash_leak" } as ApiKeySummary,
    ]);
    api.createKey.mockResolvedValue({ key: created, token });
    const consoleSpies = (["log", "info", "warn", "error"] as const).map((name) =>
      vi.spyOn(console, name).mockImplementation(() => {})
    );

    render(<ApiKeysPage />);

    await screen.findByRole("button", { name: "agent" });
    expect(screen.queryByText(/clv_listed_token_leak/)).toBeNull();
    expect(screen.queryByText(/hash_leak/)).toBeNull();
    expect(screen.queryByText(token)).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "New key" }));
    fireEvent.input(screen.getByLabelText("Key name"), { target: { value: "ci" } });
    fireEvent.input(screen.getByLabelText("New key secret 1"), {
      target: { value: "openai" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add secret" }));
    fireEvent.input(screen.getByLabelText("New key secret 2"), {
      target: { value: "github" },
    });
    fireEvent.input(screen.getByLabelText("New key folder 1"), { target: { value: "ai" } });
    fireEvent.click(screen.getByRole("button", { name: "Create key" }));

    await waitFor(() =>
      expect(api.createKey).toHaveBeenCalledWith({
        name: "ci",
        secrets: ["openai", "github"],
        folders: ["ai"],
      })
    );

    await screen.findByRole("heading", { name: "API key token" });
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(token)).toBeTruthy();
    expect(within(dialog).getByText(/shown only once/i)).toBeTruthy();
    expect(screen.getAllByText(token)).toHaveLength(1);

    fireEvent.click(within(dialog).getByRole("button", { name: "Copy" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(token));
    await waitFor(() => expect(within(dialog).getByRole("status")).toBeTruthy());

    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
    for (const spy of consoleSpies) {
      const leaked = spy.mock.calls.flat().some((arg) => String(arg).includes(token));
      expect(leaked).toBe(false);
    }

    fireEvent.click(within(dialog).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(screen.queryByText(token)).toBeNull();
    expect(screen.queryByText(/clv_listed_token_leak/)).toBeNull();
  });

  test("rotate requires confirmation and shows only the new token", async () => {
    const oldToken = `clv_${"b".repeat(64)}`;
    const newToken = `clv_${"c".repeat(64)}`;
    api.rotateKey.mockResolvedValue({ key: keySummary(), token: newToken });

    render(<ApiKeysPage />);

    fireEvent.click(await screen.findByRole("button", { name: "agent" }));
    expect(screen.queryByText(oldToken)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Rotate key" }));

    expect(api.rotateKey).not.toHaveBeenCalled();
    const confirmDialog = screen.getByRole("dialog");
    expect(within(confirmDialog).getByText(/rotate key "agent"/i)).toBeTruthy();

    fireEvent.click(within(confirmDialog).getByRole("button", { name: "Rotate key" }));
    await waitFor(() => expect(api.rotateKey).toHaveBeenCalledWith("agent"));

    await screen.findByRole("heading", { name: "API key token" });
    const tokenDialog = screen.getByRole("dialog");
    expect(within(tokenDialog).getByText(newToken)).toBeTruthy();
    expect(screen.queryByText(oldToken)).toBeNull();

    fireEvent.click(within(tokenDialog).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByText(newToken)).toBeNull());
  });

  test("delete requires confirmation before removing the key", async () => {
    render(<ApiKeysPage />);

    fireEvent.click(await screen.findByRole("button", { name: "agent" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete key" }));

    expect(api.deleteKey).not.toHaveBeenCalled();
    let dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/delete api key "agent"/i)).toBeTruthy();

    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(api.deleteKey).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Delete key" }));
    dialog = screen.getByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete key" }));

    await waitFor(() => expect(api.deleteKey).toHaveBeenCalledWith("agent"));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await waitFor(() => expect(screen.queryByRole("button", { name: "agent" })).toBeNull());
    expect(screen.getByText(/No API keys yet/i)).toBeTruthy();
  });

  test("grant and revoke submit trimmed grants and update the selected key", async () => {
    api.grantKey.mockResolvedValue(keySummary({ secrets: ["openai", "github"] }));
    api.revokeKey.mockResolvedValue(keySummary({ secrets: ["openai"] }));

    render(<ApiKeysPage />);

    fireEvent.click(await screen.findByRole("button", { name: "agent" }));
    fireEvent.input(screen.getByLabelText("Grant secret 1"), {
      target: { value: " github " },
    });
    fireEvent.click(screen.getByRole("button", { name: "Grant access" }));

    await waitFor(() =>
      expect(api.grantKey).toHaveBeenCalledWith("agent", { secrets: ["github"], folders: [] })
    );
    await waitFor(() => expect(screen.getByText("Secrets: openai, github")).toBeTruthy());

    fireEvent.input(screen.getByLabelText("Revoke secret 1"), {
      target: { value: "github" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Revoke access" }));

    await waitFor(() =>
      expect(api.revokeKey).toHaveBeenCalledWith("agent", { secrets: ["github"], folders: [] })
    );
    await waitFor(() => expect(screen.getByText("Secrets: openai")).toBeTruthy());
  });
});

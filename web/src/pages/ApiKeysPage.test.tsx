import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/preact";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { ApiKeySummary, FolderSummary } from "../api/types";
import { ApiKeysPage } from "./ApiKeysPage";

const api = vi.hoisted(() => ({
  listKeys: vi.fn(),
  getFolders: vi.fn(),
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

const folderSummaries: FolderSummary[] = [
  { folder: "", secrets: ["root-secret"] },
  { folder: "ai", secrets: ["openai", "github"] },
  { folder: "ai/models", secrets: ["anthropic"] },
  { folder: "work/clients", secrets: ["client"] },
];

let writeText = vi.fn();

beforeEach(() => {
  api.listKeys.mockReset().mockResolvedValue([keySummary()]);
  api.getFolders.mockReset().mockResolvedValue(folderSummaries);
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
    fireEvent.click(screen.getByRole("combobox", { name: "New key secrets" }));
    fireEvent.click(screen.getByRole("option", { name: "New key secret openai" }));
    fireEvent.click(screen.getByRole("option", { name: "New key secret github" }));
    fireEvent.click(screen.getByRole("combobox", { name: "New key folders" }));
    fireEvent.click(screen.getByRole("option", { name: "New key folder ai" }));
    fireEvent.click(screen.getByRole("button", { name: "Create key" }));

    await waitFor(() =>
      expect(api.createKey).toHaveBeenCalledWith({
        name: "ci",
        secrets: ["openai", "github"],
        folders: ["ai", "ai/models"],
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

  test("editing the access list adds and removes grants and saves changes", async () => {
    api.grantKey.mockResolvedValue(keySummary({ secrets: ["openai", "github"], folders: ["ai"] }));
    api.revokeKey.mockResolvedValue(keySummary({ secrets: ["openai"], folders: ["ai"] }));

    render(<ApiKeysPage />);

    fireEvent.click(await screen.findByRole("button", { name: "agent" }));
    expect(screen.getByRole("button", { name: "Save changes" }).hasAttribute("disabled")).toBe(
      true
    );

    fireEvent.click(screen.getByRole("combobox", { name: "Key access secrets" }));
    fireEvent.click(screen.getByRole("option", { name: "Key access secret github" }));
    expect(screen.getByLabelText("Selected secrets").textContent).toContain("github");
    expect(screen.getByRole("button", { name: "Save changes" }).hasAttribute("disabled")).toBe(
      false
    );
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() =>
      expect(api.grantKey).toHaveBeenCalledWith("agent", {
        secrets: ["github"],
        folders: [],
      })
    );
    await waitFor(() => {
      expect(screen.getByLabelText("Selected secrets").textContent).toContain("github");
      expect(screen.getByRole("button", { name: "Save changes" }).hasAttribute("disabled")).toBe(
        true
      );
    });

    fireEvent.click(screen.getByRole("button", { name: "Remove secret github" }));
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() =>
      expect(api.revokeKey).toHaveBeenCalledWith("agent", {
        secrets: ["github"],
        folders: [],
      })
    );
    await waitFor(() => {
      expect(screen.getByLabelText("Selected secrets").textContent).toContain("openai");
      expect(screen.getByLabelText("Selected secrets").textContent).not.toContain("github");
    });
  });

  test("renders folders and subfolders as a selectable tree", async () => {
    const token = `clv_${"d".repeat(64)}`;
    api.createKey.mockResolvedValue({
      key: keySummary({ name: "nested", secrets: ["openai"], folders: ["ai", "ai/models"] }),
      token,
    });

    render(<ApiKeysPage />);

    await screen.findByRole("button", { name: "agent" });
    fireEvent.click(screen.getByRole("button", { name: "New key" }));
    fireEvent.input(screen.getByLabelText("Key name"), { target: { value: "nested" } });

    fireEvent.click(screen.getByRole("combobox", { name: "New key secrets" }));
    fireEvent.click(screen.getByRole("option", { name: "New key secret openai" }));
    fireEvent.click(screen.getByRole("combobox", { name: "New key folders" }));
    const root = screen.getByRole("option", { name: "New key folder Root" });
    const ai = screen.getByRole("option", { name: "New key folder ai" });
    const models = screen.getByRole("option", { name: "New key folder ai/models" });
    const rootItem = root.closest("li");
    const aiItem = ai.closest("li");
    const modelsItem = models.closest("li");
    expect(rootItem).not.toBeNull();
    expect(aiItem).not.toBeNull();
    expect(modelsItem).not.toBeNull();
    expect(rootItem!.contains(aiItem!)).toBe(true);
    expect(aiItem!.contains(modelsItem!)).toBe(true);

    expect(root.getAttribute("aria-selected")).toBe("false");
    expect(ai.getAttribute("aria-selected")).toBe("false");
    expect(models.getAttribute("aria-selected")).toBe("false");

    fireEvent.click(ai);
    expect(ai.getAttribute("aria-selected")).toBe("true");
    expect(models.getAttribute("aria-selected")).toBe("true");
    expect(root.getAttribute("aria-selected")).toBe("false");

    fireEvent.click(models);
    expect(ai.getAttribute("aria-selected")).toBe("false");
    expect(models.getAttribute("aria-selected")).toBe("false");

    fireEvent.click(ai);
    fireEvent.click(screen.getByRole("button", { name: "Create key" }));

    await waitFor(() =>
      expect(api.createKey).toHaveBeenCalledWith({
        name: "nested",
        secrets: ["openai"],
        folders: ["ai", "ai/models"],
      })
    );
  });

  test("selecting Root selects every folder and unselecting a child clears its ancestors", async () => {
    render(<ApiKeysPage />);

    await screen.findByRole("button", { name: "agent" });
    fireEvent.click(screen.getByRole("button", { name: "New key" }));
    fireEvent.click(screen.getByRole("combobox", { name: "New key folders" }));
    const root = screen.getByRole("option", { name: "New key folder Root" });
    const ai = screen.getByRole("option", { name: "New key folder ai" });
    const models = screen.getByRole("option", { name: "New key folder ai/models" });
    const work = screen.getByRole("option", { name: "New key folder work" });
    const clients = screen.getByRole("option", { name: "New key folder work/clients" });

    fireEvent.click(root);
    for (const option of [root, ai, models, work, clients]) {
      expect(option.getAttribute("aria-selected")).toBe("true");
    }

    fireEvent.click(models);
    expect(root.getAttribute("aria-selected")).toBe("false");
    expect(ai.getAttribute("aria-selected")).toBe("false");
    expect(models.getAttribute("aria-selected")).toBe("false");
    expect(work.getAttribute("aria-selected")).toBe("true");
    expect(clients.getAttribute("aria-selected")).toBe("true");
  });

  test("filters dropdown options and keeps folder ancestors in the tree", async () => {
    render(<ApiKeysPage />);

    await screen.findByRole("button", { name: "agent" });
    fireEvent.click(screen.getByRole("button", { name: "New key" }));

    const secretInput = screen.getByRole("combobox", { name: "New key secrets" });
    fireEvent.click(secretInput);
    fireEvent.input(secretInput, { target: { value: "git" } });
    expect(screen.getByRole("option", { name: "New key secret github" })).toBeTruthy();
    expect(screen.queryByRole("option", { name: "New key secret openai" })).toBeNull();

    const folderInput = screen.getByRole("combobox", { name: "New key folders" });
    fireEvent.click(folderInput);
    fireEvent.input(folderInput, { target: { value: "models" } });
    expect(screen.getByRole("option", { name: "New key folder ai" })).toBeTruthy();
    expect(screen.getByRole("option", { name: "New key folder ai/models" })).toBeTruthy();
    expect(screen.queryByRole("option", { name: "New key folder work" })).toBeNull();
  });

  test("Escape closes the dropdown without closing the key dialog", async () => {
    render(<ApiKeysPage />);

    await screen.findByRole("button", { name: "agent" });
    fireEvent.click(screen.getByRole("button", { name: "New key" }));
    const secretsInput = screen.getByRole("combobox", { name: "New key secrets" });
    fireEvent.click(secretsInput);
    expect(screen.getByRole("listbox", { name: "New key secrets" })).toBeTruthy();

    fireEvent.keyDown(secretsInput, { key: "Escape" });

    expect(screen.queryByRole("listbox", { name: "New key secrets" })).toBeNull();
    expect(screen.getByRole("dialog")).toBeTruthy();
  });
});

import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/preact";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { SecretMetadata, SessionInfo } from "../api/types";
import { SecretsPage } from "./SecretsPage";

const api = vi.hoisted(() => ({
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

function metadata(overrides: Partial<SecretMetadata> = {}): SecretMetadata {
  return {
    name: "openai",
    description: "API credentials",
    folder: "ai",
    approval: "ask",
    source: "local",
    bw_ref: null,
    ...overrides,
  };
}

beforeEach(() => {
  api.listSecrets.mockReset().mockResolvedValue([metadata()]);
  api.createSecret.mockReset();
  api.updateSecret.mockReset();
  api.deleteSecret.mockReset().mockResolvedValue(undefined);
});

afterEach(() => {
  cleanup();
});

describe("SecretsPage", () => {
  test("lists metadata without rendering secret values and opens a password create form", async () => {
    const leaked = { ...metadata(), value: "server-leaked-secret" } as SecretMetadata;
    api.listSecrets.mockResolvedValue([leaked]);

    render(<SecretsPage info={session} />);

    const nameButton = await screen.findByRole("button", { name: "openai" });
    const row = nameButton.closest("tr");
    expect(row).not.toBeNull();
    expect(within(row!).getByText("API credentials")).toBeTruthy();
    expect(within(row!).getByText("ai")).toBeTruthy();
    expect(within(row!).getByText("Ask")).toBeTruthy();
    expect(within(row!).getByText("Local")).toBeTruthy();
    expect(screen.queryByText("server-leaked-secret")).toBeNull();
    expect(screen.queryByLabelText(/secret value/i)).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "New secret" }));

    const valueInput = screen.getByLabelText("Secret value") as HTMLInputElement;
    expect(valueInput.type).toBe("password");
    expect(valueInput.value).toBe("");
    expect(screen.getByLabelText("Bitwarden reference")).toBeTruthy();
    expect(screen.queryByText("server-leaked-secret")).toBeNull();
  });

  test("delete requires confirmation before calling deleteSecret", async () => {
    render(<SecretsPage info={session} />);

    fireEvent.click(await screen.findByRole("button", { name: "openai" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete secret" }));

    expect(api.deleteSecret).not.toHaveBeenCalled();
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/delete secret "openai"/i)).toBeTruthy();

    fireEvent.click(within(dialog).getByRole("button", { name: "Delete secret" }));

    await waitFor(() => expect(api.deleteSecret).toHaveBeenCalledWith("openai"));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  test("creation clears the secret value and keeps form data on API error", async () => {
    api.listSecrets.mockResolvedValue([]);
    api.createSecret.mockRejectedValue(new Error("network down"));

    render(<SecretsPage info={session} />);

    fireEvent.click(await screen.findByRole("button", { name: "New secret" }));
    fireEvent.input(screen.getByLabelText("Secret name"), { target: { value: "new-secret" } });
    fireEvent.input(screen.getByLabelText("Description"), { target: { value: "kept description" } });
    fireEvent.input(screen.getByLabelText("Secret value"), { target: { value: "top-secret" } });
    fireEvent.click(screen.getByRole("button", { name: "Create secret" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("network down");
    expect(alert.textContent).toMatch(/try again/i);
    expect((screen.getByLabelText("Secret value") as HTMLInputElement).value).toBe("");
    expect((screen.getByLabelText("Secret name") as HTMLInputElement).value).toBe("new-secret");
    expect((screen.getByLabelText("Description") as HTMLInputElement).value).toBe(
      "kept description"
    );
    expect(screen.queryByText("top-secret")).toBeNull();
  });

  test("replacing a value requires confirmation and submits exactly one source", async () => {
    const replaced = metadata();
    api.createSecret.mockResolvedValue(replaced);

    render(<SecretsPage info={session} />);

    fireEvent.click(await screen.findByRole("button", { name: "openai" }));
    fireEvent.click(screen.getByRole("button", { name: "Replace value" }));
    fireEvent.input(screen.getByLabelText("New secret value"), {
      target: { value: "rotated-value" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Replace secret value" }));

    expect(api.createSecret).not.toHaveBeenCalled();
    const dialog = screen.getByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Replace value" }));

    await waitFor(() =>
      expect(api.createSecret).toHaveBeenCalledWith({ name: "openai", value: "rotated-value" })
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  test("metadata update disables selection and keeps the response scoped to that secret", async () => {
    const second = metadata({ name: "github", description: "Git tokens", folder: "dev" });
    api.listSecrets.mockResolvedValue([metadata(), second]);
    let resolveUpdate: (value: SecretMetadata) => void = () => {};
    const pending = new Promise<SecretMetadata>((resolve) => {
      resolveUpdate = resolve;
    });
    api.updateSecret.mockReturnValue(pending);

    render(<SecretsPage info={session} />);

    fireEvent.click(await screen.findByRole("button", { name: "openai" }));
    fireEvent.input(screen.getByLabelText("Description"), {
      target: { value: "Local edit" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));

    const githubButton = screen.getByRole("button", { name: "github" }) as HTMLButtonElement;
    expect(githubButton.disabled).toBe(true);
    fireEvent.click(githubButton);
    expect(screen.getByRole("heading", { name: "openai" })).toBeTruthy();

    resolveUpdate(metadata({ description: "Server description" }));
    await waitFor(() =>
      expect((screen.getByLabelText("Description") as HTMLInputElement).value).toBe(
        "Server description"
      )
    );
    expect(screen.getByRole("heading", { name: "openai" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "github" })).toBeNull();
  });

  test("creation error keeps the Bitwarden reference and clears only the local value", async () => {
    api.listSecrets.mockResolvedValue([]);
    api.createSecret.mockRejectedValue(new Error("Bitwarden unavailable"));

    render(<SecretsPage info={session} />);

    fireEvent.click(await screen.findByRole("button", { name: "New secret" }));
    fireEvent.input(screen.getByLabelText("Secret name"), { target: { value: "bw-secret" } });
    fireEvent.input(screen.getByLabelText("Bitwarden reference"), {
      target: { value: "bw:item/field" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create secret" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Bitwarden unavailable");
    expect((screen.getByLabelText("Bitwarden reference") as HTMLInputElement).value).toBe(
      "bw:item/field"
    );
    expect((screen.getByLabelText("Secret value") as HTMLInputElement).value).toBe("");
  });

  test("confirmation dialog focuses cancel, traps Tab, closes on Escape, and restores focus", async () => {
    render(<SecretsPage info={session} />);

    fireEvent.click(await screen.findByRole("button", { name: "openai" }));
    const deleteButton = screen.getByRole("button", { name: "Delete secret" }) as HTMLButtonElement;
    deleteButton.focus();
    fireEvent.click(deleteButton);

    const dialog = screen.getByRole("dialog");
    const cancel = within(dialog).getByRole("button", { name: "Cancel" });
    const confirm = within(dialog).getByRole("button", { name: "Delete secret" });
    expect(document.activeElement).toBe(cancel);

    fireEvent.keyDown(cancel, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(confirm);
    fireEvent.keyDown(confirm, { key: "Tab" });
    expect(document.activeElement).toBe(cancel);

    fireEvent.keyDown(cancel, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(deleteButton));
    expect(api.deleteSecret).not.toHaveBeenCalled();
  });

  test("New secret rejects an existing name without calling createSecret", async () => {
    render(<SecretsPage info={session} />);

    fireEvent.click(await screen.findByRole("button", { name: "New secret" }));
    fireEvent.input(screen.getByLabelText("Secret name"), { target: { value: "openai" } });
    fireEvent.input(screen.getByLabelText("Secret value"), { target: { value: "overwrite" } });
    fireEvent.click(screen.getByRole("button", { name: "Create secret" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/already exists/i);
    expect(alert.textContent).toMatch(/Replace value/i);
    expect(api.createSecret).not.toHaveBeenCalled();
    expect((screen.getByLabelText("Secret name") as HTMLInputElement).value).toBe("openai");
  });

  test("replace success keeps unsaved metadata edits in the detail form", async () => {
    api.createSecret.mockResolvedValue(
      metadata({
        description: "Server description",
        source: "bitwarden",
        bw_ref: "bw:item/field",
      })
    );
    render(<SecretsPage info={session} />);

    fireEvent.click(await screen.findByRole("button", { name: "openai" }));
    fireEvent.input(screen.getByLabelText("Description"), {
      target: { value: "Unsaved description" },
    });
    fireEvent.change(screen.getByLabelText("Approval"), { target: { value: "auto" } });
    fireEvent.click(screen.getByRole("button", { name: "Replace value" }));
    fireEvent.input(screen.getByLabelText("Bitwarden reference"), {
      target: { value: "bw:item/field" },
    });
    const submit = screen.getByRole("button", { name: "Replace secret value" }) as HTMLButtonElement;
    submit.focus();
    fireEvent.click(submit);
    fireEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Replace value" })
    );

    await waitFor(() =>
      expect(api.createSecret).toHaveBeenCalledWith({
        name: "openai",
        bw_ref: "bw:item/field",
      })
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    const row = screen.getByRole("button", { name: "openai" }).closest("tr");
    expect(row).not.toBeNull();
    await waitFor(() => expect(within(row!).getByText("Bitwarden")).toBeTruthy());
    expect((screen.getByLabelText("Description") as HTMLInputElement).value).toBe(
      "Unsaved description"
    );
    expect((screen.getByLabelText("Approval") as HTMLSelectElement).value).toBe("auto");
    expect((screen.getByLabelText("Folder") as HTMLInputElement).value).toBe("ai");
    await waitFor(() =>
      expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Secrets" }))
    );
  });

  test("new secret accepts a new folder path backed by the folder datalist", async () => {
    api.listSecrets.mockResolvedValue([]);
    api.createSecret.mockResolvedValue(
      metadata({ name: "DEPLOY_TOKEN", description: "", folder: "work/clients/acme" })
    );

    render(<SecretsPage info={session} />);

    fireEvent.click(await screen.findByRole("button", { name: "New secret" }));
    const folderInput = screen.getByLabelText("Folder") as HTMLInputElement;
    expect(folderInput.type).toBe("text");
    expect(folderInput.getAttribute("list")).toBe("secret-folder-options");
    fireEvent.input(screen.getByLabelText("Secret name"), {
      target: { value: "DEPLOY_TOKEN" },
    });
    fireEvent.input(folderInput, { target: { value: "work/clients/acme" } });
    fireEvent.input(screen.getByLabelText("Secret value"), { target: { value: "deploy-secret" } });
    fireEvent.click(screen.getByRole("button", { name: "Create secret" }));

    await waitFor(() =>
      expect(api.createSecret).toHaveBeenCalledWith({
        name: "DEPLOY_TOKEN",
        description: "",
        folder: "work/clients/acme",
        approval: "ask",
        value: "deploy-secret",
      })
    );
    await screen.findByRole("button", { name: "DEPLOY_TOKEN" });
    expect(screen.queryByText("deploy-secret")).toBeNull();
  });

  test("secret details move to a new or parent folder path and list existing folders", async () => {
    api.listSecrets.mockResolvedValue([
      metadata({ name: "openai", folder: "work/clients/acme" }),
      metadata({ name: "other", folder: "work" }),
    ]);
    api.updateSecret.mockResolvedValue(metadata({ folder: "work/clients/acme/new" }));

    render(<SecretsPage info={session} />);

    fireEvent.click(await screen.findByRole("button", { name: "openai" }));
    const folderInput = screen.getByLabelText("Folder") as HTMLInputElement;
    expect(folderInput.value).toBe("work/clients/acme");
    const options = document.getElementById("secret-folder-options");
    expect(options?.querySelector('option[value="work"]')).toBeTruthy();
    expect(options?.querySelector('option[value="work/clients/acme"]')).toBeTruthy();
    expect(options?.querySelector('option[value="work/clients/acme/new"]')).toBeNull();

    fireEvent.input(folderInput, { target: { value: "work/clients/acme/new" } });
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() =>
      expect(api.updateSecret).toHaveBeenCalledWith("openai", {
        description: "API credentials",
        folder: "work/clients/acme/new",
        approval: "ask",
      })
    );
    await waitFor(() => expect(folderInput.value).toBe("work/clients/acme/new"));
  });

  test("server folder validation errors are shown inline and keep the entered path", async () => {
    api.listSecrets.mockResolvedValue([]);
    api.createSecret.mockRejectedValue(new Error("folder path is invalid"));

    render(<SecretsPage info={session} />);

    fireEvent.click(await screen.findByRole("button", { name: "New secret" }));
    fireEvent.input(screen.getByLabelText("Secret name"), { target: { value: "BAD_FOLDER" } });
    fireEvent.input(screen.getByLabelText("Folder"), { target: { value: "bad//path" } });
    fireEvent.input(screen.getByLabelText("Secret value"), { target: { value: "secret" } });
    fireEvent.click(screen.getByRole("button", { name: "Create secret" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("folder path is invalid");
    expect(alert.textContent).toMatch(/try again/i);
    expect((screen.getByLabelText("Folder") as HTMLInputElement).value).toBe("bad//path");
    expect((screen.getByLabelText("Secret value") as HTMLInputElement).value).toBe("");
  });

  test("focus moves to the page heading when delete succeeds and removes the trigger", async () => {
    render(<SecretsPage info={session} />);

    fireEvent.click(await screen.findByRole("button", { name: "openai" }));
    const deleteButton = screen.getByRole("button", { name: "Delete secret" }) as HTMLButtonElement;
    deleteButton.focus();
    fireEvent.click(deleteButton);
    fireEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Delete secret" })
    );

    await waitFor(() => expect(api.deleteSecret).toHaveBeenCalledWith("openai"));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await waitFor(() =>
      expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Secrets" }))
    );
    expect(document.activeElement).not.toBe(document.body);
  });
});


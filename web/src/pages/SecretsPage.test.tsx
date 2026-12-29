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
});

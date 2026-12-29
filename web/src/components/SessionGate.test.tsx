import { cleanup, fireEvent, render, screen } from "@testing-library/preact";
import { afterEach, describe, expect, test, vi } from "vitest";
import type { SessionInfo } from "../api/types";
import { SessionGate } from "./SessionGate";

const api = vi.hoisted(() => {
  class ApiError extends Error {
    constructor(
      public status: number,
      public code: string,
      message: string
    ) {
      super(message);
    }
  }
  return {
    ApiError,
    getSession: vi.fn(),
    loginOwner: vi.fn(),
  };
});

vi.mock("../api/client", () => api);
vi.mock("../app", () => ({
  AppShell: ({ info }: { info: SessionInfo }) => <div>unlocked {info.version}</div>,
}));

const session: SessionInfo = {
  authenticated: true,
  csrf_token: "csrf",
  version: "0.6.0",
  storage_mode: "local",
  default_approval: "ask",
};

afterEach(() => {
  cleanup();
  api.getSession.mockReset();
  api.loginOwner.mockReset();
});

describe("SessionGate", () => {
  test("asks for the owner password and unlocks the shell", async () => {
    api.getSession.mockRejectedValue(new api.ApiError(401, "unauthorized", "authentication required"));
    api.loginOwner.mockResolvedValue(session);
    render(<SessionGate />);

    expect(await screen.findByRole("heading", { name: "Unlock owner session" })).toBeTruthy();
    const password = screen.getByLabelText("Owner password") as HTMLInputElement;
    fireEvent.input(password, { target: { value: "owner-test-password-123" } });
    fireEvent.click(screen.getByRole("button", { name: "Unlock console" }));

    expect(api.loginOwner).toHaveBeenCalledWith("owner-test-password-123");
    expect(await screen.findByText("unlocked 0.6.0")).toBeTruthy();
  });

  test("shows a clear error when the owner password is rejected", async () => {
    api.getSession.mockRejectedValue(new api.ApiError(401, "unauthorized", "authentication required"));
    api.loginOwner.mockRejectedValue(new api.ApiError(403, "invalid_password", "owner authentication failed"));
    render(<SessionGate />);

    const password = (await screen.findByLabelText("Owner password")) as HTMLInputElement;
    fireEvent.input(password, { target: { value: "wrong-password" } });
    fireEvent.click(screen.getByRole("button", { name: "Unlock console" }));

    expect(await screen.findByRole("alert")).toHaveProperty(
      "textContent",
      "Owner password was not accepted."
    );
    expect(password.value).toBe("");
  });
});

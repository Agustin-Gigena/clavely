import { cleanup, fireEvent, render, screen } from "@testing-library/preact";
import { afterEach, describe, expect, test, vi } from "vitest";
import type { SessionInfo } from "../api/types";
import { Sidebar } from "./Sidebar";

const session: SessionInfo = {
  authenticated: true,
  csrf_token: "csrf",
  version: "0.6.0",
  storage_mode: "local",
  default_approval: "ask",
};

afterEach(() => {
  cleanup();
});

describe("Sidebar", () => {
  test("shows the brand, grouped navigation, vault facts and active route", () => {
    render(<Sidebar info={session} currentRoute="/secrets" onNavigate={vi.fn()} />);

    expect(screen.getByText("clavely")).toBeTruthy();
    expect(screen.getByText("Secret broker")).toBeTruthy();
    expect(screen.getByText("Vault")).toBeTruthy();
    expect(screen.getByText("Audit")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Secrets" }).getAttribute("aria-current")).toBe(
      "page"
    );
    expect(screen.getByRole("link", { name: "Overview" }).getAttribute("aria-current")).toBeNull();
    expect(screen.getAllByRole("link").every((link) => link.querySelector("svg"))).toBe(true);
    expect(screen.getByText("Local vault, OS keyring")).toBeTruthy();
    expect(screen.getByText("Metadata integrity verified")).toBeTruthy();
    expect(screen.getByText("v0.6.0")).toBeTruthy();
    expect(screen.getByText("owner session")).toBeTruthy();
  });

  test("navigates through the shell without a full page load on plain clicks", () => {
    const onNavigate = vi.fn();
    render(<Sidebar info={session} currentRoute="/overview" onNavigate={onNavigate} />);

    const folders = screen.getByRole("link", { name: "Folders" });
    fireEvent.click(folders);
    expect(onNavigate).toHaveBeenCalledWith("/folders");

    onNavigate.mockClear();
    folders.addEventListener("click", (event) => event.preventDefault(), { once: true });
    folders.dispatchEvent(
      new MouseEvent("click", { bubbles: true, cancelable: true, ctrlKey: true })
    );
    expect(onNavigate).not.toHaveBeenCalled();
  });
});

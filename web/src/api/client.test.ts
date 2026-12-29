import { afterEach, describe, expect, test, vi } from "vitest";
import { apiFetch, setCsrfToken, setSessionToken } from "./client";

afterEach(() => {
  vi.restoreAllMocks();
  setCsrfToken(null);
  setSessionToken(null);
});

describe("apiFetch", () => {
  test("adds the CSRF header to mutating requests and never stores secret values", async () => {
    setCsrfToken("csrf-123");
    setSessionToken("session-123");
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), { status: 200 })
    );
    vi.stubGlobal("fetch", fetchMock);
    await apiFetch("/api/secrets", { method: "POST", body: JSON.stringify({ value: "not-stored" }) });
    const [, init] = fetchMock.mock.calls[0];
    expect(init.headers.get("X-Clavely-Session")).toBe("session-123");
    expect(init.headers.get("X-Clavely-CSRF")).toBe("csrf-123");
    expect(init.credentials).toBe("same-origin");
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });
});

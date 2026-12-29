import type {
  ApiErrorShape,
  ApiKeySummary,
  CreateSecretInput,
  FolderSummary,
  GrantInput,
  KeyInput,
  KeyWithToken,
  LoginInfo,
  SecretMetadata,
  SessionInfo,
  UpdateSecretInput,
  UsageRecord,
} from "./types";

let csrfToken: string | null = null;
let sessionToken: string | null = null;

export function setCsrfToken(value: string | null) {
  csrfToken = value;
}

export function setSessionToken(value: string | null) {
  sessionToken = value;
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (sessionToken) headers.set("X-Clavely-Session", sessionToken);
  if (!headers.has("Content-Type") && init.body) headers.set("Content-Type", "application/json");
  if (init.method && !["GET", "HEAD", "OPTIONS"].includes(init.method.toUpperCase()) && csrfToken) {
    headers.set("X-Clavely-CSRF", csrfToken);
  }
  const response = await fetch(path, { ...init, headers, credentials: "same-origin" });
  if (response.status === 204) return undefined as T;
  const payload = (await response.json().catch(() => null)) as ApiErrorShape | null;
  if (!response.ok) {
    throw new ApiError(
      response.status,
      payload?.error?.code ?? "request_failed",
      payload?.error?.message ?? `Request failed with ${response.status}`
    );
  }
  return payload as T;
}

export async function getSession(): Promise<SessionInfo> {
  const info = await apiFetch<SessionInfo>("/api/session");
  setCsrfToken(info.csrf_token);
  return info;
}

export async function loginOwner(ownerPassword: string): Promise<SessionInfo> {
  const info = await apiFetch<LoginInfo>("/api/session", {
    method: "POST",
    body: JSON.stringify({ owner_password: ownerPassword }),
  });
  setSessionToken(info.session_token);
  setCsrfToken(info.csrf_token);
  return {
    authenticated: info.authenticated,
    csrf_token: info.csrf_token,
    version: info.version,
    storage_mode: info.storage_mode,
    default_approval: info.default_approval,
  };
}

export function listSecrets(folder?: string): Promise<SecretMetadata[]> {
  const query = folder === undefined ? "" : `?folder=${encodeURIComponent(folder)}`;
  return apiFetch<SecretMetadata[]>(`/api/secrets${query}`);
}

export function getSecret(name: string): Promise<SecretMetadata> {
  return apiFetch<SecretMetadata>(`/api/secrets/${encodeURIComponent(name)}`);
}

export function createSecret(input: CreateSecretInput): Promise<SecretMetadata> {
  return apiFetch<SecretMetadata>("/api/secrets", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function updateSecret(name: string, input: UpdateSecretInput): Promise<SecretMetadata> {
  return apiFetch<SecretMetadata>(`/api/secrets/${encodeURIComponent(name)}`, {
    method: "PATCH",
    body: JSON.stringify(input),
  });
}

export function deleteSecret(name: string): Promise<void> {
  return apiFetch<void>(`/api/secrets/${encodeURIComponent(name)}`, { method: "DELETE" });
}

export function getFolders(): Promise<FolderSummary[]> {
  return apiFetch<FolderSummary[]>("/api/folders");
}

export function listKeys(): Promise<ApiKeySummary[]> {
  return apiFetch<ApiKeySummary[]>("/api/keys");
}

export function createKey(input: KeyInput): Promise<KeyWithToken> {
  return apiFetch<KeyWithToken>("/api/keys", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function grantKey(name: string, input: GrantInput): Promise<ApiKeySummary> {
  return apiFetch<ApiKeySummary>(`/api/keys/${encodeURIComponent(name)}/grant`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function revokeKey(name: string, input: GrantInput): Promise<ApiKeySummary> {
  return apiFetch<ApiKeySummary>(`/api/keys/${encodeURIComponent(name)}/revoke`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function rotateKey(name: string): Promise<KeyWithToken> {
  return apiFetch<KeyWithToken>(`/api/keys/${encodeURIComponent(name)}/rotate`, {
    method: "POST",
  });
}

export function deleteKey(name: string): Promise<void> {
  return apiFetch<void>(`/api/keys/${encodeURIComponent(name)}`, { method: "DELETE" });
}

export function getHistory(secret?: string): Promise<UsageRecord[]> {
  const query = secret === undefined ? "" : `?secret=${encodeURIComponent(secret)}`;
  return apiFetch<UsageRecord[]>(`/api/history${query}`);
}

export function changePassword(currentPassword: string, newPassword: string): Promise<void> {
  return apiFetch<void>("/api/owner/password", {
    method: "POST",
    body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
  });
}

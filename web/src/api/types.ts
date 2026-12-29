export type Approval = "ask" | "auto";
export type StorageMode = "local" | "bitwarden" | "both";
export type SecretSource = "local" | "bitwarden";

export interface SessionInfo {
  authenticated: boolean;
  csrf_token: string;
  version: string;
  storage_mode: StorageMode;
  default_approval: Approval;
}

export interface LoginInfo extends SessionInfo {
  session_token: string;
}

export interface SecretMetadata {
  name: string;
  description: string;
  folder: string;
  approval: Approval;
  source: SecretSource;
  bw_ref: string | null;
}

export interface FolderSummary {
  folder: string;
  secrets: string[];
}

export interface ApiKeySummary {
  name: string;
  created_at: number;
  secrets: string[];
  folders: string[];
}

export interface UsageRecord {
  secret: string;
  api_key: string | null;
  used_at: number;
}

export interface ApiErrorShape {
  error: {
    code: string;
    message: string;
  };
}

export interface CreateSecretInput {
  name: string;
  description?: string;
  folder?: string;
  approval?: Approval;
  value?: string;
  bw_ref?: string;
}

export interface UpdateSecretInput {
  description?: string;
  folder?: string;
  approval?: Approval;
}

export interface KeyInput {
  name: string;
  secrets: string[];
  folders: string[];
}

export interface GrantInput {
  secrets?: string[];
  folders?: string[];
}

export interface KeyWithToken {
  key: ApiKeySummary;
  token: string;
}

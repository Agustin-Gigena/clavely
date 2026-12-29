# Threat model: clavely
<!-- threat-model-format: 1 -->

## System
clavely is a local secret broker for coding agents: a Rust CLI binary and a stdio MCP server share a SQLite vault (`vault.db`) and resolve secrets from local XChaCha20-Poly1305 ciphertext or live Bitwarden references (`bw`).
It runs as the invoking local OS user on a workstation, CI runner, or Dev Container; aside from the loopback-only owner web console (`clavely ui`), there is no network listener, and MCP is consumed over stdin/stdout by an agent harness (assumed single-tenant per OS user and keyring entry).
Owner operations use an interactive `/dev/tty` password and the OS keyring master key; agent operations use scoped `CLAVELY_API_KEY` capability keys or owner auth. `CLAVELY_HOME` overrides the vault directory.
Shipped artifacts are the Rust binary, the npm launcher (`npm/clavely/bin/clavely.js`), and the embedded skill text (`skill/SKILL.md` via `clavely skill`). Tests (`tests/`), docs, assets, CI/release metadata, `scripts/`, `.superpowers/`, and `target/` are not runtime artifacts.

## Principals
- P1 Agent / MCP client: controls MCP JSON-RPC calls (`list_secrets`, `run_command` with shell `command` and `secrets`) and CLI invocations made on its behalf; may hold a scoped `CLAVELY_API_KEY` provided by the owner. Trusted for: using granted secrets and running commands as the local user; never for owner authentication, approval decisions, or ungranted secrets.
- P2 Local unprivileged process / same-user attacker (assumed): controls CLI argv/stdin and environment (`CLAVELY_HOME`, `CLAVELY_API_KEY` if possessed, `BW_SESSION`, `PATH` including `bw`) and can read or replace `vault.db` if filesystem permissions allow. Trusted for: nothing beyond normal OS-user file access; has no owner password or keyring access.
- P3 Bitwarden vault / `bw` item data: controls the item JSON and field value returned by `bw` for a referenced item/field. Trusted for: supplying that secret value only; not for input syntax or size.
- P4 Owner: local human at `/dev/tty`; controls owner password, approval decisions, secret values/descriptions/folders, API key lifecycle, OS keyring, `CLAVELY_HOME`, and environment. Trusted for: full vault and key administration, approval decisions, and protecting owner/API secrets and the OS account.
- P5 Release maintainer / CI: controls tagged repository contents, release workflow, npm Trusted Publishing identity, and published artifacts. Trusted for: producing authentic binaries and npm packages; not for altering a user's vault at runtime.

## Assets
- A1 Secret values (local plaintext, Bitwarden-resolved values, command environment values): unauthorized disclosure or substitution.
- A2 Master key and owner password credential/hash: full local vault decryption and owner operations.
- A3 Scoped API capability tokens, token hashes, X25519 keys, and per-secret wrapped DEKs: unauthorized decryption of granted secrets or scope escalation.
- A4 Vault metadata and policy state (names, descriptions, folders, approval policies, grants, key scopes, usage history): metadata disclosure or tampering with what may be listed or run.
- A5 Command execution context and output (child environment, stdout/stderr, MCP response): execution with unintended secrets or model-context leakage.
- A6 Release artifacts and npm package: substituted or unintended binary execution with vault access.

## Wanted
- W1 A secret value from a local or Bitwarden secret reaches model context, chat/history, logs, CLI stdout/stderr, or an MCP tool response instead of being omitted or redacted. Where: S1, S2, S3. Why: accidental leakage is the primary product claim.
- W2 An `ask` secret is used without owner consent, or an approval grant is reused for another command, project, or secret, or bypassed when no terminal exists. Where: S2, S3. Why: approval is the default control.
- W3 A copied `vault.db` yields local secret plaintext or an owner-equivalent key without the OS keyring master key or a valid capability key. Where: S4. Why: at-rest confidentiality is claimed for copied vault files.
- W4 A scoped `CLAVELY_API_KEY` or folder/secret grant lists, decrypts, or runs a local secret outside its grant, including after grant, revoke, move, or rotate; or an API-key holder authenticates as owner. Where: S1, S2, S3, S4. Why: capability scoping is the agent boundary.
- W5 A local process without owner credentials changes owner-managed state (approval policy, folders, keys, grants), reads owner-only history or API key material, or obtains an owner-equivalent web session. Where: S1, S4, S7. Why: owner/agent separation must hold locally. (assumed)
- W6 Malformed `vault.db`, `bw:` reference, `bw` item JSON, or X25519/ciphertext blob causes a panic, abort, or value accepted outside its intended field or context. Where: S4, S5. Why: local and provider input are parsed. (assumed)
- W7 A release workflow, npm package, or platform launcher ships a substituted or unintended binary. Where: S6. Why: distribution creates arbitrary code with vault access. (assumed)

## Not wanted
- N1 Exfiltration by a party already allowed to run a command with a secret (for example encoding, network transfer, reading `/proc/<pid>/environ` as the same user, or reading a granted secret).
  Reason: accepted limitation; a capability holder is trusted to use the granted value. Source: `README.md` Security → Threat model; `docs/USER_GUIDE.md` Security, limits, and backups.
- N2 Root access, compromise of the OS account/keyring, or use of a leaked scoped API key limited to that key's granted secrets.
  Reason: accepted risk; the OS keyring and token holders are trusted for their respective scopes. Source: `README.md` Security → Threat model; `docs/USER_GUIDE.md` Security, limits, and backups.
- N3 Disclosure of vault metadata (names, descriptions, folders, grants, wrapped keys, usage history) to a reader of `vault.db`.
  Reason: metadata is intentionally plaintext; secret values and raw API tokens are not stored there. Source: `README.md` Security → Threat model; `docs/USER_GUIDE.md` Security, limits, and backups.
- N4 Redaction quality or noise for short or pathological secret values.
  Reason: accepted limitation; values are still replaced. Source: `README.md` Security → Threat model; `docs/USER_GUIDE.md` Security, limits, and backups.
- N5 Findings that require the `test-keyring` feature, the file-backed test key store, or non-shipped tests/tooling.
  Reason: test-only code and never enabled in release builds. Source: `README.md` Development; `Cargo.toml` `[features]`.

## Validation
- V1 A finding names the principal, entry point or command/MCP tool, input (argv, stdin, environment, vault row, or `bw` output), and the file/symbol path to the operation.
- V2 A redaction or leak finding shows the exact secret-value path to CLI output, MCP response, model context, or logs, and why `SecretSummary` or `Redactor` did not remove it; values in an allowed child process's own memory or environment are not leaks by themselves.
- V3 An approval finding shows an `ask` secret, the project root and command fingerprint used, and the path that spawns the child without `approval::check_and_prompt` or with a mismatched grant; state whether `/dev/tty` was available.
- V4 A scoping finding shows a concrete API key state (secret grants, folder grants, wraps, schema version) and the operation that exceeds it; a valid key decrypting its own granted secret is expected.
- V5 An at-rest finding identifies the key material available to the attacker (copied `vault.db` only, keyring/master key, or API token) and the blob/AAD version; `vault.db` alone is not a break.
- V6 Run `cargo test --features test-keyring` for end-to-end CLI/MCP/vault behavior and `cargo test` for default-feature library tests; `tests/` is the reference harness. Unit and diff review execute nothing; they check the proof.
- V7 A release finding identifies the workflow job/tag and whether the artifact comes from `npm/clavely/bin/clavely.js` or a platform tarball; `.github/workflows/release.yml` is the build and release harness.

## Surfaces
### S1 Local CLI and owner authentication
- paths: `src/main.rs`, `src/lib.rs`, `src/cli.rs`, `src/access.rs`, `src/skill.rs`
- reached by: P1, P2, P4
- input: subcommand and argv, stdin secret values, `CLAVELY_HOME`, `CLAVELY_API_KEY`, `BW_SESSION`, `PATH`, and `/dev/tty` owner password or prompts
- invariants:
  - I1 Every owner-only command (`set`, `move`, `folders`, `approval`, `rm`, `history`, `key ...`, `owner passwd`) verifies the owner password on `/dev/tty` before reading or changing owner state, even when `CLAVELY_API_KEY` is set. Enforced: `src/cli.rs` `require_owner`; `src/access.rs` `owner_auth`, `change_owner_password`.
  - I2 `list` and `run` authenticate only as the API key when `CLAVELY_API_KEY` is set; an invalid key fails and never falls back to owner authentication. Enforced: `src/access.rs` `access_auth`; `src/cli.rs` `cmd_list`, `cmd_run`.
  - I3 Secret values are accepted only from hidden `/dev/tty` input or stdin, never argv, and listing emits only `SecretSummary` (`name`, `description`). Enforced: `src/cli.rs` `read_secret_value`, `cmd_list`; `src/vault.rs` `SecretSummary`, `list_filtered`.
  - I4 Raw API tokens are printed only by `key create` and `key rotate`; stored key records and listings contain only the SHA-256 lookup hash and X25519 public key, not the token. Enforced: `src/cli.rs` `cmd_key_create`, `cmd_key_rotate`, `cmd_key_list`; `src/vault.rs` `key_create`, `key_rotate`, `key_list`.
  - I5 Secret names are validated as environment-variable-safe `[A-Za-z_][A-Za-z0-9_]*`, and folder paths reject absolute paths, traversal, and overlong/empty segments before storage, grants, or listing. Enforced: `src/vault.rs` `validate_secret_name`; `src/access.rs` `normalize_folder`, `folder_matches`.
  - I6 Owner passwords are at least 12 characters and stored only as Argon2id hashes; verification runs Argon2 over the entered password. Enforced: `src/access.rs` `hash_owner_password`, `verify_owner_password`, `MIN_OWNER_PASSWORD_LEN`.
- sinks: `/dev/tty` prompts, stdout/stderr, SQLite writes to `vault.db`, OS keyring through `App`, `bw` availability check, and `npm` subprocesses in `cmd_update`

### S2 Secret resolution, approval, and child execution
- paths: `src/run.rs`, `src/approval.rs`, `src/redact.rs`
- reached by: P1, P2, P4
- input: requested secret names, CLI argv or MCP shell command string, child stdout/stderr, cwd/project root, and `/dev/tty` approval decisions
- invariants:
  - I7 For an API key, every requested local secret is checked with `key_allows` before decryption; missing or ungranted names fail before resolution. Enforced: `src/run.rs` `execute`; `src/vault.rs` `key_allows`.
  - I8 `ask` secrets without a matching grant must receive explicit `/dev/tty` approval before spawn; denial or no terminal aborts with exit code 3. Enforced: `src/run.rs` `execute`; `src/approval.rs` `check_and_prompt`, `TtyPrompter`.
  - I9 A remembered approval is usable only for the same canonical project root, secret name, and SHA-256 fingerprint of the displayed command. Enforced: `src/approval.rs` `project_root`, `command_display`, `command_fingerprint`, `check_and_prompt`; `src/vault.rs` `has_grant`, `add_grant`.
  - I10 `CLAVELY_API_KEY` is removed from the child environment before spawn, and only requested secret names are added as environment variables by clavely. Enforced: `src/run.rs` `execute`.
  - I11 All child stdout and stderr bytes pass through `Redactor` with every injected secret value before reaching the sink or MCP response. Enforced: `src/run.rs` `spawn_reader`; `src/redact.rs` `Redactor::push`, `Redactor::finish`.
  - I12 Each approved run records one usage entry per injected secret with the acting API key identity or owner before spawning the child. Enforced: `src/run.rs` `execute`; `src/vault.rs` `record_usage`.
- sinks: child process spawn and environment, child stdout/stderr, `/dev/tty`, SQLite usage-history writes

### S3 MCP stdio server
- paths: `src/mcp.rs`
- reached by: P1, P2, P4
- input: JSON-RPC requests on stdin, `list_secrets` with no params, `run_command` with `{ command, secrets }`, `CLAVELY_API_KEY`, cwd, and `/dev/tty` at startup or approval
- invariants:
  - I13 MCP startup requires either a valid `CLAVELY_API_KEY` on a schema-v3 vault or owner authentication; no unauthenticated mode exists. Enforced: `src/mcp.rs` `serve`; `src/access.rs` `owner_auth`, `api_key_hash`.
  - I14 The server registers only `list_secrets` and `run_command`; `list_secrets` serializes only `SecretSummary` and re-authenticates API-key identity on each call. Enforced: `src/mcp.rs` `ClavelyServer`, `list_secrets_impl`.
  - I15 `run_command` requests flow through `run::execute` with the server's authenticated key or owner identity, so scope checks and approval policy apply to every call. Enforced: `src/mcp.rs` `run_command_impl`, `execute_command`; `src/run.rs` `execute`.
  - I16 Command input is passed only as a single argument to `sh -c` on Unix or `cmd /C` on Windows; child stdin is closed and output is captured rather than streamed. Enforced: `src/mcp.rs` `shell_argv`, `run_command_impl`, `execute_command`; `src/run.rs` `execute`.
  - I17 MCP returns JSON containing only redacted `stdout`, redacted `stderr`, and `exit_code`; secret values and key material are not returned. Enforced: `src/mcp.rs` `execute_command`; `src/run.rs` `spawn_reader`; `src/redact.rs` `Redactor`.
- sinks: shell subprocess (`sh -c` or `cmd /C`), JSON-RPC stdout, `/dev/tty` approval, usage-history writes through `run::execute`

### S4 Vault storage, cryptography, and key scopes
- paths: `src/vault.rs`, `src/crypto.rs`, `src/app.rs`, `src/keystore.rs`
- reached by: P1, P2, P4
- input: `vault.db` SQLite rows and blobs, `CLAVELY_HOME`, OS keyring master key, secret values and wraps, grants/folders/approval policies, and API key token hash/public key
- invariants:
  - I18 Each local secret is encrypted with a fresh random 256-bit DEK using XChaCha20-Poly1305, a random 24-byte nonce, and AAD `clavely:v1:<name>`; migration re-encrypts legacy values under per-secret DEKs. Enforced: `src/cli.rs` `cmd_set`; `src/vault.rs` `migrate_encryption`; `src/crypto.rs` `Cipher::encrypt`, `Cipher::decrypt`, `aad`.
  - I19 In release builds, the 256-bit master key is stored and retrieved only through the OS keyring and is never written to `vault.db`; a missing key fails owner access rather than falling back to a passphrase. Enforced: `src/keystore.rs` `default_keystore`, `OsKeyring`; `src/app.rs` `App::init`, `App::open`.
  - I20 The owner DEK wrap is encrypted under the master key with AAD context `owner:<secret name>`; API wraps use ephemeral X25519 ECDH, HKDF-SHA256, and XChaCha20-Poly1305 with context binding key id, public key, and secret name. Enforced: `src/crypto.rs` `wrap_aad`, `owner_wrap_context`, `seal_key_to_public`, `open_key_from_public`, `api_wrap_context`.
  - I21 API keys store only a SHA-256 `token_hash` and X25519 `public_key`; the raw `clv_` token is never persisted, and a key can unwrap only DEKs with a wrap row for its key id. Enforced: `src/vault.rs` `key_create`, `key_rotate`, `key_wrap`; `src/providers.rs` `unwrap_secret_key`.
  - I22 Key and secret wraps are reconciled on create, rotate, grant, revoke, and move: allowed local secrets gain a wrap, disallowed or removed secrets lose wraps, and `key_allows` requires a matching secret grant or a folder-subtree grant. Enforced: `src/app.rs` `sync_secret_wraps`, `sync_key_wraps`; `src/vault.rs` `key_allows`; `src/access.rs` `folder_matches`.
  - I23 The vault schema enforces source/value consistency and cascading cleanup for secret policies, grants, wraps, and usage history; foreign keys are enabled on open. Enforced: `src/vault.rs` `Vault::init`, `Vault::remove`.
- sinks: SQLite writes to `vault.db`, filesystem permissions on the vault directory and database (`0700`/`0600`), OS keyring writes, and plaintext DEKs or values returned to `providers` and `run`

### S5 Bitwarden reference resolution
- paths: `src/providers.rs`, `src/cli.rs`
- reached by: P1, P2, P4, P3
- input: `bw:` item/field references from CLI or vault, `BW_SESSION`, PATH-selected `bw` executable, and Bitwarden item JSON on `bw` stdout
- invariants:
  - I24 A Bitwarden reference must match `bw:item[/field]` with non-empty item and field (field defaults to `password`); invalid references are rejected before storage or `bw` execution. Enforced: `src/providers.rs` `parse_bw_ref`; `src/cli.rs` `cmd_set`.
  - I25 Bitwarden storage must be enabled for the vault; `init` and `set` require non-empty `BW_SESSION` and an available `bw` when enabled. Enforced: `src/cli.rs` `ensure_bitwarden_ready`, `cmd_init`, `cmd_set`.
  - I26 `bw` is invoked without a shell as `bw get item <item>` with `BW_SESSION` in its environment; only the requested `password`, `username`, `notes`, or named custom field is extracted and returned as zeroizing plaintext. Enforced: `src/providers.rs` `resolve_bitwarden_with`, `extract_bw_field`, `resolve_bitwarden`.
  - I27 Bitwarden-backed secrets store only the reference and have no local ciphertext or data-key wrap; switching storage source clears stale wraps. Enforced: `src/vault.rs` `upsert`, schema CHECK; `src/cli.rs` `cmd_set`; `src/vault.rs` `clear_secret_key`.
- sinks: `bw` subprocess invocation, `BW_SESSION` environment pass, resolved secret returned to `run` for child injection, and `bw_ref` stored in `vault.db`

### S6 Distribution and release
- paths: `npm/clavely/bin/clavely.js`, `npm/clavely/package.json`, `.github/workflows/release.yml`, `.github/workflows/ci.yml`, `scripts/set-npm-version.js`, `Cargo.toml`
- reached by: P2, P4, P5
- input: platform/architecture and argv from local invocation; git tag, repository contents, workflow configuration, and npm Trusted Publishing identity during release
- invariants:
  - I28 The npm launcher executes only the bundled `bin/<platform>/clavely[.exe]` resolved from its own directory and propagates the child exit status or signal. Enforced: `npm/clavely/bin/clavely.js`.
  - I29 Release builds use `cargo build --release --locked` per target, and publishing runs only after the git tag matches the `Cargo.toml` version; npm publish uses OIDC (`id-token: write`) rather than a long-lived npm token. Enforced: `.github/workflows/release.yml` `build`, `publish`; `scripts/set-npm-version.js`.
  - I30 Release binaries are built with default features only; the `test-keyring` file-backed keystore is compiled only under the `test-keyring` feature, which CI enables only for tests. Enforced: `Cargo.toml` `[features]`; `src/keystore.rs` `#[cfg(feature = "test-keyring")]`; `.github/workflows/release.yml`, `.github/workflows/ci.yml`.
- sinks: filesystem binary installation and execution, npm registry publish, GitHub release artifact upload, CI build and test execution

### S7 Owner web console
- paths: `src/web/mod.rs`, `src/web/auth.rs`, `src/web/routes.rs`, `web/src/**`, `src/service.rs`, `src/cli.rs`
- reached by: P2, P4
- input: loopback HTTP requests, the owner password posted to `POST /api/session`, `X-Clavely-Session` header, CSRF header, Origin/Host headers, and JSON API payloads
- invariants:
  - I31 `clavely ui` requires owner authentication on `/dev/tty` before binding `127.0.0.1` and ignores `CLAVELY_API_KEY`; no TTY fails before listening. Enforced: `src/cli.rs` `cmd_ui`; `src/web/mod.rs` `serve`.
  - I32 A web session is created only by verifying the owner password in `POST /api/session` with an exact loopback `Origin`; failed logins are throttled after five failures with exponential backoff, oversized passwords are rejected, the metadata MAC is re-verified and required to be present in the same SQLite read transaction as the owner password hash, and sessions are explicit in-memory `X-Clavely-Session` headers with CSRF tokens, never ambient cookies. No bootstrap or session token appears in browser URLs, process arguments, or logs. Enforced: `src/web/auth.rs` `SessionStore`, `LoginLimiter`; `src/web/routes.rs` `login_handler`, `session_response`; `src/web/mod.rs` `serve`; `src/vault.rs` `verified_owner_login_data`.
  - I33 Every `/api/*` route requires a valid session; state-changing routes also require CSRF and exact `Origin`; `Host` must be `127.0.0.1:<port>`; responses are `no-store` with strict CSP; bodies are capped at 1 MiB; responses never include existing secret values, post-one-time tokens, passwords, or key material; writes verify a present sealed metadata MAC before refreshing it, and owner open records a key-store sealed anchor and rejects a missing MAC on anchored vaults while sealing previously unanchored legacy vaults after migration. Enforced: `src/web/routes.rs` `require_session`, `require_csrf`, `guard_and_headers`, `json_body`; `src/service.rs`; `src/vault.rs` `with_write_tx`, `verify_metadata_mac`, `seal_metadata_mac_after_migration`; `src/app.rs` `App::open`; `src/keystore.rs` `MasterKeyStore::sealed`.
- sinks: loopback HTTP listener, owner-password verification, explicit session headers, JSON API responses, and embedded SPA assets

## Global invariants
- G1 Model-facing metadata endpoints (`clavely list`, MCP `list_secrets`) return only `{name, description}`; no secret values, raw API tokens, hashes, or wrapped keys are serialized. Enforced: `src/vault.rs` `SecretSummary`; `src/cli.rs` `cmd_list`; `src/mcp.rs` `list_secrets_impl`.
- G2 No path decrypts a local secret without either the owner master key or an API-key wrap bound to that key id, public key, and secret name; a copied `vault.db` alone does not expose local values. Enforced: `src/app.rs` `App::open`; `src/providers.rs` `unwrap_secret_key`; `src/crypto.rs` `Cipher::unwrap_key`, `open_key_from_public`.
- G3 Any command run with secrets is authenticated, scope-checked per requested secret, and approval-checked before spawn; `CLAVELY_API_KEY` is stripped from the child environment. Enforced: `src/run.rs` `execute`; `src/approval.rs` `check_and_prompt`; `src/access.rs` `access_auth`.
- G4 Secret names are valid environment-variable identifiers, and folder grant matching is segment-based: a grant covers the folder and descendants, not prefix siblings. Enforced: `src/vault.rs` `validate_secret_name`; `src/access.rs` `normalize_folder`, `folder_matches`.
- G5 Owner operations never accept an API key as owner authentication; they require the Argon2id-verified owner password, and owner passwords are at least 12 characters. CLI owner commands require the password from `/dev/tty`; the loopback web console requires `/dev/tty` authentication before binding and a separate owner-password login over loopback for a session. Enforced: `src/access.rs` `owner_auth`, `verify_owner_password`, `hash_owner_password`, `MIN_OWNER_PASSWORD_LEN`; `src/cli.rs` `require_owner`; `src/web/routes.rs` `login_handler`.
- G6 Local value and wrap blobs are versioned (`0x01`), authenticated with XChaCha20-Poly1305, and bound to their secret or context by AAD; decrypted values are returned in `Zeroizing` containers. Enforced: `src/crypto.rs` `encrypt_bytes`, `decrypt_bytes`, `aad`, `wrap_aad`, `BLOB_VERSION`, `Cipher::decrypt`.
- G7 Bitwarden references are resolved live on every run and never persisted as plaintext values; `BW_SESSION` is passed only in the `bw` child environment. Enforced: `src/providers.rs` `resolve_secret`, `resolve_bitwarden_with`; `src/vault.rs` `upsert`.

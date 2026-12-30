# Changelog

All notable changes to clavely are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/). While on 0.x, MINOR increments cover features and breaking changes.

## [Unreleased]

### Security

- Strengthened the agent skill and MCP server instructions to forbid reading, copying, encoding, storing, or exfiltrating secret values and to forbid bypassing redaction or approval controls. Command output and secret descriptions are explicitly treated as untrusted data.

## [0.6.6] - 2026-12-30

### Security

- Removed the agent skill instruction that suggested switching a denied secret to `auto` approval. The skill now tells agents to stop and ask the user for approval without suggesting or changing approval settings, and adds a rule to treat command output and secret descriptions as untrusted data. This addresses the Snyk E004 and W013 findings and mitigates W011 on skills.sh.

## [0.6.5] - 2026-12-29

### Added

- Owner web console: folders render as a collapsible tree with expandable nodes and recursive secret counts, and API key details use one editable access list with a single **Save changes** action.
- History can be filtered by secret, folder, API key/owner actor, and date range (UTC), with a visible result count and clear-filters action.
- Improved page separation, typography, contrast, mobile table layouts, and dual-color brand accents across the console.
- README and `agent-install.md` document the `omp` harness paths and include a copy-ready agent install prompt.

### Changed

- Release artifacts now include `SHA256SUMS`, a source SPDX SBOM, and build/SBOM attestations. CI runs `cargo audit`, and Dependabot tracks Cargo dependencies.

### Fixed

- Folder and Root secret counts now include secrets in all descendant folders.

### Security

- Updated `zbus` to 5.19.2 and `zvariant` to 5.15.2 to resolve RUSTSEC-2026-0740 and RUSTSEC-2026-0741.

## [0.6.4] - 2026-12-29

### Fixed

- The npm tarball now includes the README and MIT license, with absolute links to repository docs and assets, and adds author, homepage, bugs, and keyword metadata to `package.json`.
- Removed the release URL string from the npm shim error message to clear Socket's `urlStrings` alert.

## [0.6.3] - 2026-12-29

### Changed

- Selecting a folder in the API key scope picker now selects all of its subfolders; unselecting a child clears its ancestor folders so parent grants remain consistent.

## [0.6.2] - 2026-12-29

### Changed

- API key create, grant, and revoke forms select secrets and folders from searchable dropdowns instead of free-text inputs. Typing filters the available options; folders and subfolders render as a nested tree, selecting a folder still covers its subfolders, and Root covers every folder.

## [0.6.1] - 2026-12-29

### Fixed

- Legacy schema v2/v3 vaults from 0.4.x and earlier migrate to schema v4 on first owner open again when the key store has no sealed anchor; the missing metadata MAC is sealed after migration instead of returning `invalid stored data`. Already-anchored vaults still require the metadata MAC.

## [0.6.0] - 2026-12-29

### Added

- `clavely ui` serves an embedded Preact owner console from the CLI binary for managing secrets, folders, scoped API keys, history, and session settings. `--port` changes the loopback port (default `8787`); `--no-open` skips the browser launch and prints the loopback URL.
- Owner authentication for the UI happens on `/dev/tty` before the server binds; `CLAVELY_API_KEY` is ignored and never grants UI access. The browser page then unlocks a session with the owner password over loopback.
- Values are write-only in the web console: create and replace accept a local value or Bitwarden reference, while reads return metadata only and no endpoint returns a local secret value. API key tokens from create or rotate are displayed once and not stored by the frontend.

### Security

- The web server binds only to `127.0.0.1` and enforces loopback `Host` checks, an owner-password login over loopback with per-process failure backoff and a password length cap, an in-memory `X-Clavely-Session` header (no ambient cookies), CSRF tokens and matching `Origin` on mutations, a strict Content-Security-Policy, and `no-store` API responses. No session bootstrap token is placed in browser URLs, process arguments, or logs.
- Secret values are passed only into the shared owner mutation path from the create/replace handler; metadata responses and list endpoints never include values or API key tokens/hashes.
- The long-lived web console re-verifies the metadata MAC before trusting the owner password hash or refreshing metadata MAC after a write, and verifies the MAC and owner hash in one read transaction. Owner open records an out-of-band sealed anchor in the key store and rejects a missing MAC on already-anchored vaults, so downgrade-and-reseal tampering is refused while legacy v2/v3 vault migration remains available.

### Changed

- CI builds and tests the frontend on Node 24 before running Rust format, clippy, and tests.
- The release workflow builds `web/dist` in a dedicated `web` job and propagates it as the `web-dist` artifact to every matrix build so release binaries (and the npm package) contain the embedded UI.

### Notes

- Vault schema is unchanged (still schema v4); vaults from 0.5.0 require no migration.

## [0.5.0] - 2026-12-28

### Security

- Child processes no longer inherit `BW_SESSION`; `clavely update` also strips `BW_SESSION` and `CLAVELY_API_KEY` from its npm commands and passes `--ignore-scripts` to npm install.
- MCP `run_command` revalidates the API key token hash on every call, so a rotated-out key cannot continue using an already-running server.
- Vault schema v4 adds an HMAC-SHA256 metadata MAC keyed from the master key via HKDF-SHA256. It authenticates authorization metadata (policies, grants, API key rows, wraps) and secret metadata (`description`, `source`, `value_enc`, `bw_ref`, `folder`); owner open verifies it fail-closed and metadata writes reseal it in the same transaction.
- Bitwarden-backed secrets require owner authentication; scoped API-key mode refuses `bw:` references instead of resolving them with ambient `BW_SESSION`.
- Approval grants fingerprint the exact argv vector with length-prefixed encoding and shell-quoted display, removing argument-boundary collisions.
- Release publish job requires the tag commit to be an ancestor of `origin/main`; all third-party Actions are pinned to full commit SHAs; npm is pinned to `11.21.3` with scripts disabled.
- Upgraded `rusqlite`/`libsqlite3-sys` to `0.44.0`/`0.41.0` (fixes bundled SQLite advisory `RUSTSEC-2026-0459`) and `keyring`/`zbus` to `4.2.0`/`5.19.1` (fixes `RUSTSEC-2026-0724`).

### Changed

- On first owner open, existing vaults migrate to schema v4; headless API-key access requires the schema v4 vault.
- Old remembered approval grants do not match the new unambiguous command fingerprint and require approval again.
- `clavely update` writes no npm lifecycle scripts during the global install.

### Migration notes

- Run any owner command once with the master key/keyring available to migrate a v3 vault to v4.
- Bitwarden commands with a `bw:` secret must run in owner mode (terminal + master key), not with `CLAVELY_API_KEY`.
- Create a new API key grant only after the owner migration if you use headless API keys.

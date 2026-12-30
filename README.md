<p align="center">
  <img src="assets/banner.svg" alt="clavely — secrets your agents can use, never read." width="100%">
</p>

<p align="center">
  <a href="https://clavely.agigena.com"><img alt="website" src="https://img.shields.io/badge/website-clavely.agigena.com-818cf8?labelColor=0b0f19&style=flat-square"></a>
  <a href="https://www.npmjs.com/package/clavely"><img alt="npm" src="https://img.shields.io/npm/v/clavely?labelColor=0b0f19&color=22d3ee&style=flat-square"></a>
  <a href="LICENSE-MIT"><img alt="license" src="https://img.shields.io/badge/license-MIT-e879f9?labelColor=0b0f19&style=flat-square"></a>
  <img alt="MCP stdio" src="https://img.shields.io/badge/MCP-stdio-818cf8?labelColor=0b0f19&style=flat-square">
  <img alt="Rust CLI" src="https://img.shields.io/badge/CLI-Rust-67e8f9?labelColor=0b0f19&style=flat-square">
  <a href="https://www.tensorblock.co/mcp/servers/github-agustin-gigena-clavely-aede2387"><img src="https://mcp-index.tensorblock.co/v1/servers/github-agustin-gigena-clavely-aede2387/badge.svg" alt="Indexed on TensorBlock MCP Index" /></a>
  <a href="https://www.skills.sh/Agustin-Gigena/clavely/clavely"><img alt="skills.sh" src="https://skills.sh/b/Agustin-Gigena/clavely"></a>
</p>

<p align="center">
  <strong>A secret broker for coding agents.</strong><br>
  Store secrets encrypted locally or live from Bitwarden. Agents can use them — never read them.
</p>

<p align="center">
  <a href="https://clavely.agigena.com">Website</a> · <a href="#install">Install</a> · <a href="#quick-start">Quick start</a> · <a href="#agent-skill">Agent skill</a> · <a href="#mcp">MCP</a> · <a href="#commands">Commands</a> · <a href="#security">Security</a> · <a href="THREAT-MODEL.md">Threat model</a> · <a href="docs/DEMO.md">Demo</a> · <a href="docs/USER_GUIDE.md">User guide</a>
</p>

## Why clavely

- **Values stay out of the model context.** Secrets are `{ name, value, description }`; agents can list only `name` and `description`. There is no command, tool, or flag that prints a value.
- **Built for agent harnesses.** A small Rust CLI, a skill that teaches safe usage, and a two-tool stdio MCP server: `list_secrets` and `run_command`.
- **Approval is the default.** `ask` secrets require confirmation on `/dev/tty`; a remembered grant is bound to the project root, secret name, and a length-prefixed SHA-256 fingerprint of the exact argv vector (shell-quoted for display).
- **Scoped access for agents, enforced with keys.** Each local secret is encrypted with its own random data key. Owner access unwraps that key with the OS keyring master key; each `CLAVELY_API_KEY` holds an X25519 capability keypair and receives only the secret keys granted to it, wrapped to its public key. A leaked or headless agent key can decrypt only its granted local secrets, without the master key or OS keyring. Folder grants include descendants and future secrets. Child processes never see `CLAVELY_API_KEY` or `BW_SESSION`; Bitwarden-backed secrets require owner authentication and are not resolved with an API key.
- **Local-first, with live vault references.** Encrypt values locally with XChaCha20-Poly1305 per-secret data keys, or store a `bw:item[/field]` reference that resolves from Bitwarden on every run.

> To let a coding agent install the CLI, skill, and MCP server into its own harness, paste this prompt:
>
> ```text
> Read https://github.com/Agustin-Gigena/clavely/blob/main/agent-install.md and follow it to install the clavely CLI, agent skill, and MCP server in the harness you are running in. Do not initialize a vault, create API keys, or ask for secrets.
> ```

Learn more at <https://clavely.agigena.com>. See the [User Guide](docs/USER_GUIDE.md) for a step-by-step walkthrough covering installation, approvals, Bitwarden, agent integrations, and troubleshooting. For a reproducible fake-value demo, see [docs/DEMO.md](docs/DEMO.md).

## Install

Requires Node.js 18+ for the npm shim. The CLI itself is a single Rust binary; the npm package bundles builds for linux-x64, linux-arm64, darwin-x64, darwin-arm64, and win32-x64. See [install.md](install.md) for local and Dev Container installation, including how to mount the vault path for shared or persistent secrets.

```sh
npm install -g clavely
# or download a platform tarball from https://github.com/Agustin-Gigena/clavely/releases
```

## Quick start

```sh
clavely init
# choose storage: local / bitwarden / both, default approval: ask (recommended) / auto,
# and an owner password of at least 12 characters

printf '%s' 'sk-...' | clavely set OPENAI_API_KEY --description "OpenAI API key"
clavely list --json

clavely run --with OPENAI_API_KEY -- sh -c 'curl -sS https://api.openai.com/v1/models -H "Authorization: Bearer $OPENAI_API_KEY"'
```

`clavely init` asks for the owner password twice with hidden input on `/dev/tty`, and `clavely set NAME` prompts for the value with hidden input in a terminal instead of reading stdin. Values and passwords are never passed as command-line arguments or written to shell history.

Owner commands (`set`, `move`, `folders`, `approval`, `rm`, `key`, `owner passwd`, `history`) require interactive owner authentication on `/dev/tty`; if `CLAVELY_API_KEY` is set they still prompt for the owner password. `list`, `run`, and `mcp` accept either the owner password or a scoped API key; without either credential they fail.

### Folders and scoped API keys

Organize secrets into folders and grant an agent access to a subtree:

```sh
clavely set DEPLOY_TOKEN --folder work/clients/acme --description "Acme deploy token"
clavely move DEPLOY_TOKEN work
clavely folders --json
clavely list --folder work

clavely key create agent-cursor --folder work --secret OPENAI_API_KEY
# copy the printed clv_... token now; it is shown once and only its hash/public key are stored

export CLAVELY_API_KEY='clv_...'
clavely list --json        # only granted secrets, still { name, description }
clavely run --with DEPLOY_TOKEN -- sh -c 'deploy-tool --token "$DEPLOY_TOKEN"'
```

A folder grant covers secrets in that folder and all descendants, including secrets added later. Repeat `--folder` and `--secret` to accumulate grants. `clavely key list`, `key grant`, `key revoke`, `key rotate`, and `key delete` manage keys and scopes. Each grant also reconciles the wrapped per-secret keys stored beside the vault: creating, granting, revoking, moving a secret between folders, or rotating a key updates which data keys that key can decrypt. The CLI and MCP server strip `CLAVELY_API_KEY` from child processes, and `list --json` never returns values or tokens.

If you set `CLAVELY_API_KEY` for an agent, prefer the MCP server's `env` configuration instead of exporting it in your interactive shell; owner commands still prompt for the owner password when the variable is set.

### Bitwarden

The Bitwarden commands below require a vault initialized with `both` storage. Unlock Bitwarden first, then choose `both` during `clavely init` in Quick start above, or for a fresh vault run once:

```sh
export BW_SESSION="$(bw unlock --raw)"
clavely init --storage both --default-approval ask
```

Then store references:

```sh
clavely set GH_TOKEN --from-bw "GitHub token"          # defaults to login.password
clavely set REGION --from-bw "AWS account/region"      # field = username | notes | custom field name
```

Bitwarden-backed secrets store a live reference (`bw:item[/field]`) and are resolved on every `clavely run`, so rotation in Bitwarden takes effect immediately. `BW_SESSION` must be present and the vault unlocked.

### Agent skill

Install the skill straight from npm with `npx` (no global CLI required for this step):

```sh
mkdir -p ~/.agents/skills/clavely
npx --yes clavely skill > ~/.agents/skills/clavely/SKILL.md
```

If `clavely` is already on your `PATH`, `clavely skill > ~/.agents/skills/clavely/SKILL.md` is equivalent. Adjust the directory to your agent's skills folder (for example `~/.claude/skills`, `~/.codex/skills`, or `~/.qwen/skills`). The skill teaches the agent to discover names with `clavely list --json`, use secrets only through `clavely run --with`, never try to read values, and stop on exit code 3.

Or install it through skills.sh with the skills CLI (Node.js 22.20+):

```sh
npx skills add Agustin-Gigena/clavely
```

The skill listing is at <https://www.skills.sh/Agustin-Gigena/clavely/clavely>.

### MCP

`clavely mcp` is a stdio MCP server exposing exactly two tools:

- `list_secrets` → `[{ "name", "description" }]`
- `run_command({ "command", "secrets" })` → `{ "stdout", "stderr", "exit_code" }` (redacted)

Example client configuration with a scoped key supplied by the user:

```json
{
  "mcpServers": {
    "clavely": {
      "command": "clavely",
      "args": ["mcp"],
      "env": {
        "CLAVELY_API_KEY": "<user-supplied scoped clv_... key>"
      }
    }
  }
}
```

Without `CLAVELY_API_KEY`, `clavely mcp` requires interactive owner authentication on `/dev/tty` at startup; there is no unauthenticated mode. With a key, only its granted secrets are visible.

There is no tool to read a value. Approval prompts go to `/dev/tty`; if no terminal is available and the secret requires approval, the tool returns an error.

### Web UI

`clavely ui` starts the embedded owner console, a Preact UI for managing secrets, folders, scoped API keys, usage history, and session settings from the browser:

```sh
clavely ui
clavely ui --port 9090 --no-open
```

- `--port PORT` changes the loopback port (default `8787`).
- `--no-open` skips the browser launch; open the printed loopback URL yourself when no launcher is available or the browser is on another machine.
- `clavely ui` authenticates the owner password on `/dev/tty` before the server binds; `CLAVELY_API_KEY` is ignored and never grants UI access. The browser page then asks for the owner password again to obtain an in-memory session token sent in the `X-Clavely-Session` header; no session or bootstrap token is put in URLs, cookies, argv, or logs.
- The server binds only `127.0.0.1`, requires a matching `Origin` and CSRF token on mutations, and rejects requests with an unexpected `Host` header. Failed owner logins are throttled after five attempts (30 seconds, doubling to 5 minutes), and oversized password payloads are rejected.
- Values are write-only: the UI and API can create or replace a local secret value or Bitwarden reference, but no endpoint returns a local secret value; reads return metadata only. Created or rotated API key tokens are displayed once and are not stored by the browser.

The built frontend is embedded in release binaries from `web/dist`. To run from source, build it with `npm --prefix web ci && npm --prefix web run build` before `cargo build` or `cargo run`.

## Commands

| Command | Description |
| --- | --- |
| `clavely init [--storage local\|bitwarden\|both] [--default-approval ask\|auto]` | Create the vault and master key, and set the owner password (12+ chars, hidden prompt on `/dev/tty`). `--storage` and `--default-approval` are required when stdin is not a TTY; setting the owner password still requires `/dev/tty`. |
| `clavely owner passwd` | Set or change the owner password (verifies the current one first). |
| `clavely set NAME [--description TEXT] [--approval ask\|auto] [--from-bw "item[/field]"] [--local] [--folder PATH]` | Create or replace a secret. Local values come from a hidden prompt or stdin. |
| `clavely list [--json] [--folder PATH]` | List only `name` and `description`, optionally within a folder subtree. |
| `clavely history [NAME] [--json]` | Show owner-only usage history for a secret (or all secrets): timestamp, secret, and the API key name or `owner` that used it. |
| `clavely move NAME PATH` | Move a secret to a folder (`/` for root). |
| `clavely folders [--json]` | Show folders and their direct secrets. |
| `clavely approval NAME ask\|auto` | Change a secret's approval policy. |
| `clavely rm NAME` | Remove a secret, its policy, and its grants. |
| `clavely run --with A,B -- cmd [args...]` | Run a command with secrets injected as environment variables and output redacted. Requires owner auth or a scoped API key. Returns the child's exit code. |
| `clavely key create NAME [--secret S]... [--folder F]...` | Create a scoped API key and print the `clv_...` token once. |
| `clavely key list [--json]` | List API key names and grants (no tokens or hashes). |
| `clavely key grant NAME [--secret S]... [--folder F]...` | Add secret and folder grants to a key. |
| `clavely key revoke NAME [--secret S]... [--folder F]...` | Remove secret and folder grants from a key. |
| `clavely key delete NAME` | Delete an API key and its wrapped secret keys. |
| `clavely key rotate NAME` | Replace the token/keypair for an existing key, rebuild its wraps for current grants, and print the new `clv_...` token once. Use this for v2 keys after upgrade and for rotation. |
| `clavely mcp` | Run the MCP server over stdio. Requires `CLAVELY_API_KEY` or owner auth. |
| `clavely ui [--port PORT] [--no-open]` | Serve the embedded owner web console on `127.0.0.1` (default port `8787`) after `/dev/tty` owner authentication; `CLAVELY_API_KEY` is ignored. |
| `clavely skill` | Print the agent skill (`SKILL.md`). |
| `clavely update` | Check npm for the latest release and run `npm install -g clavely@latest` only if a different version is available. |

Exit codes: `0` success (or the child's exit code for `run`), `2` usage/config/auth/scope/I/O error, `3` denied by the user or no approval terminal available, `4` secret resolution failure (Bitwarden), `5` keyring/cipher/vault failure.

Vaults created by v0.1 migrate automatically to schema v2 on first open. They have no owner password yet; the first command that needs owner authentication prompts you to create one (12+ chars on `/dev/tty`) and stores its Argon2id hash.

Vaults created by v0.2 migrate to schema v3 on the first owner open with the master key: each local value is re-encrypted under its own random data key, wrapped by the master key. Legacy API keys created before schema v3 do not have a capability keypair; their grants remain visible, but local secrets cannot be decrypted until you run `clavely key rotate NAME` and update the stored token. Vaults from earlier releases then migrate to schema v4, which adds an HMAC-SHA256 metadata MAC keyed from the master key and verified fail-closed on owner open. Headless/Dev Container agents should use rotated `CLAVELY_API_KEY` values and can run local secrets with only `vault.db`, without the OS keyring; Bitwarden-backed secrets require owner authentication.

## Approval

Each secret has a policy:

- `ask` (default): before a command runs with the secret, clavely prompts on `/dev/tty`: `[o] once`, `[r] remember this command for this project`, `[n] deny` (Enter denies).
- `auto`: no prompt.

"Remember" stores a grant for the project root (nearest ancestor with `.git`, else the current directory), the secret name, and a SHA-256 fingerprint of the full command. Changing the command or project asks again. When no terminal is available and a grant does not exist, the request is denied.

## Security

See [THREAT-MODEL.md](THREAT-MODEL.md) for the full threat model and limitations. Report vulnerabilities privately following [SECURITY.md](SECURITY.md).

### Threat model

In scope:

- Accidental leakage of a secret value into the model context, chat history, logs, or command output.
- Use of a secret without the user's consent (approval flow).
- Confidentiality at rest if the vault file is copied (values are encrypted under per-secret data keys).
- Capability scoping for agents: an API key can decrypt only local secrets that have a data-key wrap for that key, even if the agent has read access to `vault.db`.
- Integrity of owner-managed authorization metadata (`source`, `bw_ref`, `folder`, policies, grants, API key rows, and wraps) via an HMAC-SHA256 metadata MAC keyed from the master key and checked fail-closed on owner open.

Out of scope (documented, not prevented):

- A determined agent can exfiltrate a value it is allowed to run with (for example base64-encoding it, sending it over the network, or reading `/proc/<pid>/environ` as the same user).
- Root access or access to the OS keyring; any process holding a scoped API key can decrypt and exfiltrate exactly the local secrets granted to that key.
- A determined agent can also inspect secret metadata (names, descriptions, folders, grants, wrapped keys, and usage history) in `vault.db`; history never contains secret values or API key tokens.
- Short or pathological values can make redaction noisy; they are still redacted.

### Web UI

- `clavely ui` binds only `127.0.0.1` and authenticates the owner on `/dev/tty` before serving a request; `CLAVELY_API_KEY` is ignored for UI access. The browser page signs in with the owner password over the loopback API, obtaining an in-memory session token (sent in `X-Clavely-Session`, never a cookie or browser storage) plus a CSRF token required for every mutating request. The server checks that `Host` and `Origin` match the loopback address, sends a strict Content-Security-Policy and `no-referrer`/`nosniff` headers, and marks API responses `no-store`. Secret values are write-only through the API: create and replace accept a local value or Bitwarden reference, while reads return metadata only and never a local value.

### Cryptography

- Master key: 32 random bytes stored in the OS keyring (`clavely` / `master-key`), used to wrap each secret's data key for the owner. There is no passphrase fallback in v0.2.
- Per-secret data key (DEK): 32 random bytes per local secret. Values are encrypted with XChaCha20-Poly1305 using the DEK, a random 24-byte nonce, and AAD `clavely:v1:<name>`, so a ciphertext cannot be moved to another secret name.
- Owner wrap: DEK encrypted with XChaCha20-Poly1305 under the master key with AAD bound to the secret name (`clavely:wrap:v1:owner:<name>`).
- API capability keys: `clv_` tokens contain a 32-byte X25519 private seed. The vault stores only the token's SHA-256 hash for lookup and the X25519 public key. To grant a secret to a key, the owner generates an ephemeral X25519 keypair, derives a wrap key with HKDF-SHA256 from the ECDH shared secret, and encrypts the DEK with XChaCha20-Poly1305 bound to key id, public key, and secret name. The API key holder unwraps only those wrapped DEKs; it never needs the master key.
- Blob formats are versioned (`0x01 || nonce(24) || ciphertext+tag(16)` for values/owner wraps, and a versioned ephemeral-public + nonce + ciphertext envelope for API wraps) so envelopes can evolve without touching metadata.
- Metadata MAC: all authorization-relevant metadata rows and the secrets metadata (`description`, `source`, `value_enc`, `bw_ref`, `folder`) are serialized canonically and authenticated with HMAC-SHA256 using a key derived from the master key via HKDF-SHA256. Owner open verifies it fail-closed; metadata mutations reseal it in the same SQLite transaction.
- Process memory holding secrets is zeroized where practical.

### Post-quantum note

Local value encryption is symmetric XChaCha20-Poly1305; a 256-bit key retains roughly 128 bits of security against Grover's algorithm. Granting keys to API capabilities uses X25519 ECDH, which is not post-quantum. That exchange is only needed when wrapping a per-secret DEK to a new API key; a hybrid X25519 + ML-KEM envelope can be introduced later behind a versioned wrap format without breaking existing vaults. Agents that need long-term harvest-resistant wrapping should keep vault access on the host or rotate agent keys.

## Limitations

- `ask` secrets cannot be used without a terminal unless a grant exists or the policy is `auto`.
- Owner operations (`init`, `set`, `move`, `key ...`, and owner-mode `run`/`mcp`) require the OS keyring to unwrap the master key. Headless environments without a Secret Service can still use `list`, `run`, and `mcp` with a scoped `CLAVELY_API_KEY` and a copied/mounted `vault.db` that already has schema v4 metadata MAC and schema v3 wraps for that key. Bitwarden-backed secrets require owner authentication and cannot be resolved by an API key.
- Legacy API keys from schema v2 have no capability keypair and cannot decrypt local secrets until rotated with `clavely key rotate NAME`.
- Bitwarden resolution requires `BW_SESSION`; an expired session returns exit code 4 until the user unlocks the vault again.
- MCP `run_command` buffers output until the command finishes (no streaming).
- `clavely ui` requires a terminal for `/dev/tty` owner authentication and binds only `127.0.0.1`; use `--no-open` when no browser launcher is available, open the printed URL yourself, and enter the owner password in the browser.
- The npm package bundles prebuilt binaries for linux-x64, linux-arm64, darwin-x64, darwin-arm64, and win32-x64; other platforms can use a release tarball.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, checks, and pull request guidelines. The published npm launcher still supports Node.js 18+; frontend tests and builds require Node.js 22.22.2+ (CI uses Node 24).

```sh
npm --prefix web ci
npm --prefix web test
npm --prefix web run typecheck
npm --prefix web run build
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo test --features test-keyring
node --check npm/clavely/bin/clavely.js
node --check scripts/prepare-npm-package.js
node --check scripts/set-npm-version.js
```

The frontend is embedded at compile time from `web/dist`; run `npm --prefix web ci && npm --prefix web run build` before any `cargo build`, `cargo run`, or Rust test from a fresh checkout. The release workflow builds `web/dist` in a separate `web` job and passes it to every matrix build with the `web-dist` artifact. `test-keyring` swaps the OS keyring for `$CLAVELY_HOME/master.key` and honors `CLAVELY_TEST_NO_TTY`; it is never enabled in release builds.

### Releasing and npm Trusted Publishing

The release workflow publishes with npm Trusted Publishing (OIDC) from GitHub Actions: the `publish` job has `id-token: write`, runs on Node 24, installs pinned npm 11.21.3 with `--ignore-scripts`, verifies that the tag commit is an ancestor of `origin/main`, and pins all third-party Actions to full commit SHAs. It does not use an `NPM_TOKEN` secret or `NODE_AUTH_TOKEN`; the repository must be public.

The release also produces `SHA256SUMS`, a source SPDX SBOM (`clavely.spdx.json`), and Sigstore attestations for the release tarballs using `actions/attest-build-provenance` and `actions/attest-sbom`. Verify a downloaded tarball and its attestation with:

```sh
sha256sum -c SHA256SUMS
gh attestation verify clavely-linux-x64.tar.gz --repo Agustin-Gigena/clavely
```

CI runs `cargo audit` against `Cargo.lock`, and Dependabot tracks the Cargo dependency graph weekly.

Published package: `clavely` (unscoped, one Trusted Publisher). The tarball contains the README, MIT license, Node shim (`bin/clavely.js`), and the five prebuilt binaries under `bin/<platform>/` (`linux-x64`, `linux-arm64`, `darwin-x64`, `darwin-arm64`, `win32-x64`); the shim selects the host binary. `scripts/prepare-npm-package.js` copies the README with absolute documentation links and the license into `npm/clavely` before publish.

#### One-time first-publish bootstrap

npm only allows configuring a Trusted Publisher for a package that already exists on the registry. Bootstrap `clavely` once before the first OIDC release:

1. Create a minimal package (a `0.0.1` placeholder is enough: `name`, `version`, `license: "MIT"`, `repository`).
2. Publish it with `npm publish --access public`, approving the one-time password interactively (or with a temporary automation or granular access token with publish rights and 2FA bypass, revoked afterwards; never store that token in the repository or as an `NPM_TOKEN` secret).
3. Configure the Trusted Publisher for `clavely` (settings below). The release workflow then publishes real releases with OIDC and automatic provenance.

#### Trusted Publisher settings

Open **Settings → Trusted Publishing** for `clavely` on npmjs.com and add a GitHub Actions publisher with:

- Organization or user: `Agustin-Gigena`
- Repository: `clavely`
- Workflow filename: `release.yml` (relative to `.github/workflows/`)
- Environment: leave empty
- Allowed actions: `npm publish`

Or, once the package exists and npm >= 11.5.1 is authenticated:

```sh
npm trust github clavely --file release.yml --repo Agustin-Gigena/clavely --allow-publish
npm trust list clavely
```

### Versioning

clavely uses [Semantic Versioning 2.0.0](https://semver.org/): `MAJOR.MINOR.PATCH`. See [CHANGELOG.md](CHANGELOG.md) for release notes.

- While on `0.x`, `MINOR` increments for features and breaking changes, and `PATCH` increments for backward-compatible fixes. From `1.0.0`, standard SemVer rules apply: `MAJOR` for incompatible changes, `MINOR` for backward-compatible features, and `PATCH` for backward-compatible fixes.
- Git tags use `vMAJOR.MINOR.PATCH`; package versions (`Cargo.toml`, `Cargo.lock`, `npm/clavely/package.json`, and npm) omit the `v`. `Cargo.toml` is the source of truth and the release workflow verifies that the tag matches it; `clavely --version` reports that version.
- Published versions and pushed tags are immutable; never reuse or move one. Ship fixes under a new `PATCH` (or `MINOR` while `0.x`) version. The current publish workflow always tags npm `latest`, so do not push pre-release tags until it supports a non-`latest` dist-tag.
- The vault `schema_version` is an independent integer for database migrations; it is not the package version. Schema migrations ship with the corresponding package release and preserve existing vaults.

#### Release checklist

1. Build the frontend (`npm --prefix web ci && npm --prefix web run build`), bump `version` in `Cargo.toml`, run `cargo check` to refresh `Cargo.lock`, and update `npm/clavely/package.json`; commit them with the changelog.
2. Push `main` (CI runs), then create and push the tag:

```sh
git tag -a vX.Y.Z -m "clavely vX.Y.Z"
git push origin vX.Y.Z
```

3. The release workflow builds the five targets, adds the README, license, and binaries to `npm/clavely`, generates `SHA256SUMS` and `clavely.spdx.json`, creates build-provenance and SBOM attestations, publishes the single `clavely` package with OIDC, and creates a GitHub Release with one `.tar.gz` per target plus checksums and SBOM. The tag must point at the commit whose `Cargo.toml` version matches the tag (the workflow verifies this) and whose `release.yml` contains the OIDC publish steps; re-run the workflow from the Actions tab if needed.

## Roadmap

- 1Password provider.
- Passphrase fallback (Argon2id) when no keyring is available.
- Audit log and per-secret command allowlists.
- Sync/sharing with a hybrid X25519 + ML-KEM envelope.

## Sponsorship

If clavely is useful to you, consider sponsoring its development on [GitHub Sponsors](https://github.com/sponsors/Agustin-Gigena).

## License

Licensed under the MIT License. See [LICENSE-MIT](LICENSE-MIT).

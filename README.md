<p align="center">
  <img src="assets/banner.svg" alt="clavely — secrets your agents can use, never read." width="100%">
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/clavely"><img alt="npm" src="https://img.shields.io/npm/v/clavely?labelColor=0b0f19&color=22d3ee&style=flat-square"></a>
  <a href="LICENSE-MIT"><img alt="license" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-e879f9?labelColor=0b0f19&style=flat-square"></a>
  <img alt="MCP stdio" src="https://img.shields.io/badge/MCP-stdio-818cf8?labelColor=0b0f19&style=flat-square">
  <img alt="Rust CLI" src="https://img.shields.io/badge/CLI-Rust-67e8f9?labelColor=0b0f19&style=flat-square">
</p>

<p align="center">
  <strong>A secret broker for coding agents.</strong><br>
  Store secrets encrypted locally or live from Bitwarden. Agents can use them — never read them.
</p>

<p align="center">
  <a href="#install">Install</a> · <a href="#quick-start">Quick start</a> · <a href="#agent-skill">Agent skill</a> · <a href="#mcp">MCP</a> · <a href="#commands">Commands</a> · <a href="#security">Security</a> · <a href="docs/USER_GUIDE.md">User guide</a>
</p>

## Why clavely

- **Values stay out of the model context.** Secrets are `{ name, value, description }`; agents can list only `name` and `description`. There is no command, tool, or flag that prints a value.
- **Built for agent harnesses.** A small Rust CLI, a skill that teaches safe usage, and a two-tool stdio MCP server: `list_secrets` and `run_command`.
- **Approval is the default.** `ask` secrets require confirmation on `/dev/tty`; a remembered grant is bound to the project root, secret name, and SHA-256 fingerprint of the exact command.
- **Scoped access for agents.** Owner commands use an interactive owner password on `/dev/tty`; agents use `CLAVELY_API_KEY` keys limited to granted secrets or folder subtrees. Folder grants include descendants and future secrets. Child processes never see `CLAVELY_API_KEY`.
- **Local-first, with live vault references.** Encrypt values locally with XChaCha20-Poly1305 and an OS keyring, or store a `bw:item[/field]` reference that resolves from Bitwarden on every run.

> To let a coding agent install the CLI, skill, and MCP server into its own harness, paste the prompt from [agent-install.md](agent-install.md).

See the [User Guide](docs/USER_GUIDE.md) for a step-by-step walkthrough covering installation, approvals, Bitwarden, agent integrations, and troubleshooting.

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

Owner commands (`set`, `move`, `folders`, `approval`, `rm`, `key`, `owner passwd`) require interactive owner authentication on `/dev/tty` and refuse to run while `CLAVELY_API_KEY` is set. `list`, `run`, and `mcp` accept either the owner password or a scoped API key; without either credential they fail.

### Folders and scoped API keys

Organize secrets into folders and grant an agent access to a subtree:

```sh
clavely set DEPLOY_TOKEN --folder work/clients/acme --description "Acme deploy token"
clavely move DEPLOY_TOKEN work
clavely folders --json
clavely list --folder work

clavely key create agent-cursor --folder work --secret OPENAI_API_KEY
# copy the printed clv_... token now; it is shown once and only its hash is stored

export CLAVELY_API_KEY='clv_...'
clavely list --json        # only granted secrets, still { name, description }
clavely run --with DEPLOY_TOKEN -- sh -c 'deploy-tool --token "$DEPLOY_TOKEN"'
```

A folder grant covers secrets in that folder and all descendants, including secrets added later. Repeat `--folder` and `--secret` to accumulate grants. `clavely key list`, `key grant`, `key revoke`, and `key delete` manage keys and scopes. The CLI and MCP server strip `CLAVELY_API_KEY` from child processes, and `list --json` never returns values or tokens.

If you set `CLAVELY_API_KEY` for an agent, do not keep it in your own interactive shell when using owner commands; unset it or use the MCP server's `env` configuration instead.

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

## Commands

| Command | Description |
| --- | --- |
| `clavely init [--storage local\|bitwarden\|both] [--default-approval ask\|auto]` | Create the vault and master key, and set the owner password (12+ chars, hidden prompt on `/dev/tty`). `--storage` and `--default-approval` are required when stdin is not a TTY; setting the owner password still requires `/dev/tty`. |
| `clavely owner passwd` | Set or change the owner password (verifies the current one first). |
| `clavely set NAME [--description TEXT] [--approval ask\|auto] [--from-bw "item[/field]"] [--local] [--folder PATH]` | Create or replace a secret. Local values come from a hidden prompt or stdin. |
| `clavely list [--json] [--folder PATH]` | List only `name` and `description`, optionally within a folder subtree. |
| `clavely move NAME PATH` | Move a secret to a folder (`/` for root). |
| `clavely folders [--json]` | Show folders and their direct secrets. |
| `clavely approval NAME ask\|auto` | Change a secret's approval policy. |
| `clavely rm NAME` | Remove a secret, its policy, and its grants. |
| `clavely run --with A,B -- cmd [args...]` | Run a command with secrets injected as environment variables and output redacted. Requires owner auth or a scoped API key. Returns the child's exit code. |
| `clavely key create NAME [--secret S]... [--folder F]...` | Create a scoped API key and print the `clv_...` token once. |
| `clavely key list [--json]` | List API key names and grants (no tokens or hashes). |
| `clavely key grant NAME [--secret S]... [--folder F]...` | Add secret and folder grants to a key. |
| `clavely key revoke NAME [--secret S]... [--folder F]...` | Remove secret and folder grants from a key. |
| `clavely key delete NAME` | Delete an API key. |
| `clavely mcp` | Run the MCP server over stdio. Requires `CLAVELY_API_KEY` or owner auth. |
| `clavely skill` | Print the agent skill (`SKILL.md`). |

Exit codes: `0` success (or the child's exit code for `run`), `2` usage/config/auth/scope/I/O error, `3` denied by the user or no approval terminal available, `4` secret resolution failure (Bitwarden), `5` keyring/cipher/vault failure.

Vaults created by v0.1 migrate automatically to schema v2 on first open. They have no owner password yet; the first command that needs owner authentication prompts you to create one (12+ chars on `/dev/tty`) and stores its Argon2id hash.

## Approval

Each secret has a policy:

- `ask` (default): before a command runs with the secret, clavely prompts on `/dev/tty`: `[o] once`, `[r] remember this command for this project`, `[n] deny` (Enter denies).
- `auto`: no prompt.

"Remember" stores a grant for the project root (nearest ancestor with `.git`, else the current directory), the secret name, and a SHA-256 fingerprint of the full command. Changing the command or project asks again. When no terminal is available and a grant does not exist, the request is denied.

## Security

### Threat model

In scope:

- Accidental leakage of a secret value into the model context, chat history, logs, or command output.
- Use of a secret without the user's consent (approval flow).
- Confidentiality at rest if the vault file is copied (values are encrypted).

Out of scope (documented, not prevented):

- A determined agent can exfiltrate a value it is allowed to run with (for example base64-encoding it, sending it over the network, or reading `/proc/<pid>/environ` as the same user).
- Root access or access to the OS keyring.
- Short or pathological values can make redaction noisy; they are still redacted.

### Cryptography

- Master key: 32 random bytes stored in the OS keyring (`clavely` / `master-key`). There is no passphrase fallback in v1.
- Values: XChaCha20-Poly1305 with a random 24-byte nonce and AAD `clavely:v1:<name>`, so a ciphertext cannot be moved to another secret name.
- Blob format: `0x01 || nonce(24) || ciphertext+tag(16)`. The version byte allows a future envelope migration without touching the database.
- Process memory holding secrets is zeroized where practical.

### Post-quantum note

clavely uses only symmetric cryptography: there is no key exchange, no public key, and nothing that "harvest now, decrypt later" could target. A 256-bit key retains roughly 128 bits of security against Grover's algorithm, which is sufficient. Adding a KEM (ML-KEM/Kyber) would not improve this model; it would only be needed for future multi-device sync or secret sharing, which is why the ciphertext format is versioned. A hybrid X25519 + ML-KEM envelope can be introduced later without breaking existing vaults.

## Limitations

- `ask` secrets cannot be used without a terminal unless a grant exists or the policy is `auto`.
- The OS keyring is required; headless environments without a Secret Service (or equivalent) are not supported in v1.
- Bitwarden resolution requires `BW_SESSION`; an expired session returns exit code 4 until the user unlocks the vault again.
- MCP `run_command` buffers output until the command finishes (no streaming).
- The npm package bundles prebuilt binaries for linux-x64, linux-arm64, darwin-x64, darwin-arm64, and win32-x64; other platforms can use a release tarball.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo test --features test-keyring
node --check npm/clavely/bin/clavely.js
node --check scripts/set-npm-version.js
```

`test-keyring` swaps the OS keyring for `$CLAVELY_HOME/master.key` and honors `CLAVELY_TEST_NO_TTY`; it is never enabled in release builds.

### Releasing and npm Trusted Publishing

The release workflow publishes with npm Trusted Publishing (OIDC) from GitHub Actions: the `publish` job has `id-token: write`, runs on Node 24, and installs npm >= 11.5.1 before publishing. It does not use an `NPM_TOKEN` secret or `NODE_AUTH_TOKEN`; the repository must be public.

Published package: `clavely` (unscoped, one Trusted Publisher). The tarball contains the Node shim (`bin/clavely.js`) and the five prebuilt binaries under `bin/<platform>/` (`linux-x64`, `linux-arm64`, `darwin-x64`, `darwin-arm64`, `win32-x64`); the shim selects the host binary.

#### One-time first-publish bootstrap

npm only allows configuring a Trusted Publisher for a package that already exists on the registry. Bootstrap `clavely` once before the first OIDC release:

1. Create a minimal package (a `0.0.1` placeholder is enough: `name`, `version`, `license: "MIT OR Apache-2.0"`, `repository`).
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

clavely uses [Semantic Versioning 2.0.0](https://semver.org/): `MAJOR.MINOR.PATCH`.

- While on `0.x`, `MINOR` increments for features and breaking changes, and `PATCH` increments for backward-compatible fixes. From `1.0.0`, standard SemVer rules apply: `MAJOR` for incompatible changes, `MINOR` for backward-compatible features, and `PATCH` for backward-compatible fixes.
- Git tags use `vMAJOR.MINOR.PATCH`; package versions (`Cargo.toml`, `Cargo.lock`, `npm/clavely/package.json`, and npm) omit the `v`. `Cargo.toml` is the source of truth and the release workflow verifies that the tag matches it; `clavely --version` reports that version.
- Published versions and pushed tags are immutable; never reuse or move one. Ship fixes under a new `PATCH` (or `MINOR` while `0.x`) version. The current publish workflow always tags npm `latest`, so do not push pre-release tags until it supports a non-`latest` dist-tag.
- The vault `schema_version` is an independent integer for database migrations; it is not the package version. Schema migrations ship with the corresponding package release and preserve existing vaults.

#### Release checklist

1. Bump `version` in `Cargo.toml` and run `cargo check` to refresh `Cargo.lock`; commit both.
2. Push `main` (CI runs), then create and push the tag:

```sh
git tag -a vX.Y.Z -m "clavely vX.Y.Z"
git push origin vX.Y.Z
```

3. The release workflow builds the five targets, adds the binaries to `npm/clavely`, publishes the single `clavely` package with OIDC, and creates a GitHub Release with one `.tar.gz` per target. The tag must point at the commit whose `Cargo.toml` version matches the tag (the workflow verifies this) and whose `release.yml` contains the OIDC publish steps; re-run the workflow from the Actions tab if needed.

## Roadmap

- Self-hosted web UI served on localhost.
- 1Password provider.
- Passphrase fallback (Argon2id) when no keyring is available.
- Audit log and per-secret command allowlists.
- Sync/sharing with a hybrid X25519 + ML-KEM envelope.

## Sponsorship

If clavely is useful to you, consider sponsoring its development on [GitHub Sponsors](https://github.com/sponsors/Agustin-Gigena).

## License

Dual-licensed under MIT or Apache-2.0, at your option.

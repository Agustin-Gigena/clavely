# clavely

**A secret broker for coding agents.** Keep secrets encrypted locally or referenced in Bitwarden, and let agents use them in commands without ever seeing the value.

```sh
$ clavely run --with API_KEY -- sh -c 'printf %s "$API_KEY"'
[redacted:API_KEY]
```

clavely stores each secret as `{ name, value, description }`. Agents can list only `name` and `description`; the value is injected into a child process as an environment variable and redacted from its output. There is no command, tool, or flag that prints a value.

## Install

Requires Node.js 18+ for the npm shim. The CLI itself is a single Rust binary.

```sh
npm install -g clavely
# or download a tarball from https://github.com/Agustin-Gigena/clavely/releases
```

## Quick start

```sh
clavely init
# choose storage: local / bitwarden / both, and default approval: ask (recommended) / auto

printf '%s' 'sk-...' | clavely set OPENAI_API_KEY --description "OpenAI API key"
clavely list --json

clavely run --with OPENAI_API_KEY -- sh -c 'curl -sS https://api.openai.com/v1/models -H "Authorization: Bearer $OPENAI_API_KEY"'
```

With a TTY, `clavely set NAME` prompts for the value with hidden input instead of reading stdin. Values are never passed as command-line arguments or written to shell history.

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

```sh
mkdir -p ~/.agents/skills/clavely
clavely skill > ~/.agents/skills/clavely/SKILL.md
```

Adjust the directory to your agent's skills folder. The skill teaches the agent to discover names with `clavely list --json`, use secrets only through `clavely run --with`, never try to read values, and stop on exit code 3.

### MCP

`clavely mcp` is a stdio MCP server exposing exactly two tools:

- `list_secrets` → `[{ "name", "description" }]`
- `run_command({ "command", "secrets" })` → `{ "stdout", "stderr", "exit_code" }` (redacted)

Example client configuration:

```json
{
  "mcpServers": {
    "clavely": {
      "command": "clavely",
      "args": ["mcp"]
    }
  }
}
```

There is no tool to read a value. Approval prompts go to `/dev/tty`; if no terminal is available and the secret requires approval, the tool returns an error.

## Commands

| Command | Description |
| --- | --- |
| `clavely init [--storage local\|bitwarden\|both] [--default-approval ask\|auto]` | Create the vault and master key. Interactive when stdin is a TTY; flags are required otherwise. |
| `clavely set NAME [--description TEXT] [--approval ask\|auto] [--from-bw "item[/field]"] [--local]` | Create or replace a secret. Local values come from a hidden prompt or stdin. |
| `clavely list [--json]` | List only `name` and `description`. |
| `clavely approval NAME ask\|auto` | Change a secret's approval policy. |
| `clavely rm NAME` | Remove a secret, its policy, and its grants. |
| `clavely run --with A,B -- cmd [args...]` | Run a command with secrets injected as environment variables and output redacted. Returns the child's exit code. |
| `clavely mcp` | Run the MCP server over stdio. |
| `clavely skill` | Print the agent skill (`SKILL.md`). |

Exit codes: `0` success (or the child's exit code for `run`), `2` usage/config/I/O error, `3` denied by the user or no terminal available, `4` secret resolution failure (Bitwarden), `5` keyring/cipher/vault failure.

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
- npm distribution relies on `optionalDependencies`; installations that skip optional dependencies can use the release tarball instead.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo test --features test-keyring
node --check npm/clavely/bin/clavely.js
bash -n scripts/npm-platform-package.sh
```

`test-keyring` swaps the OS keyring for `$CLAVELY_HOME/master.key` and honors `CLAVELY_TEST_NO_TTY`; it is never enabled in release builds.

### Releasing and npm Trusted Publishing

The release workflow publishes with npm Trusted Publishing (OIDC) from GitHub Actions: the `publish` job has `id-token: write`, runs on Node 24, and installs npm >= 11.5.1 before publishing. It does not use an `NPM_TOKEN` secret or `NODE_AUTH_TOKEN`; the repository must be public.

Published packages (six in total, and one Trusted Publisher is required for each): one core package `clavely` (the Node shim) plus five platform packages that each ship one native binary as an optional dependency. npm installs only the platform package matching the host OS and CPU:

- `clavely`
- `@clavely/linux-x64`
- `@clavely/linux-arm64`
- `@clavely/darwin-x64`
- `@clavely/darwin-arm64`
- `@clavely/win32-x64`

#### Prerequisite: the `@clavely` npm organization

The five platform packages use the `@clavely` scope, which must exist under your npm account before the bootstrap. Create the organization once at https://www.npmjs.com/org/create with the name `clavely` on the free "Unlimited public packages" plan, then confirm the account can list it:

```sh
npm org ls clavely
```

#### One-time first-publish bootstrap

npm only allows configuring a Trusted Publisher for a package that already exists on the registry. Bootstrap each of the six packages once before the first OIDC release:

1. Create a minimal package for each name (a `0.0.1` placeholder is enough: `name`, `version`, `license: "MIT OR Apache-2.0"`, `repository`).
2. Publish each one using `npm publish --access public` (scoped packages need `--access public` too). If npm prompts for a one-time password, approve it interactively; otherwise use a temporary automation or granular access token with publish rights and 2FA bypass for this bootstrap only. Do not store that token in the repository or as an `NPM_TOKEN` secret, and revoke it when the bootstrap is done.
3. Configure the Trusted Publisher for each package (settings below). The release workflow then publishes the real `0.1.0` release packages with OIDC and automatic provenance.

#### Per-package Trusted Publisher settings

For EACH of `clavely` and the five `@clavely/*` packages, open **Settings → Trusted Publishing** on npmjs.com and add a GitHub Actions publisher with:

- Organization or user: `Agustin-Gigena`
- Repository: `clavely`
- Workflow filename: `release.yml` (relative to `.github/workflows/`)
- Environment: leave empty
- Allowed actions: `npm publish`

Or, once the packages exist and npm >= 11.5.1 is authenticated:

```sh
for pkg in clavely @clavely/linux-x64 @clavely/linux-arm64 @clavely/darwin-x64 @clavely/darwin-arm64 @clavely/win32-x64; do
  npm trust github "$pkg" --file release.yml --repo Agustin-Gigena/clavely --allow-publish
done
```

Check each package with `npm trust list <package>`.

#### Release checklist

1. Bump `version` in `Cargo.toml` and run `cargo check` to refresh `Cargo.lock`; commit both.
2. Push `main` (CI runs), then create and push the tag:

```sh
git tag -a vX.Y.Z -m "clavely vX.Y.Z"
git push origin vX.Y.Z
```

3. The release workflow builds the five targets, publishes the six packages with OIDC, and creates a GitHub Release with `.tar.gz` assets. The tag must point at the commit whose `Cargo.toml` version matches the tag (the workflow verifies this) and whose `release.yml` contains the OIDC publish steps; re-run the workflow from the Actions tab if needed.

## Roadmap

- Self-hosted web UI served on localhost.
- 1Password provider.
- Passphrase fallback (Argon2id) when no keyring is available.
- Audit log and per-secret command allowlists.
- Sync/sharing with a hybrid X25519 + ML-KEM envelope.

## License

Dual-licensed under MIT or Apache-2.0, at your option.

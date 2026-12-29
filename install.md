# Installing clavely

clavely is a local secret broker for coding agents. This page covers the two supported ways to install it: directly on your machine and inside a Dev Container.

## Local installation

### Requirements

- Node.js 18 or newer for the npm launcher.
- An OS keyring: Secret Service on Linux, Keychain on macOS, or Credential Manager on Windows.
- Bitwarden CLI (`bw`) only if you plan to use Bitwarden-backed secrets.
- A terminal for owner commands; privileged prompts are read from `/dev/tty`.
- A web browser for `clavely ui` (optional; not needed for the CLI).

### Install the CLI

```sh
npm install -g clavely
clavely --version
```

The `clavely` npm package is a single package containing the launcher and prebuilt binaries for Linux (`x64`/`arm64`), macOS (`x64`/`arm64`), and Windows (`x64`). On another platform, download a platform tarball from [GitHub Releases](https://github.com/Agustin-Gigena/clavely/releases) and put `clavely` on your `PATH`.

If the command is not found after installing with npm, check that the npm global bin directory is on your `PATH` (`npm prefix -g` prints the prefix; the launcher is in its `bin` directory on Unix and in the prefix directory on Windows).

### First run

```sh
clavely init
```

`init` asks for storage (`local`, `bitwarden`, or `both`), the default approval policy (`ask` is recommended), and an owner password of at least 12 characters. It creates:

- `vault.db` in the clavely configuration directory (`~/.config/clavely` on Linux, `~/Library/Application Support/clavely` on macOS, and `%APPDATA%\clavely` on Windows by default).
- A random 256-bit master key in your OS keyring under service `clavely`, account `master-key`.

Set `CLAVELY_HOME` to use a different vault directory. A single keyring entry belongs to one vault; if you relocate or copy a vault, preserve its master key too. There is no passphrase fallback in v0.2.0. Owner commands need the OS keyring; headless agents can use a scoped `CLAVELY_API_KEY` with a copied/mounted schema-v3 `vault.db` and do not need the master key or a Secret Service.

Create a secret and a scoped key, then use it:

```sh
clavely set OPENAI_API_KEY --description "OpenAI API key"
clavely key create local-agent --folder work --secret OPENAI_API_KEY
export CLAVELY_API_KEY='clv_...'
clavely list --json
clavely run --with OPENAI_API_KEY -- sh -c 'curl -sS https://api.openai.com/v1/models -H "Authorization: Bearer $OPENAI_API_KEY"'
```

The API key is printed once when created; the vault stores its SHA-256 hash for lookup, its X25519 public key, and only the per-secret data keys wrapped to that public key. The `clv_...` token itself is the capability private key, so keep it secret. Owner commands (`set`, `move`, `folders`, `approval`, `rm`, `owner passwd`, and `key ...`) prompt for the owner password on `/dev/tty` even when `CLAVELY_API_KEY` is set; the API key never grants owner access. Use `clavely key rotate NAME` to replace a key token and rebuild its wraps; legacy keys from schema v2 must be rotated once after upgrading.

Optional agent integration:

```sh
# Install the skill for a harness that reads ~/.agents/skills
mkdir -p ~/.agents/skills/clavely
npx --yes clavely skill > ~/.agents/skills/clavely/SKILL.md

# Start the MCP server (requires CLAVELY_API_KEY or owner auth)
clavely mcp
```

### Web UI

Start the embedded owner console from a terminal:

```sh
clavely ui
clavely ui --port 9090 --no-open
```

- `clavely ui` authenticates the owner password on `/dev/tty` before binding `127.0.0.1` (default port `8787`). `CLAVELY_API_KEY` is ignored and never grants UI access.
- `--port PORT` chooses another loopback port. `--no-open` skips the browser launch and prints the loopback URL.
- The browser page asks for the owner password and receives an in-memory session token sent via `X-Clavely-Session`; mutations require the CSRF token and a matching `Origin`. The server checks `Host`, binds only `127.0.0.1`, puts no session token in URLs/cookies/argv/logs, and serves the UI assets embedded in the binary.
- Secret values are write-only: the UI can create or replace a value (local or Bitwarden reference), but reads return metadata only and no endpoint returns a local secret value. API key tokens from create/rotate are shown once.

See the [User Guide](docs/USER_GUIDE.md), [agent-install.md](agent-install.md), and the [MCP section](README.md#mcp) in the README for the full workflow.

## Dev Containers

The Dev Container Feature installs the `clavely` CLI and can optionally configure the agent skill and MCP server in the **project workspace**. It does not create a vault, owner password, secret, or API key.

Add the feature to `.devcontainer/devcontainer.json`:

```json
{
  "name": "clavely example",
  "image": "mcr.microsoft.com/devcontainers/base:ubuntu",
  "remoteUser": "vscode",
  "features": {
    "ghcr.io/Agustin-Gigena/devcontainer-features/clavely:1": {
      "clavelyVersion": "latest",
      "installAgentSkill": true,
      "installMCPServer": true,
      "mcpHarnesses": "claude,codex"
    }
  }
}
```

Feature options:

| Option | Default | Description |
| --- | --- | --- |
| `clavelyVersion` | `latest` | npm version or dist-tag to install. |
| `installAgentSkill` | `false` | Write `.agents/skills/clavely/SKILL.md` and project symlinks for supported harnesses. |
| `installMCPServer` | `false` | Configure project-level MCP files for the selected harnesses. |
| `mcpHarnesses` | `""` | Comma-separated harnesses (`agents`, `claude`, `codex`, `opencode`, `gemini`, `copilot`, `cursor`, `qwen`, `pi`, `oh-my-pi`, or `all`). Empty writes only `.agents/mcp.json` when `installMCPServer` is enabled. |
| `importLocalConfig` | `false` | Copy a mounted local `vault.db` into the container's `CLAVELY_HOME` (the host config directory must be mounted first). |
| `localConfigPath` | `""` | Container path to the mounted config directory or `vault.db`; empty auto-detects common mount locations such as `/mnt/clavely` and `/mnt/host-home/.config/clavely`. |

Project files are written by the feature's `postCreateCommand` in the workspace, never in `$HOME`. If `installMCPServer` is enabled, the generated MCP entry does not contain `CLAVELY_API_KEY`. After the container starts, create or unlock the vault and add the scoped key to the MCP entry's `env` (or your harness's environment) yourself. Never commit a real key to the repository.

To import a host vault instead of binding it at its default path, mount the host config directory (for example at `/mnt/clavely`) and enable `importLocalConfig`. The feature copies `vault.db` once to the container's `CLAVELY_HOME` and does not overwrite an existing container vault. It does not import the OS keyring master key; see the caveat below. After the host vault has been opened once with the master key (schema v3 migration), an agent in the container can use a scoped `CLAVELY_API_KEY` to decrypt only its granted local secrets from the copied vault without the master key.

### Share and persist secrets with a mount

The vault is stored at `CLAVELY_HOME/vault.db` (default: the config directory shown above). To share it with the host or keep it across container rebuilds, bind-mount the vault directory and point the container at the same path.

For a Linux host and a container running as `vscode`:

```json
{
  "name": "clavely with persistent vault",
  "image": "mcr.microsoft.com/devcontainers/base:ubuntu",
  "remoteUser": "vscode",
  "features": {
    "ghcr.io/Agustin-Gigena/devcontainer-features/clavely:1": {
      "installAgentSkill": true,
      "installMCPServer": true,
      "mcpHarnesses": "claude,codex"
    }
  },
  "mounts": [
    "source=${localEnv:HOME}/.config/clavely,target=/home/vscode/.config/clavely,type=bind"
  ]
}
```

Adjust the target to the `HOME` of your `remoteUser` (for example `/home/node/.config/clavely` or `/root/.config/clavely`). On macOS the host path is normally `${localEnv:HOME}/Library/Application Support/clavely`; on Windows it is normally `${localEnv:APPDATA}/clavely`. Alternatively, set `containerEnv` with a custom `CLAVELY_HOME` and mount the host directory to that exact path:

```json
"containerEnv": { "CLAVELY_HOME": "/home/vscode/clavely-data" },
"mounts": [
  "source=${localEnv:HOME}/.config/clavely,target=/home/vscode/clavely-data,type=bind"
]
```

Mounting this path persists and shares `vault.db` (whether bound in place or copied with `importLocalConfig`), but **the vault directory does not contain the master key**. clavely stores the master key in the OS keyring (`clavely` / `master-key`) and uses it to wrap each secret's data key for the owner. Owner commands (`set`, `move`, `key ...`, owner-mode `run`/`mcp`) in the container still need a usable OS keyring/Secret Service or the same master key exposed there. In contrast, agents can run `list`, `run`, and `mcp` with a schema-v3 scoped `CLAVELY_API_KEY`; each key receives only wrapped data keys for its granted local secrets, so the container can decrypt those secrets without the master key. Do not mount a raw master key into the container. Keep backups of the vault file and the keyring entry together, and never commit or share the master key, a `clv_...` token, or `vault.db` as repository files.

If you mount an existing host vault, do not run `clavely init` inside the container; use the existing vault. Open it once on the host with the master key so schema-v3 per-secret wraps exist, then rotate any pre-v3 API key with `clavely key rotate NAME` before using its token in the container. For Bitwarden-backed secrets, `BW_SESSION` must also be available in the container environment.

## Building from source

Installed release binaries and npm packages already contain the embedded web UI; Node.js is not needed to use `clavely` or `clavely ui`. Building from a checkout requires Node.js 24 to build the frontend before the Rust build, because `web/dist` is embedded at compile time:

```sh
npm --prefix web ci && npm --prefix web run build
cargo build --release
```

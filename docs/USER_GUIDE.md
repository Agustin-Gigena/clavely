# clavely User Guide

clavely is a local secret broker for coding agents. It stores secrets encrypted on your machine (or as live Bitwarden references) and lets you or an agent run commands with those secrets injected as environment variables. The value is never printed or returned by clavely; it is redacted from the child process output.

This guide covers installation, daily use, approval rules, Bitwarden, agent integrations, and troubleshooting. For the design, threat model, and release process, see the [README](../README.md).

## Contents

- [Requirements and installation](#requirements-and-installation)
- [First-time setup](#first-time-setup)
- [Storing secrets](#storing-secrets)
- [Folders, owner auth, and scoped API keys](#folders-owner-auth-and-scoped-api-keys)
- [Listing and removing secrets](#listing-and-removing-secrets)
- [Running commands with secrets](#running-commands-with-secrets)
- [Approval and grants](#approval-and-grants)
- [Bitwarden](#bitwarden)
- [Using clavely with agents](#using-clavely-with-agents)
- [MCP server](#mcp-server)
- [Web UI](#web-ui)
- [Security, limits, and backups](#security-limits-and-backups)
- [Command reference](#command-reference)
- [Troubleshooting](#troubleshooting)
- [Uninstall](#uninstall)

## Requirements and installation

- Node.js 18 or newer for the npm launcher.
- An OS keyring: Secret Service on Linux, Keychain on macOS, or Credential Manager on Windows.
- Bitwarden CLI (`bw`) only if you use Bitwarden-backed secrets.

Install the npm package:

```sh
npm install -g clavely
clavely --version
```

The `clavely` npm package is a single package that contains the launcher and prebuilt binaries for:

- Linux: `x64` and `arm64`
- macOS: `x64` and `arm64`
- Windows: `x64`

On another platform, download a release tarball from <https://github.com/Agustin-Gigena/clavely/releases> and put the `clavely` binary on your `PATH`.

If `clavely` is not found after `npm install -g`, make sure the npm global bin directory is on your `PATH` (`npm prefix -g` prints the prefix; the binaries are in its `bin` directory on Unix and in the prefix directory on Windows).

## First-time setup

Run `clavely init`:

```sh
clavely init
```

When stdin is a terminal, `clavely init` asks for:

1. **Storage**: `local`, `bitwarden`, or `both`.
2. **Default approval policy**: `ask` (recommended) or `auto`.
3. **Owner password**: entered twice with hidden input on `/dev/tty`; it must be at least 12 characters. Only an Argon2id hash is stored.

For scripts, pass the storage and approval flags to skip the first two questions; setting the owner password still requires a terminal:

```sh
clavely init --storage local --default-approval ask
```

Vaults created by v0.1 migrate automatically to schema v2 when first opened. They have no owner password yet; the first command that needs owner authentication (for example `clavely set`, `clavely list`, or `clavely owner passwd`) prompts you to create one (12+ characters, entered twice on `/dev/tty`) before continuing.

Vaults created by v0.2 migrate to schema v3 on the first owner open with the master key: each local value is re-encrypted under its own random data key, wrapped by the master key. API keys created before schema v3 have no capability keypair; rotate each with `clavely key rotate NAME` and update the stored token. Vaults from earlier releases then migrate to schema v4, which authenticates authorization metadata and secret metadata with an HMAC-SHA256 MAC keyed from the master key and verified on owner open. A schema v3 vault without a metadata MAC is refused on open because it cannot be distinguished from a downgraded v4 vault; open it once with v0.5.x to migrate it first. Headless agents can then use a scoped `CLAVELY_API_KEY` with a copied/mounted `vault.db` without the OS keyring for local secrets; Bitwarden-backed secrets require owner authentication.

Storage modes:

| Mode | Local secrets | Bitwarden references | Default source for `clavely set` |
| --- | --- | --- | --- |
| `local` | Yes | No | Local encrypted value |
| `bitwarden` | No | Yes | Must use `--from-bw` |
| `both` | Yes | Yes | Local encrypted value |

Choose the storage mode carefully; it is fixed when the vault is initialized. Bitwarden modes require the `bw` command on `PATH` and a non-empty `BW_SESSION` environment variable before `init` will succeed.

What `init` creates:

- A `vault.db` file in the clavely configuration directory (normally `~/.config/clavely` on Linux; the OS config directory on macOS and Windows).
- A random 256-bit master key stored in your OS keyring under service `clavely`, account `master-key`.

The vault stores metadata, per-secret data-key wraps, and encrypted values. Each local secret has its own random 256-bit data key; the master key wraps that data key for the owner. The master key is not in `vault.db`. There is no passphrase fallback in v0.2: if the keyring entry is lost or the keyring is wiped, the owner cannot decrypt local secret values. Keep backups of the OS keyring and the vault file together, and do not paste secret values into issue reports or chat logs.

`CLAVELY_HOME` overrides the vault directory. A clavely installation uses one keyring entry, so do not initialize multiple vaults in different directories without preserving their master keys.

## Storing secrets

Secret names must start with an ASCII letter or underscore and contain only ASCII letters, digits, and underscores (the same shape as an environment variable name).

Create or replace a local secret:

```sh
clavely set OPENAI_API_KEY --description "OpenAI API key"
```

In a terminal, clavely prompts for the value with hidden input. In a non-interactive script, pipe the value on stdin:

```sh
printf '%s' "$OPENAI_API_KEY" | clavely set OPENAI_API_KEY --description "OpenAI API key"
```

Use `printf '%s'` rather than `echo`: `clavely set` reads all of stdin, so a trailing newline from `echo` becomes part of the secret.

Useful `set` options:

```sh
clavely set NAME --description "What this secret is for"
clavely set NAME --approval ask       # require approval before use
clavely set NAME --approval auto      # allow use without prompting
clavely set NAME --local              # force local storage when applicable
```

Replacing an existing secret with `clavely set NAME` preserves its description and approval policy unless you pass `--description` or `--approval` again. Secret values are never accepted as command-line arguments, so they do not appear in shell history or process listings.

To use a Bitwarden reference instead of a local value:

```sh
clavely set GH_TOKEN --from-bw "GitHub token"
clavely set IAM_USER --from-bw "AWS account/username"
clavely set WEBHOOK --from-bw "Deploy/Webhook Secret"
```

The field after `/` is optional and defaults to `password`. Supported fields are `password`, `username`, `notes`, or the name of a custom field on the Bitwarden item. See [Bitwarden](#bitwarden) for prerequisites.

## Folders, owner auth, and scoped API keys

Secrets can be organized into folders. Folder paths are relative, may be nested, and use segments of letters, digits, `.`, `_`, and `-`; `/` means the root folder.

```sh
clavely set DEPLOY_TOKEN --folder work/clients/acme --description "Acme deploy token"
clavely move DEPLOY_TOKEN work
clavely folders --json
clavely list --folder work
```

A secret is always in exactly one folder. New secrets without `--folder` go to the root folder; replacing an existing secret without `--folder` keeps its current folder. `--folder` on `list` matches that folder and its descendants.

### Owner password

The owner password protects owner-only commands: `set`, `move`, `folders`, `approval`, `rm`, `owner`, `key`, and `history`. It is prompted interactively on `/dev/tty`; it is never read from argv or an environment variable. Set or change it with:

```sh
clavely owner passwd
```

Changing an existing password first verifies the current password. The password authenticates the owner; it does not replace the OS keyring master key.

### API keys

Agents and automation use scoped API keys instead of the owner password. Keys have the form `clv_` followed by 64 lowercase hex characters. The token is both the API key and an X25519 capability private key (its 32-byte seed). The raw token is printed once at creation; the vault stores its SHA-256 hash for lookup, its X25519 public key, and only the per-secret data keys wrapped to that public key for granted secrets. A holder of the token can decrypt only those wrapped secret keys, without the master key or OS keyring.

```sh
clavely key create agent-cursor --folder work --secret OPENAI_API_KEY
```

Copy the printed token immediately and set it for the agent:

```sh
export CLAVELY_API_KEY='clv_...'
```

Or put it in the MCP server's `env` configuration. A key needs at least one `--secret` or `--folder` grant; repeatable flags accumulate. A folder grant covers that folder, all descendant folders, and secrets added to them later. A secret grant covers that secret by name.

Manage keys (owner authentication required):

```sh
clavely key list [--json]
clavely key grant agent-cursor --folder work/clients
clavely key revoke agent-cursor --secret OPENAI_API_KEY
clavely key rotate agent-cursor
clavely key delete agent-cursor
```

`key create`, `key grant`, `key revoke`, moving a secret between folders, and iterating on secrets reconcile the per-secret data-key wraps for the affected keys. `key rotate NAME` replaces the key token/keypair, deletes old wraps, rebuilds wraps for all current grants, and prints the new token once. This is also required for API keys created before schema v3.

API-key mode does not resolve Bitwarden-backed secrets. Use owner authentication (a terminal and the master key/keyring) when a command needs a `bw:` reference; this keeps owner-managed Bitwarden references and grants under the metadata integrity boundary.

Authentication rules:

- Owner commands require the owner password on `/dev/tty`; if `CLAVELY_API_KEY` is set, they ignore it and prompt for the owner password anyway.
- `list`, `run`, and `mcp` accept either the owner password or a valid `CLAVELY_API_KEY`. With a key, only granted secrets are visible; ungranted names are omitted from `list` and rejected by `run`.
- There is no unauthenticated mode: without a credential, `list`, `run`, and `mcp` fail (exit code `2` or MCP server startup error).
- A key scope never changes approval policy: an `ask` secret still requires approval on `/dev/tty` (or an existing grant).
- `CLAVELY_API_KEY` is removed from child process environments in both CLI `run` and MCP `run_command`.
- `clavely list --json` and MCP `list_secrets` still return only `{ "name", "description" }`; values, raw tokens, and hashes are never returned.

## Listing and removing secrets

List names and descriptions:

```sh
clavely list
clavely list --json
```

`clavely list` prints `name` and, when present, `description`, optionally filtered by `--folder` (the folder and its descendants). `--json` prints an array of objects with only `name` and `description`, including when authenticated with a scoped API key:

```json
[
  {
    "name": "OPENAI_API_KEY",
    "description": "OpenAI API key"
  }
]
```

There is deliberately no command, flag, or MCP tool that prints a secret value.

Show the owner-only usage history:

```sh
clavely history [NAME] [--json]
```

Every successful `run` (CLI or MCP) records one row per injected secret with its UTC usage timestamp and the actor: the API key name, or `owner` when owner credentials were used. API key names are snapshotted at use time, so history remains after the key is deleted; removing a secret removes its history. JSON entries have `secret`, `api_key` (`null` for owner), and `used_at` (Unix seconds). `history` requires owner authentication, even when `CLAVELY_API_KEY` is set. Usage history is stored as metadata in `vault.db`, so anyone who can read the vault file can see it; it never contains secret values or API key tokens.

Remove a secret, its approval policy, and its stored grants:

```sh
clavely rm OPENAI_API_KEY
```

Change an existing secret's approval policy without replacing its value:

```sh
clavely approval OPENAI_API_KEY ask
clavely approval OPENAI_API_KEY auto
```

## Running commands with secrets

Pass one or more secret names with `--with`, followed by `--` and the command:

```sh
clavely run --with OPENAI_API_KEY -- sh -c 'curl -sS https://api.openai.com/v1/models -H "Authorization: Bearer $OPENAI_API_KEY"'
```

Multiple secrets are comma-separated:

```sh
clavely run --with API_KEY,ORG_ID -- sh -c 'printf "%s\n" "$ORG_ID"; my-tool --key "$API_KEY"'
```

Inside the child process, each secret is available as an environment variable with the same name. The child shell must expand it. Wrap the command in `sh -c '...'` on Unix and `cmd /C "..."` on Windows; if your outer shell expands `$API_KEY` before `clavely` starts, it will be empty.

If the child prints a secret value to stdout or stderr, clavely replaces the value with `[redacted:NAME]`:

```sh
$ clavely run --with API_KEY -- sh -c 'printf %s "$API_KEY"'
[redacted:API_KEY]
```

Redaction also applies inside larger strings (for example `prefix [redacted:API_KEY] suffix`) and to stderr. The child process still sees the real value in its environment, and a child can exfiltrate a secret by encoding or sending it; redaction is a guard against accidental leakage, not containment.

`clavely run` exits with the child's exit code. If the child does not start, or the arguments are invalid, it exits with code 2. The other exit codes are listed in [Command reference](#command-reference).

## Approval and grants

Every secret has an approval policy:

- `ask` (the default unless changed at init): clavely asks before using the secret.
- `auto`: the secret is used without prompting.

For `ask` secrets without an existing grant, clavely writes a prompt to the controlling terminal (`/dev/tty` on Unix, `CONIN$`/`CONOUT$` on Windows). Standard output can still be redirected or captured by an agent; the prompt goes to the terminal instead:

```text
clavely: the agent wants to use these secrets:
  - OPENAI_API_KEY - OpenAI API key
  project: /path/to/project
  command: sh -c curl ... "$OPENAI_API_KEY"
Allow? [o] once / [r] remember this command for this project / [n] deny:
```

Choices:

- `o` or `once`: allow this invocation.
- `r` or `remember`: allow it and save a grant.
- `n`, `deny`, Enter, or anything else: deny.

A saved grant is scoped to:

- the project root: the nearest ancestor directory containing `.git`, or the current directory if none is found;
- the secret name;
- a SHA-256 fingerprint of the complete command.

Changing the command, changing the project, or using another secret requires approval again. Grants are removed when the secret is removed with `clavely rm`.

When no terminal is available, an `ask` secret with no matching grant is denied with exit code 3. This is intentional fail-closed behavior. Use `auto` only for secrets you are comfortable letting an agent use without a human prompt, for example in unattended automation.

## Bitwarden

Bitwarden-backed secrets store a live reference in the vault instead of a copy of the value. Each `clavely run` asks the Bitwarden CLI for the current item, so rotation in Bitwarden takes effect immediately.

Bitwarden resolution requires owner authentication (or owner-mode MCP); scoped API keys can run local encrypted secrets but cannot resolve `bw:` references. Child processes do not inherit `BW_SESSION`.

Prerequisites:

1. Install the Bitwarden CLI (`bw`) and log in.
2. Unlock the vault and export the session before initializing or using Bitwarden secrets:

```sh
export BW_SESSION="$(bw unlock --raw)"
```

3. Initialize a vault with `bitwarden` or `both` storage. If you are creating a fresh vault, run:

```sh
export BW_SESSION="$(bw unlock --raw)"
clavely init --storage both --default-approval ask
```

If you already have a vault, use Bitwarden only if it was initialized with `bitwarden` or `both`; local-only vaults reject `--from-bw`.

Store references:

```sh
clavely set GH_TOKEN --from-bw "GitHub token"
clavely set REGION --from-bw "AWS account/region"
clavely set API_KEY --from-bw "Service/custom-field"
```

The item part can be the Bitwarden item name or item ID. The optional field part defaults to `password`; `username`, `notes`, and custom field names are supported. The reference syntax is `bw:item[/field]` in the vault, but on the command line you can pass `item[/field]` or `bw:item[/field]`.

Each use needs a valid `bw` CLI and non-empty `BW_SESSION`. An expired or missing session, a missing item, or a missing/empty field produces a resolution failure (exit code 4). Unlock Bitwarden again and update `BW_SESSION` to recover.

## Using clavely with agents

clavely ships an agent skill that teaches an agent to discover secret names and use them through `clavely run`:

```sh
mkdir -p ~/.agents/skills/clavely
npx --yes clavely skill > ~/.agents/skills/clavely/SKILL.md
```

`npx` installs the skill directly from the published npm package; if `clavely` is already on your `PATH`, `clavely skill > ~/.agents/skills/clavely/SKILL.md` is equivalent. Adjust the destination to your agent's skills directory (for example `~/.claude/skills`, `~/.codex/skills`, or `~/.qwen/skills`). The skill instructs the agent to:

- call `clavely list --json` to discover `name` and `description`;
- use secrets only through `clavely run --with ... -- sh -c '...'`;
- never ask for or try to read a value, and never run `env`/`printenv`/`echo $NAME` to read one;
- stop and ask the user when `clavely run` exits with code 3 (denied or no terminal).

An agent invocation looks like:

```sh
clavely run --with DEPLOY_TOKEN -- sh -c 'deploy-tool --token "$DEPLOY_TOKEN" "$@"' -- "$PWD"
```

## MCP server

`clavely mcp` runs a stdio Model Context Protocol server with exactly two tools:

- `list_secrets()` returns the same `{ name, description }` list as `clavely list --json`.
- `run_command({ "command": "...", "secrets": ["NAME"] })` runs the command with the selected secrets injected as environment variables and returns `{ "stdout", "stderr", "exit_code" }` with secret values redacted.

Example MCP client configuration with a user-supplied scoped key:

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

`clavely mcp` authenticates from `CLAVELY_API_KEY` if set; otherwise it requires the owner password interactively on `/dev/tty` at startup. There is no unauthenticated mode. With a key, every tool request revalidates the key and its scopes, so revoking a grant or deleting a key takes effect immediately. `CLAVELY_API_KEY` is not passed to the child command.

The `command` is run through `sh -c` on Unix and `cmd /C` on Windows. Standard input for the command is closed, and output is captured and returned after the command finishes (there is no streaming in the MCP tool). Because the tool returns only after the child exits, approval prompts still go to the user's terminal; if no terminal is available and a secret needs approval, the call fails instead of bypassing approval.

## Web UI

`clavely ui` starts the embedded owner console: a Preact web UI bundled into the CLI for managing secrets, folders, scoped API keys, usage history, and session settings. No Node.js runtime is needed to run it.

```sh
clavely ui
clavely ui --port 9090 --no-open
```

- `--port PORT` changes the loopback port (default `8787`).
- `--no-open` skips the browser launch and prints the loopback URL. Use it when no browser launcher is installed, or open the URL in a browser on another machine through an SSH tunnel or port forward.

Authentication and session model:

- Authentication requires the owner password on `/dev/tty` before the server binds. `CLAVELY_API_KEY` is ignored; an API key never grants access to the UI. The browser page then presents an owner-password unlock form and receives an in-memory session token sent as `X-Clavely-Session`, plus a CSRF token.
- The server listens only on `127.0.0.1` and never puts a session token in a browser URL, cookie, process argument, or log. The browser posts the owner password to `POST /api/session` over loopback; a successful login returns the session token in the JSON response and the frontend keeps it in memory only.
- Every API request must carry the `X-Clavely-Session` header. Every mutating API request also carries a matching `Origin` header and the session's CSRF token. Requests with any other `Host` header are rejected. Responses include a strict Content-Security-Policy, and API responses use `Cache-Control: no-store`.
- Failed owner logins are rate-limited: after five failures the next attempt waits 30 seconds, doubling on further failures up to 5 minutes. Owner passwords longer than 256 bytes are rejected before hashing.
- Sessions live in memory for the lifetime of the `clavely ui` process; stop it with Ctrl-C and restart to invalidate all sessions.

Secret values are write-only in the web UI:

- Creating a secret accepts a local value or a Bitwarden reference; replacing a value accepts the new value or reference. Both go through the same validated owner operations as the CLI.
- Reads return secret metadata only (`name`, `description`, `folder`, `approval`, `source`, and `bw_ref`); the API has no endpoint that returns a local secret value.
- Creating or rotating an API key shows the `clv_...` token once in a modal; list responses never include tokens or hashes, and the UI does not store tokens in browser storage.

The frontend source lives in `web/`. The built assets in `web/dist` are embedded into the Rust binary at compile time; build them with `npm --prefix web ci && npm --prefix web run build` before building or running the CLI from source.

## Security, limits, and backups

What clavely protects against:

- Accidental leakage of a secret value into model context, chat, logs, or command output.
- Use of an `ask` secret without the user's consent, including requests coming from an agent or MCP client.
- Confidentiality of the vault file if it is copied: local values are encrypted with XChaCha20-Poly1305 under per-secret data keys; the master key in the OS keyring and API capability keys wrap those data keys for their respective holders.
- Capability scoping for agents: a scoped `CLAVELY_API_KEY` can decrypt only local secrets whose data-key wrap is stored for that key, even if the agent can read `vault.db`.
- The web console binds only to `127.0.0.1`, requires `/dev/tty` owner authentication before binding (ignoring `CLAVELY_API_KEY`), requires a separate owner-password login over loopback for an in-memory `X-Clavely-Session` header, requires CSRF and matching `Origin` on mutations, and keeps secret values write-only.

What clavely does not prevent:

- A process that is allowed to run with a secret can exfiltrate it (for example by base64-encoding it, encoding it into a file, or reading `/proc/<pid>/environ` as the same user).
- Any process holding a scoped API key can decrypt and exfiltrate exactly the local secrets granted to that key; a leaked token is a capability.
- Owner-managed authorization metadata (folders, Bitwarden references, approval policies, grants, API key rows, wraps, and secret metadata) is authenticated by a metadata MAC keyed from the master key; owner open fails closed if it was modified. Scoped API-key mode cannot verify that MAC and therefore refuses Bitwarden-backed secrets; local secrets remain protected by per-key data-key wraps.
- Someone with root access or access to your OS keyring can read the master key, and a reader of `vault.db` can see names, descriptions, folders, grants, wrapped keys, and usage history; history never contains secret values or API key tokens.
- Short or unusual values can make redaction noisy; they are still replaced wherever they appear in captured output.

Practical limits in v0.2:

- Owner operations require the OS keyring. API-key holders (`list`, `run`, `mcp`) can work in headless containers without a Secret Service using a schema-v3 `vault.db` with wraps for that key.
- `ask` secrets cannot be used without a terminal unless a grant exists or the policy is `auto`.
- Owner commands require an interactive terminal for the owner password (even if `CLAVELY_API_KEY` is set); only read operations and `run`/`mcp` use `CLAVELY_API_KEY` for authentication.
- Legacy schema-v2 API keys cannot decrypt local secrets until rotated with `clavely key rotate NAME`.
- Bitwarden resolution requires `BW_SESSION` and the `bw` CLI on every use.
- MCP `run_command` buffers output until the command finishes.
- There is no command to export a secret or to change storage mode after initialization; plan your backup and storage choice before storing values.
- Losing the owner password does not lose stored values, but it blocks owner commands until the vault is restored from backup; there is no password reset without a backup.

Back up the vault file and the master keyring entry together. Without the keyring entry the owner cannot decrypt local values; only scoped API keys whose wraps are present in the vault can decrypt their granted local secrets. Deleting the keyring entry permanently loses owner access to local secret values.

## Command reference

| Command | Description |
| --- | --- |
| `clavely init [--storage local\|bitwarden\|both] [--default-approval ask\|auto]` | Create the vault and master key, and set the owner password (12+ chars, hidden prompt on `/dev/tty`). `--storage` and `--default-approval` are required when stdin is not a TTY; setting the owner password still requires `/dev/tty`. |
| `clavely owner passwd` | Set or change the owner password (verifies the current password first). |
| `clavely set NAME [--description TEXT] [--approval ask\|auto] [--from-bw "item[/field]"] [--local] [--folder PATH]` | Create or replace a secret. Local values come from a hidden terminal prompt or stdin. |
| `clavely list [--json] [--folder PATH]` | Print secret names and descriptions only, optionally within a folder subtree. |
| `clavely history [NAME] [--json]` | Show owner-only secret usage history (timestamp, secret, API key name or `owner`). |
| `clavely move NAME PATH` | Move a secret to a folder (`/` for root). |
| `clavely folders [--json]` | Show folders and their direct secrets. |
| `clavely approval NAME ask\|auto` | Change a secret's approval policy. |
| `clavely rm NAME` | Remove a secret, its policy, and its grants. |
| `clavely run --with A,B -- COMMAND [ARGS...]` | Run a command with secrets injected as environment variables; redact output; return the child's exit code. Requires owner auth or a scoped API key. |
| `clavely key create NAME [--secret S]... [--folder F]...` | Create a scoped API key and print the `clv_...` token once. |
| `clavely key list [--json]` | List API key names and grants (no tokens or hashes). |
| `clavely key grant NAME [--secret S]... [--folder F]...` | Add secret and folder grants. |
| `clavely key revoke NAME [--secret S]... [--folder F]...` | Remove secret and folder grants. |
| `clavely key delete NAME` | Delete an API key and its wrapped secret keys. |
| `clavely key rotate NAME` | Replace the token/keypair for an existing key, rebuild wraps for current grants, and print the new `clv_...` token once. |
| `clavely skill` | Print the agent skill (`SKILL.md`) to stdout. |
| `clavely update` | Check npm for the latest release and run `npm install -g --ignore-scripts clavely@latest` only if a different version is available; child npm commands do not receive `BW_SESSION` or `CLAVELY_API_KEY`. |
| `clavely mcp` | Run the MCP server over stdio. Requires `CLAVELY_API_KEY` or owner auth. |
| `clavely ui [--port PORT] [--no-open]` | Serve the embedded owner web console on `127.0.0.1` (default port `8787`) after `/dev/tty` owner authentication; `CLAVELY_API_KEY` is ignored. |

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Success. For `clavely run`, the child process exited 0. |
| Child's code | For `clavely run`, the child's own exit code is passed through. |
| `2` | Usage, configuration, auth, scope, I/O, or unknown-secret error. |
| `3` | Denied by the user, or approval required with no terminal available. |
| `4` | Secret resolution failure, such as Bitwarden unavailable, locked, or item/field not found. |
| `5` | Keyring, encryption, or vault failure. |

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| `clavely is not initialized` | Run `clavely init` first, or check `CLAVELY_HOME` if you relocated the vault. |
| `owner authentication requires a terminal` | Owner commands need interactive input on `/dev/tty`. Run them in a terminal, or authenticate agents with `CLAVELY_API_KEY`. |
| `owner authentication failed` | Wrong owner password. Retry interactively; use `clavely owner passwd` to change it. |
| `invalid API key` | `CLAVELY_API_KEY` is malformed, unknown, or was deleted. Create a new key with `clavely key create` and update the environment. |
| `unknown secret: NAME` with a key | The name is not granted to that key (or does not exist). Run `clavely list --json` with the same key and use a visible name. |
| `master key missing from the key store` | The OS keyring entry (`clavely` / `master-key`) is missing or unavailable. Restore the keyring entry or re-initialize a new vault; owner commands cannot decrypt local values without it. Scoped API keys with schema-v4 metadata and schema-v3 wraps can still decrypt only their granted local secrets. |
| `system keyring error` | No usable OS keyring or a locked keyring. Unlock the keyring/Secret Service and retry. |
| `API key has no wrap for NAME; rotate the key or sync grants` | The key predates schema v3 or its wrapped key was removed. Run `clavely key rotate NAME` as owner (or re-grant the secret) and update the stored token. |
| `denied by user or no terminal available` / exit code 3 | An `ask` secret needs approval in a terminal, or the user denied it. Approve it, add a grant by running in a TTY with `remember`, or use `clavely approval NAME auto` when appropriate. |
| `unknown secret: NAME` | The name is not in the vault. Run `clavely list --json` and use an existing name. |
| `Bitwarden CLI 'bw' not found in PATH` | Install the Bitwarden CLI and ensure `bw` is on your `PATH`. |
| `BW_SESSION is not set; run 'bw unlock' and export BW_SESSION` | Run `export BW_SESSION="$(bw unlock --raw)"` in the shell that invokes clavely (and before `init` if you selected Bitwarden storage). |
| Bitwarden item or field not found / exit code 4 | Check the item name or ID and the field (`password`, `username`, `notes`, or custom field name), and make sure the field is not empty. |
| `failed to bind 127.0.0.1:8787` | The port is already in use or unavailable. Start with `clavely ui --port <free-port>`. |
| `clavely ui: browser launcher unavailable` | No browser launcher (`xdg-open`, `open`, or `start`) is available. Open the printed loopback URL manually in a browser and enter the owner password. |
| Web UI asks for the owner password in the terminal | Expected: `clavely ui` authenticates on `/dev/tty` before starting and ignores `CLAVELY_API_KEY`. Run it from a terminal. |
| Web UI asks for the owner password in the browser | Expected: after the `/dev/tty` check, the browser page unlocks the loopback session with the owner password. |
| `Value for NAME:` never appears in output | Value prompts are hidden and may require a controlling terminal; in automation pipe the value with `printf '%s' '...' \| clavely set NAME`. |
| Secret value has an extra trailing newline | `echo` adds a newline. Use `printf '%s' 'value'` when piping into `clavely set`. |

## Uninstall

Remove the npm package:

```sh
npm uninstall -g clavely
```

Your vault and keyring entry are not removed automatically. To delete all clavely data, remove the vault directory (for example `~/.config/clavely`) and the `clavely` / `master-key` entry from your OS keyring. Deleting the keyring entry makes existing local secrets unrecoverable, so do this only if you intend to erase the vault. Also unset `CLAVELY_API_KEY` wherever you configured it, and delete or revoke any keys you created.

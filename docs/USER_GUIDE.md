# clavely User Guide

clavely is a local secret broker for coding agents. It stores secrets encrypted on your machine (or as live Bitwarden references) and lets you or an agent run commands with those secrets injected as environment variables. The value is never printed or returned by clavely; it is redacted from the child process output.

This guide covers installation, daily use, approval rules, Bitwarden, agent integrations, and troubleshooting. For the design, threat model, and release process, see the [README](../README.md).

## Contents

- [Requirements and installation](#requirements-and-installation)
- [First-time setup](#first-time-setup)
- [Storing secrets](#storing-secrets)
- [Listing and removing secrets](#listing-and-removing-secrets)
- [Running commands with secrets](#running-commands-with-secrets)
- [Approval and grants](#approval-and-grants)
- [Bitwarden](#bitwarden)
- [Using clavely with agents](#using-clavely-with-agents)
- [MCP server](#mcp-server)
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

When stdin is a terminal, `clavely init` asks two questions:

1. **Storage**: `local`, `bitwarden`, or `both`.
2. **Default approval policy**: `ask` (recommended) or `auto`.

For scripts and non-interactive shells, pass both flags:

```sh
clavely init --storage local --default-approval ask
```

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

The vault stores encrypted values and metadata. The master key is not in `vault.db`. There is no passphrase fallback in v1: if the keyring entry is lost or the keyring is wiped, the local secret values cannot be recovered. Keep backups of the OS keyring and the vault file together, and do not paste secret values into issue reports or chat logs.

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

## Listing and removing secrets

List names and descriptions:

```sh
clavely list
clavely list --json
```

`clavely list` prints `name` and, when present, `description`. `--json` prints an array of objects with only `name` and `description`:

```json
[
  {
    "name": "OPENAI_API_KEY",
    "description": "OpenAI API key"
  }
]
```

There is deliberately no command, flag, or MCP tool that prints a secret value.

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

Example MCP client configuration:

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

The `command` is run through `sh -c` on Unix and `cmd /C` on Windows. Standard input for the command is closed, and output is captured and returned after the command finishes (there is no streaming in the MCP tool). Because the tool returns only after the child exits, approval prompts still go to the user's terminal; if no terminal is available and a secret needs approval, the call fails instead of bypassing approval.

## Security, limits, and backups

What clavely protects against:

- Accidental leakage of a secret value into model context, chat, logs, or command output.
- Use of an `ask` secret without the user's consent, including requests coming from an agent or MCP client.
- Confidentiality of the vault file if it is copied: local values are encrypted with XChaCha20-Poly1305 using a key held in the OS keyring.

What clavely does not prevent:

- A process that is allowed to run with a secret can exfiltrate it (for example by base64-encoding it, encoding it into a file, or reading `/proc/<pid>/environ` as the same user).
- Someone with root access or access to your OS keyring can read the master key.
- Short or unusual values can make redaction noisy; they are still replaced wherever they appear in captured output.

Practical limits in v1:

- The OS keyring is required. Headless environments without a Secret Service (or equivalent) are not supported in v1, and there is no passphrase fallback.
- `ask` secrets cannot be used without a terminal unless a grant exists or the policy is `auto`.
- Bitwarden resolution requires `BW_SESSION` and the `bw` CLI on every use.
- MCP `run_command` buffers output until the command finishes.
- There is no command to export a secret or to change storage mode after initialization; plan your backup and storage choice before storing values.

Back up the vault file and the master keyring entry together. A copied `vault.db` without the keyring entry is unreadable, and deleting the keyring entry permanently loses local secret values.

## Command reference

| Command | Description |
| --- | --- |
| `clavely init [--storage local\|bitwarden\|both] [--default-approval ask\|auto]` | Create the vault and master key. Interactive with a TTY; both flags are required without one. |
| `clavely set NAME [--description TEXT] [--approval ask\|auto] [--from-bw "item[/field]"] [--local]` | Create or replace a secret. Local values come from a hidden terminal prompt or stdin. |
| `clavely list [--json]` | Print secret names and descriptions only. |
| `clavely approval NAME ask\|auto` | Change a secret's approval policy. |
| `clavely rm NAME` | Remove a secret, its policy, and its grants. |
| `clavely run --with A,B -- COMMAND [ARGS...]` | Run a command with secrets injected as environment variables; redact output; return the child's exit code. |
| `clavely skill` | Print the agent skill (`SKILL.md`) to stdout. |
| `clavely mcp` | Run the MCP server over stdio. |

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Success. For `clavely run`, the child process exited 0. |
| Child's code | For `clavely run`, the child's own exit code is passed through. |
| `2` | Usage, configuration, I/O, or unknown-secret error. |
| `3` | Denied by the user, or approval required with no terminal available. |
| `4` | Secret resolution failure, such as Bitwarden unavailable, locked, or item/field not found. |
| `5` | Keyring, encryption, or vault failure. |

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| `clavely is not initialized` | Run `clavely init` first, or check `CLAVELY_HOME` if you relocated the vault. |
| `master key missing from the key store` | The OS keyring entry (`clavely` / `master-key`) is missing or unavailable. Restore the keyring entry or re-initialize a new vault; stored local values cannot be decrypted without it. |
| `system keyring error` | No usable OS keyring or a locked keyring. Unlock the keyring/Secret Service and retry. |
| `denied by user or no terminal available` / exit code 3 | An `ask` secret needs approval in a terminal, or the user denied it. Approve it, add a grant by running in a TTY with `remember`, or use `clavely approval NAME auto` when appropriate. |
| `unknown secret: NAME` | The name is not in the vault. Run `clavely list --json` and use an existing name. |
| `Bitwarden CLI 'bw' not found in PATH` | Install the Bitwarden CLI and ensure `bw` is on your `PATH`. |
| `BW_SESSION is not set; run 'bw unlock' and export BW_SESSION` | Run `export BW_SESSION="$(bw unlock --raw)"` in the shell that invokes clavely (and before `init` if you selected Bitwarden storage). |
| Bitwarden item or field not found / exit code 4 | Check the item name or ID and the field (`password`, `username`, `notes`, or custom field name), and make sure the field is not empty. |
| `Value for NAME:` never appears in output | Value prompts are hidden and may require a controlling terminal; in automation pipe the value with `printf '%s' '...' \| clavely set NAME`. |
| Secret value has an extra trailing newline | `echo` adds a newline. Use `printf '%s' 'value'` when piping into `clavely set`. |

## Uninstall

Remove the npm package:

```sh
npm uninstall -g clavely
```

Your vault and keyring entry are not removed automatically. To delete all clavely data, remove the vault directory (for example `~/.config/clavely`) and the `clavely` / `master-key` entry from your OS keyring. Deleting the keyring entry makes existing local secrets unrecoverable, so do this only if you intend to erase the vault.

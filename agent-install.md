# Agent installation

Paste the prompt below into the coding agent whose harness should install clavely. The prompt is self-contained and only installs the CLI, the agent skill, and the MCP server; it never creates or inspects secrets.

````text
Install clavely (a local secret broker CLI for coding agents) in the harness you are currently running in. Install three things on this machine: the `clavely` CLI, the clavely agent skill, and the clavely MCP server. Adapt the steps to the harness that invoked you (its config files, skill directory, and MCP registration mechanism).

## Constraints

- Do not initialize a vault, set the owner password, create API keys, create or remove secrets, ask the user for secret values, or print any credential. The user must run `clavely init`, store secrets, and create their own scoped API key themselves after installation.
- Never generate, print, or store an API key. When a key is referenced in configuration, use a placeholder or describe that the user supplies `CLAVELY_API_KEY`; do not fill in a real value.
- Do not change approval settings or use `clavely approval ... auto`.
- Preserve all unrelated settings, skills, and MCP servers. Do not overwrite or reformat files more than the change requires.
- Do not guess harness config locations. Find the harness's documented/user configuration by inspecting the environment and its existing config. If you cannot determine the harness's skill directory or MCP config, stop and report exactly what is missing instead of writing config somewhere random.
- Do not run `clavely mcp` directly in a foreground shell unless you are speaking MCP over its stdio; it is a long-running server.

## 1. Install the CLI

1. Check whether `clavely` is already installed: run `clavely --version`.
2. If it is missing, install the npm package: `npm install -g clavely`. Requires Node.js 18+ for the npm launcher; the CLI itself is a Rust binary and the npm package bundles binaries for linux-x64, linux-arm64, darwin-x64, darwin-arm64, and win32-x64.
   - If npm is unavailable, download the release tarball for the host OS/architecture from https://github.com/Agustin-Gigena/clavely/releases and place the `clavely` binary on PATH.
3. Verify `clavely --version` succeeds.
4. Make sure `clavely` is resolvable by the harness, not just your current shell. Record the absolute path from `command -v clavely`. If the harness does not inherit your shell PATH, use the absolute path for the MCP command (or link the binary into a directory the harness reads). On Windows, use the resolved `clavely.exe` path if needed.

## 2. Install the agent skill

1. Find the user-level (global) skills directory for the harness that invoked you, using its existing skill files or documentation. Prefer the global/user skills directory so the skill works in every project; if the harness only supports project skills, tell the user where it was installed.
   - Check the harness's current documentation for the exact global path; do not assume a path from its config directory. For example, Cursor CLI (terminal UI) reads user skills from `~/.agents/skills` (shared with compatible harnesses) or `~/.grok/skills`, while `~/.cursor/skills` is used by the Cursor editor/Agents Window. omp reads user skills from `~/.agents/skills` and project skills from `.omp/skills`. Use the path documented for the harness that invoked you and report it.
2. Create `<skills-dir>/clavely/` if needed and write the skill there:
   ```sh
   npx --yes clavely skill > "<skills-dir>/clavely/SKILL.md"
   ```
   On Windows, run `npx --yes clavely skill | Set-Content -Encoding utf8 "<skills-dir>\clavely\SKILL.md"` (or redirect the output using the shell's UTF-8 redirection).
   Use `clavely skill` instead of `npx --yes clavely skill` only if npx is unavailable and the CLI from step 1 is installed.
3. Verify the file exists, is non-empty, and starts with a YAML frontmatter block whose `name` is `clavely` and whose `description` mentions using secrets via `clavely`.
4. Do not modify any other skill. If the harness has no skill mechanism, do not invent one; report that the skill was skipped and show the path where `npx --yes clavely skill` output can be saved manually.

## 3. Configure the MCP server

1. Determine the harness's user-level MCP configuration mechanism from the harness itself: its config directory, an MCP JSON file, or its documented CLI (for example a `mcp add` command). Use the harness's own schema.
   - Use a CLI command only if it is non-interactive and accepts the server command and arguments directly. If the CLI is interactive or only exposes prompts (for example OpenCode's `opencode mcp add`), do not run it from this agent session; write or update the harness's documented configuration file instead.
2. Add or replace only the server named `clavely`; preserve every other server and setting. The server is a local stdio server:
   - command: the resolved `clavely` path from step 1 (or `clavely` if the harness inherits PATH)
   - arguments: `["mcp"]`
   - leave `env.CLAVELY_API_KEY` for the user to fill in with their scoped key: either add the server without that env entry until the user supplies a key, or add an empty/placeholder value and tell the user to replace it. Never generate, invent, print, or write a placeholder key string as if it were a real token
3. For a generic MCP JSON config (adapt to the harness's actual format if it differs), the entry without the key env is:
   ```json
   {
     "mcpServers": {
       "clavely": {
        "command": "/absolute/path/to/clavely",
        "args": ["mcp"]
       }
     }
   }
   ```
   The user later adds `"env": { "CLAVELY_API_KEY": "clv_..." }` to this server entry; do not write a placeholder key value verbatim.
   Follow the harness's actual schema; it may not use `mcpServers` at the top level (OpenCode, for example, uses an `mcp` object with `type: "local"` and `command` as an array). omp reads project MCP servers from `.omp/mcp.json` using the standard `mcpServers` object. If the harness exposes a non-interactive CLI for MCP registration, prefer that CLI and use the same command and args.
4. Validate the resulting configuration file (for JSON, parse it with a JSON parser). Do not leave a partially written or invalid config.

## 4. Verify and report

1. Verify `clavely --version` and the skill file again after the edits.
2. Reload or restart the harness if it requires that for skills/MCP; if the harness has a non-interactive command to list registered MCP servers or tools, run it and check that the `clavely` server is present and exposes the `list_secrets` and `run_command` tools. Do not require a vault to verify registration.
3. Report:
   - the installed `clavely` version and resolved path;
   - the exact skill file path written;
   - the exact MCP config file or command changed and the entry added;
   - verification results and any step that could not be performed;
   - any restart/reload the user must do for the harness to pick up the skill and MCP server.
4. Finish by telling the user that initialization, passwords, keys, and secret storage are manual next steps and that you have not created them. Tell the user to:
   - run `clavely init` and choose their owner password (12+ characters) when prompted;
   - store secrets with `clavely set ...` (see `docs/USER_GUIDE.md` in the clavely repository);
   - create a scoped API key for this harness with `clavely key create <name> [--folder <path>] [--secret NAME]`;
   - set the resulting `CLAVELY_API_KEY` in the harness's MCP server `env` configuration (never paste it into chat or files in the repository).
   Mention that agent use of `ask` secrets will prompt on their terminal for approval, and that until a key is configured, `clavely list`/`run`/`mcp` require owner authentication.
````

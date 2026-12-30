# Demo (fake values only)

This demo uses a throwaway vault, a fake secret (`sk-demo-123`), and fake
commands. The script does not print the secret value.

## Safety: do not run demo `init` on a real vault

The shipped CLI stores its master key in one OS keyring entry
(`clavely` / `master-key`). `clavely init` writes that entry and can overwrite
the master key of an existing vault even when `CLAVELY_HOME` points somewhere
else.

Before running a demo with the released binary, use a disposable OS user,
container, or VM with no existing clavely vault or keyring entry. Never point a
demo at a real vault or real credentials.

For an automated local rehearsal that cannot touch the OS keyring, use
`scripts/demo.sh`. It builds the CLI with the test-only `test-keyring` feature,
which keeps the master key in the throwaway `CLAVELY_HOME`. That feature is for
tests and demos only and is never enabled in release builds.

## Reproducible script

Requirements: Rust, Node.js 22.22.2+ (for the web build), and a checkout of the repository.

```sh
./scripts/demo.sh
```

The script:

1. builds `web/dist` if it is missing;
2. builds the CLI with `--features test-keyring`;
3. creates a temporary `CLAVELY_HOME` and fake owner password;
4. stores a fake `OPENAI_API_KEY` and an ungranted `OTHER_TOKEN`;
5. creates a scoped key for `OPENAI_API_KEY` without printing the token;
6. shows that `list --json` exposes only names and descriptions, and that the
   scoped key cannot see `OTHER_TOKEN`;
7. runs a command that prints the secret's length and tries to echo it,
   showing `[redacted:OPENAI_API_KEY]` instead of the value.

The key redaction output is:

```text
token-length=11
echoed=[redacted:OPENAI_API_KEY]
```

The temporary vault is removed when the script exits.

## 30–60 second recording outline

| Time | Visual | Narration or caption |
| --- | --- | --- |
| 0:00–0:06 | Repository name and one-line positioning | "Coding agents need API keys. Pasting them into prompts or shell history is a bad trade. clavely is a local secret broker for coding agents." |
| 0:06–0:18 | `clavely list --json` output with names and descriptions only | "Agents can discover secret names and descriptions, but not values." |
| 0:18–0:30 | Scoped key listing and a quick highlight of `CLAVELY_API_KEY` | "A scoped key sees only what the owner granted. Local values are encrypted with per-secret data keys and capability wraps." |
| 0:30–0:42 | `clavely run --with OPENAI_API_KEY -- ...` output | "The command gets the value, while output shows `[redacted:OPENAI_API_KEY]`. Redaction guards against accidental prints; it is not containment." |
| 0:42–0:53 | README Security / threat model excerpt | "An agent allowed to run a command with a secret can still exfiltrate it. clavely makes that access scoped, visible, and intentional." |
| 0:53–1:00 | Install command and repository URL | "Install with `npm install -g clavely` and read the threat model before using it with sensitive credentials." |

Recording rules:

- Use only fake values and a throwaway vault.
- Do not show a real token, password, vault file, or personal directory.
- If recording the npm release binary, do it in a disposable OS user, container,
  or VM with no existing clavely vault/keyring entry.
- Keep the focus on the core promise: agents use secrets without values entering
  model context, subject to the documented limitation above.

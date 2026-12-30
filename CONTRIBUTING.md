# Contributing to clavely

Thanks for helping improve clavely. This guide covers development setup, checks,
and pull requests.

## Before you start

- Read [README.md](README.md), [THREAT-MODEL.md](THREAT-MODEL.md), and
  [docs/USER_GUIDE.md](docs/USER_GUIDE.md).
- Report security issues privately following [SECURITY.md](SECURITY.md); do not
  open a public issue for them.
- Use only fake credentials such as `sk-demo-123` and throwaway `CLAVELY_HOME`
  directories. Never commit or post real secrets, `vault.db` contents, master
  keys, generated `clv_` tokens, or personal data.
- For a large behavior or security-boundary change, open an issue first so the
  design can be discussed.

## Development setup

Requirements:

- Rust stable
- Node.js 18 or newer for the npm launcher; Node.js 22.22.2+ for frontend tests and builds (CI uses Node 24)
- an OS keyring for normal owner operations
- Bitwarden CLI (`bw`) only if you work on Bitwarden-backed secrets

The web build is embedded at compile time, so build it before a fresh Rust
build or test run:

```sh
npm --prefix web ci
npm --prefix web run build
cargo build
```

The release build uses default features only. Tests and isolated demos can use
the file-backed test keyring:

```sh
cargo test --features test-keyring
```

The `test-keyring` feature stores the master key in the test directory and is
never enabled in release builds. Do not use it for real secrets.

## Checks

Run the checks relevant to your change:

```sh
npm --prefix web test
npm --prefix web run typecheck
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo test --features test-keyring
node --check npm/clavely/bin/clavely.js
node --check scripts/prepare-npm-package.js
node --check scripts/set-npm-version.js
```

CI also runs `cargo audit`. When changing frontend dependencies, review
`npm --prefix web audit`; `npm audit --omit=dev` isolates runtime dependencies
from test and build tooling.

## Pull requests

- Keep each pull request focused and include tests for behavior changes.
- Update the relevant documentation when commands, configuration, or security
  claims change.
- If a change affects an authorization boundary, cryptography, approval, the
  MCP tool surface, or release behavior, update `THREAT-MODEL.md` and link the
  rationale in the pull request.
- Keep claims aligned with the threat model. Redaction guards against
  accidental output; it is not containment. An agent allowed to run a command
  with a secret can still exfiltrate that value.
- Add a concise `CHANGELOG.md` entry for user-visible changes.
- Do not include screenshots, logs, or test fixtures with real credentials,
  personal data, or non-throwaway vault contents.

The project is MIT-licensed; see [LICENSE-MIT](LICENSE-MIT).

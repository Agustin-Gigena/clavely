#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

command -v cargo >/dev/null || {
  echo "cargo is required" >&2
  exit 1
}
command -v npm >/dev/null || {
  echo "npm is required" >&2
  exit 1
}

if [[ ! -f web/dist/index.html ]]; then
  echo "Building web assets..."
  npm --prefix web ci --no-audit --no-fund
  npm --prefix web run build
fi

echo "Building clavely with the test-only file keyring..."
cargo build --locked --features test-keyring

clavely="$repo_root/target/debug/clavely"
demo_home="$(mktemp -d "${TMPDIR:-/tmp}/clavely-demo.XXXXXX")"
cleanup() {
  if [[ -n "${demo_home:-}" && "$demo_home" == "${TMPDIR:-/tmp}"/clavely-demo.* ]]; then
    rm -rf -- "$demo_home"
  fi
}
trap cleanup EXIT

export CLAVELY_HOME="$demo_home"
export CLAVELY_TEST_OWNER_PASSWORD="demo-owner-password"
export CLAVELY_TEST_NO_TTY=1
unset CLAVELY_API_KEY BW_SESSION

echo "Using fake values in a throwaway vault: $CLAVELY_HOME"
"$clavely" init --storage local --default-approval ask

printf '%s' 'sk-demo-123' |
  "$clavely" set OPENAI_API_KEY \
    --description "Demo OpenAI key" \
    --approval auto \
    --folder demo
printf '%s' 'demo-token' |
  "$clavely" set OTHER_TOKEN --description "Ungranted demo secret"

echo
echo "Visible secret metadata (no values):"
"$clavely" list --json

echo
echo "Create a scoped key for OPENAI_API_KEY only (token is captured, not printed):"
CLAVELY_API_KEY="$("$clavely" key create demo-agent --secret OPENAI_API_KEY 2>/dev/null)"
export CLAVELY_API_KEY

echo
echo "With the scoped key, only the granted secret is listed:"
"$clavely" list --json

echo
echo "Run a command with the secret; output is redacted:"
"$clavely" run --with OPENAI_API_KEY -- sh -c \
  'printf "token-length=%s\n" "${#OPENAI_API_KEY}"; printf "echoed=%s\n" "$OPENAI_API_KEY"'

echo
echo "Demo complete. The throwaway vault is removed on exit."

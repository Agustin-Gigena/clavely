# Security policy

clavely is a local secret broker for coding agents. This policy covers the CLI,
the stdio MCP server, the loopback web console, and the release artifacts.

## Supported versions

Security fixes target the latest published release. Older pre-1.0 releases may
not receive backports.

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability.

Use GitHub's private vulnerability reporting through the repository's Security
tab, or open a minimal issue that asks the maintainer for a private channel
without including exploit details. Include:

- the affected version or commit;
- the command, MCP tool, or web endpoint involved;
- a minimal reproduction using fake values such as `sk-demo-123` and a
  throwaway `CLAVELY_HOME`;
- the expected and actual behavior, and the impact you believe applies.

Never send a real secret, vault database, master key, API key token, or personal
data. If a test needs a vault, create a new one with fake values and delete it
after use.

## In scope

Reports that show a violation of the design and invariants in
[THREAT-MODEL.md](THREAT-MODEL.md), including:

- a secret value reaching CLI or MCP output, model context, logs, or the web API
  instead of being omitted or redacted;
- use of an `ask` secret without the required approval, or reuse of an approval
  across a different project, command, or secret;
- a scoped `CLAVELY_API_KEY` listing, decrypting, or running a local secret
  outside its grant, including after grant, revoke, move, or rotate;
- disclosure of local secret values from a copied `vault.db` without the OS
  keyring master key or a valid capability key;
- owner state changes, or owner-only history or API-key material access, without
  owner credentials;
- release or npm package substitution affecting the shipped artifacts.

## Out of scope

These are documented limits, not vulnerabilities under this policy:

- a value being exfiltrated by a process that is already allowed to run with it,
  for example by encoding it, writing it to a file, or reading
  `/proc/<pid>/environ` as the same user;
- compromise of the OS account, root access, or access to the OS keyring;
- disclosure of vault metadata (names, descriptions, folders, grants, wrapped
  keys, and usage history) to a reader of `vault.db`; secret values and raw API
  tokens are not stored there;
- redaction noise or incomplete redaction for short or pathological values that
  are still replaced;
- reports that require the `test-keyring` feature or other non-shipped test
  tooling.

Read the full [threat model](THREAT-MODEL.md) and the README's Security and
Limitations sections before reporting.

## Response and disclosure

This is a single-maintainer project; reports are handled on a best-effort basis.
Please keep the report private until a fix or mitigation is available. Do not
post exploit details, secret values, or vault contents in public issues or pull
requests.

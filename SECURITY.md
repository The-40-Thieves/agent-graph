# Security policy

## Reporting a vulnerability

Report it privately through GitHub: on the repository's **Security** tab, choose **Report a vulnerability**. Please don't open a public issue, pull request or discussion about it.

Include the version (`agent-graph --version`), your platform, and the steps or input that show the problem. You'll get an acknowledgement within a few days, and a fix or a plan once it's confirmed. Fixes ship in a patch release, with an advisory once it's out.

## Supported versions

Only the latest release gets security fixes. agent-graph is still before 1.0, so a fix lands in the next release and isn't backported.

## What agent-graph protects

agent-graph reads your coding agents' transcripts and keeps a copy of their content on your machine. They hold whatever passed through the agents, which can include credentials, source code and personal data. The protections below are the ones a report would be measured against:

- **Your data stays local.** Everything lives in `~/.agent-graph` (or `AGENT_GRAPH_OUT`). On Unix, agent-graph sets `~/.agent-graph` to 0700 on every run and writes its own files 0600. A directory you name with `--out` or `AGENT_GRAPH_OUT` that already exists keeps its mode, and so does a `~/.agent-graph` that is a symlink, though the database inside is still created 0600. On Windows the files inherit your profile's ACL. Nothing leaves the machine unless you run `sync-pull`, `ducklake-sync` or `export`, or point an embedder URL at another host.
- **Redaction.** By default (`--redaction full`), credentials are redacted from session titles, step text and tool arguments before they're stored. `--redaction off` and `--text raw` turn this off, and say so when they run. The raw mirror keeps transcripts verbatim, so treat `~/.agent-graph/mirror` as sensitive.
- **The MCP server.** It is read-only for the local caller unless `AGENT_GRAPH_MCP_ALLOW_WRITES` is set. Every tool works only within the roots that caller is authorized for, and it writes only the protocol to stdout.
- **The web UI.** It listens on loopback by default. A tailnet bind requires a token, generated if you don't supply one.
- **Exports.** `export --encrypt` uses AES-256-GCM with a PBKDF2-derived key. The password comes from a prompt, stdin or `AGENT_GRAPH_EXPORT_PASSWORD`. `--password` still works but prints a warning, since it shows in process listings and stays in shell history.

These are vulnerabilities, and we want to hear about them:

- A way to read transcripts outside the authorized roots through the MCP server or the web UI.
- A credential that survives `--redaction full`.
- An install or hook that runs code it shouldn't.
- Anything that sends data off the machine without being asked to.

## Verifying a release

Every release publishes `SHA256SUMS.txt`, signed without a long-lived key through Sigstore by the release workflow, along with a build provenance attestation for each archive. To check a download:

```sh
cosign verify-blob SHA256SUMS.txt --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity https://github.com/The-40-Thieves/agent-graph/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  && sha256sum --check --ignore-missing SHA256SUMS.txt \
  && gh attestation verify agent-graph-vX.Y.Z-<target>.tar.gz --repo The-40-Thieves/agent-graph
```

The Homebrew and Scoop manifests pin the same hashes. The macOS and Windows binaries are not yet code-signed, so Gatekeeper and SmartScreen may warn the first time you run one that you downloaded yourself.

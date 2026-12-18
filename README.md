# Challa

Open-source secrets access for AI agents. Challa sits between your agents and your vault (Bitwarden, KeePassXC, `.env`) and lets an agent *use* a secret without ever *seeing* it.

> **Status: v0.1, experimental and unaudited.** The CLI and MCP server work and are tested on Linux, macOS and Windows. The dashboard is still a design. Read [Limits](#limits) before trusting it with anything important. The mockups use the working name "Keyhand".

## The problem

Agents that log in, call APIs or deploy code need credentials. Pasting them into a prompt or leaving them in an env var the model can read means a single prompt injection can leak them. Existing password managers were built for humans.

## What Challa does

- **Scoped grants.** "This agent, this secret, this scope, 10 minutes." Nothing broader.
- **Use without seeing.** Secrets are injected at execution time or swapped in from placeholders. The model gets the result, not the value.
- **Human approval.** Sensitive or first-time requests wait in a queue for a person.
- **Redaction.** Any stored value that shows up in model output is masked.
- **Tamper-evident audit log.** Every request, grant and denial is hash-chained.
- **Bring your own vault.** Connectors for Bitwarden, KeePassXC and `.env` first. Challa does not replace your password manager.

## Quick start

Needs Rust 1.89+.

```sh
cargo install --path crates/challa-cli      # installs the `challa` binary
challa init

# Register secrets by reference. Challa never stores the value.
challa add GITHUB_TOKEN --env-file ~/project/.env --allow gh --allow curl
challa add OPENAI_API_KEY --approval auto --env OPENAI_API_KEY
challa add DB_PASSWORD -- bw get password prod-db          # any command that prints the value

# Run something with a secret injected. Output comes back masked.
challa run --agent me --secret GITHUB_TOKEN --reason "open PR" -- gh pr create --fill

# In another terminal, a human approves it:
challa pending
challa approve req_1a2b3c4d

challa audit verify        # check the hash chain
```

### Use it from an AI agent (MCP)

```sh
claude mcp add challa -- challa mcp --agent claude-code
```

The agent gets four tools: `list_secrets`, `request_access`, `check_request` and `run_with_secret`. There is no tool that returns a secret value. Commands are argv arrays, not shell strings, and run with the secret in an environment variable.

### Commands

| | |
|---|---|
| `init`, `add`, `secrets` | set up and register secrets |
| `request`, `pending`, `list` | see what agents asked for |
| `approve`, `deny`, `revoke` | human decisions (approve needs a terminal) |
| `run` | run a command with a secret injected |
| `audit show`, `audit verify` | inspect the tamper-evident log |
| `mcp` | serve the MCP protocol on stdio |

Config lives in `~/.challa` (override with `CHALLA_HOME`).

## Limits

Be honest about what this does and does not protect against:

- **It only helps if the agent goes through Challa.** An agent that runs as your user and can read your `.env` file or call `bw` itself does not need Challa. Keep secrets out of the agent's reach (separate user, container, or no file access) and let Challa be the only path.
- **A command can leak what it is given.** Output is masked for the raw value and common encodings (base64, URL, hex), but a command that transforms the secret (reverses it, splits it) gets past masking. Use `--allow` to limit which programs may receive a secret.
- **Approval is out of band only if the agent cannot run `challa approve`.** It refuses non-interactive shells, which stops a typical agent shell tool, not a determined one with a pseudo-terminal.
- **The audit log detects edits and deletions in the middle**, not truncation at the end.
- Not audited by anyone. Treat it as a prototype.

## Design

| | |
|---|---|
| ![Overview](design/overview.png) | ![Approvals](design/approvals.png) |
| ![Secrets and grants](design/secrets-and-grants.png) | ![Audit log](design/audit-log.png) |
| ![Settings](design/settings.png) | |

## Free vs. enterprise (planned)

| | Free, open source | Enterprise |
|---|---|---|
| Agents | Local gateway, scopes, redaction, local audit log | Central policy, approval flows, SIEM export |
| Vaults | Bitwarden, KeePassXC, `.env` | Vault and cloud secret managers |
| Admin | none | SSO/SCIM, compliance reports, support |

Rule of thumb: anything that protects one person is free. Anything that governs many people and agents is paid. The security core is never paywalled.

## Roadmap

- [x] Core library: grants, policy, hash-chained audit log, redaction
- [x] CLI and MCP server, cross-platform, tested in CI on Linux, macOS and Windows
- [x] Sources: env file, environment variable, any command (Bitwarden `bw`, KeePassXC `keepassxc-cli`, 1Password `op`, ...)
- [ ] Dashboard (the screens above) on a local API
- [ ] Out-of-band approval channel (so an agent with a shell cannot approve itself)
- [ ] Sandboxed execution and egress limits for commands that receive secrets
- [ ] Optional sync server that only stores ciphertext
- [ ] External security review

See [docs/architecture.md](docs/architecture.md) and [docs/threat-model.md](docs/threat-model.md).

## Prior art

This space is already active. Worth reading before contributing: [agent-keyring](https://github.com/devonpmack/agent-keyring), [keywarden](https://github.com/DINAKAR-S/keywarden), [Infisical Agent Vault](https://github.com/Infisical/agent-vault). Challa's aim is to work on top of the vaults people already use and to add team governance and a strong audit trail.

## License

MIT. See [LICENSE](LICENSE).

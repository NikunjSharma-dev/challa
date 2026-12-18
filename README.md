# Challa

Open-source secrets access for AI agents. Challa sits between your agents and your vault (Bitwarden, KeePassXC, `.env`) and lets an agent *use* a secret without ever *seeing* it.

> **Status: design phase.** There is no code yet, only the dashboard design, an architecture sketch and a threat model. Do not store real secrets with it. The mockups use the working name "Keyhand".

## The problem

Agents that log in, call APIs or deploy code need credentials. Pasting them into a prompt or leaving them in an env var the model can read means a single prompt injection can leak them. Existing password managers were built for humans.

## What Challa does

- **Scoped grants.** "This agent, this secret, this scope, 10 minutes." Nothing broader.
- **Use without seeing.** Secrets are injected at execution time or swapped in from placeholders. The model gets the result, not the value.
- **Human approval.** Sensitive or first-time requests wait in a queue for a person.
- **Redaction.** Any stored value that shows up in model output is masked.
- **Tamper-evident audit log.** Every request, grant and denial is hash-chained.
- **Bring your own vault.** Connectors for Bitwarden, KeePassXC and `.env` first. Challa does not replace your password manager.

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

1. Core library and CLI (encrypted local grants), with tests.
2. Agent gateway: MCP server, grants, injection, redaction.
3. Connectors: Bitwarden, KeePassXC, `.env`.
4. Dashboard (the screens above).
5. Optional sync server that only stores ciphertext.
6. External security review before anyone is told to trust it.

See [docs/architecture.md](docs/architecture.md) and [docs/threat-model.md](docs/threat-model.md).

## Prior art

This space is already active. Worth reading before contributing: [agent-keyring](https://github.com/devonpmack/agent-keyring), [keywarden](https://github.com/DINAKAR-S/keywarden), [Infisical Agent Vault](https://github.com/Infisical/agent-vault). Challa's aim is to work on top of the vaults people already use and to add team governance and a strong audit trail.

## License

MIT. See [LICENSE](LICENSE).

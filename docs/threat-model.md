# Threat model (draft)

## Assets

- Secret values in the source vault.
- Grants and approval decisions.
- The audit log.

## Adversaries

| Adversary | Goal |
|---|---|
| Malicious web page or email (prompt injection) | Make an agent request or leak a secret |
| Compromised or over-eager agent | Use secrets outside its task |
| Other local process | Talk to the gateway or read its state |
| Someone with read access to disk | Recover secrets or tamper with the log |

## Threats and planned mitigations

| Threat | Mitigation |
|---|---|
| Prompt injection asks for a secret | Human approval for new or sensitive secrets, narrow scopes, short TTL |
| Secret appears in model output | Injection at execution time plus output redaction |
| Grant reused or stolen | Single-use and expiring grants, bound to an agent identity |
| Local process abuses the gateway | Unix socket with file permissions, per-agent credentials |
| Log tampering | Hash chain, verification in the dashboard and CLI |
| Connector compromise | Read-only access, least-privilege vault tokens |

## Out of scope for now

- A compromised host. If the machine is owned, secrets that agents can use are exposed.
- Side channels in the tools an agent runs with an injected secret.
- Multi-user sync and sharing (later phase).

## Known limits in v0.1

- **Same-user agents bypass Challa.** If the agent can read the source (an `.env` file, the `bw` session, environment variables) it can skip Challa entirely. The model assumes the agent's only route to a secret is through the broker.
- **Transforming commands defeat masking.** Redaction covers the raw value plus base64, URL-encoded and hex forms. A command that reverses or splits the value is not caught. `allowed_commands` is the control for this.
- **Self-approval.** `challa approve` requires a terminal. An agent with a pseudo-terminal could still approve its own request. A separate approval channel is on the roadmap.
- **Audit truncation.** The hash chain detects edits and mid-log deletions, not removal of the last entries. Anchor the latest hash elsewhere to close this.
- **Local file access.** State, config and the log live in `~/.challa` (mode 0700 on Unix). On Windows they rely on the user profile's default permissions.
- **No sandbox.** Commands run with the user's privileges and network access.

## Status

Not audited. Nothing here should be trusted until it has been reviewed externally.

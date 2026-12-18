# Architecture (draft)

## Components

1. **Core library (Rust).** Grant model, policy engine, audit log. No custom cryptography: use libsodium or RustCrypto primitives (Argon2id for key derivation, XChaCha20-Poly1305 for encryption).
2. **Gateway daemon.** Local process that agents talk to over MCP and a small SDK. It issues short-lived grants, injects secrets and redacts output.
3. **Connectors.** Read-only adapters for Bitwarden (`bw` CLI), KeePassXC (`keepassxc-cli`) and `.env` files. Secrets stay in the source vault.
4. **CLI.** For humans: approve, deny, list and revoke grants, and inspect the audit log.
5. **Dashboard.** Web UI over the gateway's local API (see `design/`).
6. **Sync server (optional, later).** Stores encrypted blobs only. Never sees plaintext.

## Request flow

1. Agent asks the gateway for a secret by name, with a reason and a scope.
2. Policy engine checks the request. It is auto-approved, sent to the human queue, or denied.
3. On approval the gateway creates a grant: agent identity, secret, scope, expiry, use count.
4. The agent never receives the value. The gateway injects it into the command or request the agent is running, or swaps a placeholder.
5. Output is scanned and any stored secret value is redacted before it returns to the model.
6. Every step is appended to a hash-chained audit log.

## Design rules

- No `get_secret` tool that returns plaintext to the model.
- Grants are narrow by default: single use, short TTL.
- Agent identities are separate from the human user.
- The audit log is append-only and each entry includes the previous entry's hash.
- Fail closed: if policy cannot be evaluated, deny.

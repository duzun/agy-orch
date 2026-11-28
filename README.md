# agy-orch (`orchd`)

Local-first Go orchestration daemon, stdio MCP server, and control CLI for Antigravity (`agy`) across local and mTLS-linked peer nodes.

## Subcommands
- `orchd serve`: Loopback-only HTTP JSON daemon (`127.0.0.1:7420`, including loopback-only `/ui`) backed by SQLite WAL (`~/.local/share/orch/state.db`), plus optional hardened TLS 1.3 mTLS peer listeners (`peer_listen`, supporting custom non-443 ports and live cert hot-reload).
- `orchd mcp`: Pure-Go stdio JSON-RPC 2.0 MCP server forwarding to `http://127.0.0.1:7420/v1/*`.
- `orchd ctl <health|capabilities|sessions|profile|peers|peer-capabilities|rc-status|rc-restart|tasks|status|submit|approve|cancel|stop-all|audit|ca-init|cert-issue|cert-info>`: Local operator CLI, certificate tooling, and kill-switch.

## Security Model
- `/ui` is served **only** on the loopback listener (`127.0.0.1`) and is never exposed on `peer_listen`.
- Peer links require TLS 1.3 mTLS (`https://` only) with private CA verification, strict server CN pinning, optional `tls_server_name` for NAT/public-IP fallback on non-443 ports, ordered multi-URL failover (`urls: [...]`), and connection/rate-limit hardening.

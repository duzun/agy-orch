# agy-orch (`orchd`)

Local-first Go orchestration daemon, stdio MCP server, and control CLI for Antigravity (`agy`) across local and mTLS-linked peer nodes.

## Subcommands
- `orchd serve`: Loopback-only HTTP JSON daemon (`127.0.0.1:7420`) backed by SQLite WAL (`~/.local/share/orch/state.db`).
- `orchd mcp`: Pure-Go stdio JSON-RPC 2.0 MCP server forwarding to `http://127.0.0.1:7420/v1/*`.
- `orchd ctl <health|capabilities|sessions|tasks|status|submit|approve|cancel|stop-all|audit|ca-init>`: Local operator CLI & kill-switch.

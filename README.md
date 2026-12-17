# agy-orch (`orchd`)

Local-first Go orchestration daemon, stdio MCP server, and control CLI for Antigravity (`agy`) across local and mTLS-linked peer nodes.

## Requirements
- Go **1.27+** (see `go.mod` for the exact version)

## Quick Start
```sh
go install github.com/duzun/agy-orch/cmd/orchd@latest
```
Or build from source:
```sh
git clone https://github.com/duzun/agy-orch.git
cd agy-orch
go build -o orchd ./cmd/orchd
```

## Subcommands
- `orchd serve [--config-dir <dir>]`: Loopback-only HTTP JSON daemon (`127.0.0.1:7420`, including loopback-only `/ui`) backed by SQLite WAL (`~/.local/share/orch/state.db`), plus optional hardened TLS 1.3 mTLS peer listeners (`peer_listen`, supporting custom non-443 ports and live cert hot-reload).
- `orchd mcp [--config-dir <dir>]`: Pure-Go stdio JSON-RPC 2.0 MCP server forwarding to `http://127.0.0.1:7420/v1/*`.
- `orchd ctl <action> [args]`: Local operator CLI, certificate tooling, and emergency kill-switch:
  - Status & discovery: `health`, `capabilities`, `sessions`, `profile`, `peers`, `peer-capabilities <node_id>`, `audit [--limit <n>]`
  - Tasks: `tasks [--status <status>] [--limit <n>]`, `status <task_id>`, `submit --capability <cap> [--recipient <node_id>] [--description <text>] [--context <json>]`, `approve [--decision approved|denied] [--reason <text>] <task_id>`, `cancel <task_id>`, `wait [--timeout <duration>] [--interval <duration>] <task_id>`, `stop-all`
  - Remote control: `rc-status [node_id]`, `rc-restart [--reason <text>] [node_id]`, `rc-wake [--reason <text>] [node_id]`, `rc-standby [--reason <text>]`
  - Shared memory: `memory-status`, `memory-sync [peer_id]`
  - Certificates: `ca-init`, `cert-issue --node <node_id> [--ip <ips>] [--dns <names>] [--days <n>] [--install]`, `cert-info [--node <node_id>] [--cert <path>]`

`scripts/orch-wait` is a thin POSIX shell wrapper around `orchd ctl wait` that prints the final task JSON and exits `0` on `completed` (non-zero otherwise).

## Configuration (`~/.config/orch`)
Default config directory is `~/.config/orch` (override with `--config-dir` or `ORCH_CONFIG_DIR`).

### Example `node.yaml`
```yaml
node_id: node-a
role: coordinator
listen: 127.0.0.1:7420
peer_listen: 0.0.0.0:8443
state_db: ~/.local/share/orch/state.db
runtime_dir: ~/.local/share/orch/runtime
agy_bin: agy
max_hops: 3
default_timeout_sec: 300
allowed_paths:
  - ~/Projects
denied_paths:
  - ~/.ssh
```

### Example `peers.yaml`
```yaml
peers:
  - node_id: node-b
    urls:
      - https://node-b.example.net:8443
    enabled: true
    allowed_capabilities:
      - shell
```

## mTLS Setup
```sh
orchd ctl ca-init
orchd ctl cert-issue --node node-a --ip 127.0.0.1 --dns node-a.example.net --install
orchd ctl cert-issue --node node-b --ip 10.0.0.2 --dns node-b.example.net
orchd ctl cert-info --node node-a
```
Certificates and keys are stored under `~/.config/orch/secrets/`.

## Systemd User Service Example
```ini
[Unit]
Description=agy-orch orchestrator daemon
After=network.target

[Service]
ExecStart=%h/.local/bin/orchd serve
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

## Plugin: `plugins/orch-memory`
`plugins/orch-memory` bundles portable `SessionStart` and `PreInvocation` hooks (`plugins/orch-memory/hooks.json`) along with capture/hygiene rules (`plugins/orch-memory/rules/AGENTS.md`) for cross-node CRDT memory sync.

## Security Model
- `/ui` is served **only** on the loopback listener (`127.0.0.1`) and is never exposed on `peer_listen`.
- Peer links require TLS 1.3 mTLS (`https://` only) with private CA verification, strict server CN pinning, optional `tls_server_name` for NAT/public-IP fallback on non-443 ports, ordered multi-URL failover (`urls: [...]`), and connection/rate-limit hardening.

## License
MIT License — see [LICENSE](LICENSE).

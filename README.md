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

## OpenHands integration (opt-in)
`orchd` can delegate work to an [OpenHands](https://github.com/OpenHands) Agent Server / Agent Canvas instance as a first-class execution handler (`handler: openhands`). It is **strictly opt-in**: nodes without an `openhands:` block keep `enabled: false`, report `openhands.*` capabilities as `available: false` ("openhands disabled in node.yaml"), and incur zero overhead.

### Capabilities
| Capability | Mode | Behavior |
|---|---|---|
| `openhands.analyze` | `analyze` | Read-only analysis conversation. Auto-dispatched (`requires_approval: false` by default). |
| `openhands.implement` | `implement` | Implementation conversation. **Requires approval** before dispatch. |
| `openhands.automation` | `automation` | Dispatches an automation run (`POST /api/automation/v1/{id}/dispatch`) and polls it to a terminal status. **Requires approval**. |

### Configuration (`node.yaml`)
```yaml
openhands:
  enabled: true
  base_url: http://127.0.0.1:8000        # http:// only for loopback hosts; https:// required remotely
  api_key_file: ~/.openhands/agent-canvas/api-key.txt
  default_agent_profile: my-profile      # name or UUID; optional
  poll_interval: 3s                      # >= 500ms
  default_max_iterations: 0              # 0 = server default
  default_runtime: ""                    # "" | local | docker
```
The session API key is only ever read from `api_key_file` (or the `OPENHANDS_API_KEY` env fallback in the client) and sent as `X-Session-API-Key`; it is mtime-cached (rotated keys are picked up without restart) and never logged. Inline keys in `node.yaml` are rejected.

### Task context keys
- `workspace` (required, must pass `allowed_paths`/`denied_paths` policy)
- `prompt` (or task `description`)
- `conversation_id` — resume an existing conversation instead of starting one
- `agent_profile` (name) / `agent_profile_id` (UUID) — overrides `default_agent_profile`
- `worktree` (bool), `worktree_options` (`base`, `ref`, `branch_prefix`)
- `max_iterations`, `max_budget_per_run`
- `runtime` (`local` | `docker`)
- `automation_id` — required for `openhands.automation`

### Waiting on OpenHands work
`scripts/oh-wait` is a portable, zero-token CLI waiter for OpenHands conversations and automation runs (no `orchd` involvement; it polls the Agent Server API directly):
```sh
scripts/oh-wait [--url <base_url>] [--key-file <path>] [--timeout <sec>] [--interval <sec>] <id>
```
Exit codes: `0` success (`finished`/`completed`/`skipped`), `1` terminal failure (`failed`/`error`/`stuck`/`paused`/`waiting_for_confirmation`/`deleting`/`cancelled`) or lookup error, `124` timeout, `2` usage error. Accepts `<automation_id>:<run_id>` compact form and `--automation <id>` to narrow run lookups. Configuration via `OPENHANDS_URL`, `OPENHANDS_API_KEY`, `OPENHANDS_API_KEY_FILE` env vars or flags.

Peer nodes may dispatch `openhands.*` tasks through the standard `peers.yaml` `allowed_capabilities` gate (no separate config flag).

## Telegram bridge (opt-in)
`orchd` includes an opt-in, stdlib-only Telegram human-in-the-loop control and routing bridge (`internal/telegram`). It is disabled by default (`enabled: false`), strictly fail-closed on `allowed_user_ids` (private 1:1 DMs only), supports hot activation when `bot_token_file` is created after startup, and executes all operations in-process through `orchd`'s policy and approval engine.

### Configuration (`node.yaml`)
```yaml
telegram:
  enabled: true
  bot_token_file: ~/.config/orch/secrets/telegram.token
  allowed_user_ids:
    - 123456789
  poll_timeout_sec: 25
  notify_approvals: true
  approval_notify_delay_sec: 8           # grace window before pushing awaiting_approval cards (0 = immediate)
  notify_completions: false              # suppress routine non-Telegram background completions
  notify_failures: true                  # still alert on failed / timed_out background tasks (defaults to notify_completions)
  cockpit_url: http://127.0.0.1:7420/ui  # base URL for #task/<id> and #thread/<conv_id> deep-links ("none" or "-" disables)
  wake_remote_control: false
  default_route:
    capability: antigravity.delegate
    workspace: /path/to/workspace
    auto_approve: false
  photo_route:
    capability: project.implement
    workspace: /path/to/workspace
    staging_dir: ~/.local/share/orch/telegram-inbox
    prompt_template: "Process uploaded receipt/image at {{file_path}}\nCaption: {{caption}}"
    auto_approve: true
  transcription:
    enabled: false
    base_url: https://api.groq.com/openai/v1
    api_key_file: ~/.config/orch/secrets/whisper.key
    model: whisper-large-v3-turbo
```
Supported Telegram commands: `/status`, `/tasks`, `/boss <text>`, `/approve <task_id>`, `/deny <task_id> [reason]`, `/cancel <task_id>`, `/wake [node_id]`, `/stop_all`, and `/help`. Plain text, staged photos (`<= 15 MiB`, `0600` files in `0700` staging dir), and transcribed voice notes (`<= 20 MiB`) route to `default_route` / `photo_route`.

Pending approval notifications wait `approval_notify_delay_sec` (default `8s`) before pushing to Telegram so quickly-approved local tasks stay quiet, and previously sent approval cards are automatically edited (stripping inline buttons) when resolved externally. Setting `notify_completions: false` with `notify_failures: true` suppresses non-Telegram background task completion noise while still alerting on `failed` / `timed_out` tasks and always delivering threaded replies for Telegram-originated messages. Task notifications, approval cards, and `/tasks` deep-link directly to `cockpit_url` (`#task/<task_id>` and `#thread/<conversation_id>`, disabled when set to `"none"` or `"-"`). Local callers (including MCP `orch_task_submit`) can also pass `auto_approve: true` with `approval_reason` on `POST /v1/tasks` to atomically record approval and dispatch without entering `awaiting_approval`; mTLS peer requests with `auto_approve: true` are rejected with `403` and `auto_approve` is never forwarded outbound.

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

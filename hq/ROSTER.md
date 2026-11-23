# Infrastructure & Conventions

## Node & Peer Discovery
- Keep this checked-in file abstract and portable across machines and owners — do **not** commit hostnames, private IP addresses, usernames, conversation IDs, or worker rosters into Git.
- Discover live node topology, capabilities, and active sessions dynamically via `orchd` (`orch_health`, `orch_peers`, `orch_capabilities`, `orch_sessions`) and local `~/.config/orch/{node,peers}.yaml`.
- Store any deployment-specific host notes in gitignored `hq/ROSTER.local.md` and active cross-node workstreams/constraints in gitignored `hq/TASKS.md`.

## Security & Git Hygiene
- Never commit secrets, tokens, API keys, host-specific operational details, personal paths, or conversation IDs to Git.
- Keep stray/untracked log files and local build artifacts out of Git commits.

## Cockpit Deep-Link Formats
- **Thread:** `http://127.0.0.1:7420/ui#thread/<conversation_id>`
- **Task:** `http://127.0.0.1:7420/ui#task/<task_id>`

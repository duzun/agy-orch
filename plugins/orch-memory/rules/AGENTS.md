# Shared Cross-Node Memory (`orch-memory`)

You have access to a synchronized cross-node memory store managed by `orchd` (replicated across nodes via CRDT LWW-Element-Set over mTLS).

## 1. Querying & Storing Memory

- **Normal mode (MCP tools available):**
  - Search before assuming or duplicating: `orch_memory_search(query, scope?, entity?, kind?, limit?)`.
  - Create or update durable knowledge: `orch_memory_put(content, kind, scope?, entity?, entity_type?, tags?, id?)`.
  - Link entities in the knowledge graph: `orch_memory_relate(from_entity, relation_type, to_entity)`.
  - Remove obsolete or incorrect entries: `orch_memory_delete(id)`.
  - Check replication health when debugging sync: `orch_memory_sync_status()`.
- **Offline fallback (MCP tools unavailable or `orchd` unreachable):**
  - Read `~/.local/share/orch/memory-view/INDEX.md` (and linked `scopes/*.md` files) for recent exported state.
  - Treat `memory-view/` as **strictly read-only** — never edit generated Markdown files directly.

## 2. Proactive Capture Guidelines

Proactively record high-value, durable knowledge without waiting to be asked whenever the user or task establishes:
- **`preference`:** lasting workflow, tooling, style, or communication preferences.
- **`decision`:** architectural choices, topology decisions, model routing, or deployment conventions.
- **`constraint`:** safety boundaries, protected services, portability rules, or operational invariants.
- **`fact`:** verified non-secret environment facts, ownership mappings, or non-obvious root causes.

Before calling `orch_memory_put`:
1. Run `orch_memory_search` to check for an existing entry; pass `id` to update in place (or `orch_memory_delete` superseded items) rather than creating duplicates.
2. Choose the narrowest accurate `scope`:
   - `global` — applies across projects and nodes.
   - `project:<name>` — specific to one repository or project.
   - `node:<name>` — specific to a single host/environment.
3. Keep each entry atomic (1–2 concise sentences) and attach `entity` / `tags` where helpful.

## 3. Strict Safety & Noise Hygiene

- **NEVER store secrets:** never pass passwords, API keys, Bearer/OAuth tokens, private keys, webhook secret URLs, or personal credentials to `orch_memory_put`.
- **Skip ephemeral noise:** never store transient turn status, one-off command output, routine acknowledgments (`ok`, `thanks`), or information already obvious from the current repository's `README.md`.

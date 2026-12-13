#!/usr/bin/env sh
# SessionStart hook for orch-memory: injects compact global + project shared memory
# summary from local orchd (<5ms), falling back to read-only memory-view/INDEX.md
# if orchd is offline. Strictly emits protojson SessionStart output or {}.

if ! command -v python3 >/dev/null 2>&1; then
  printf '{}\n'
  exit 0
fi

exec python3 -c '
import http.client
import json
import os
import re
import sys
import urllib.parse

MAX_CHARS = 4000


def emit_empty() -> None:
    sys.stdout.write("{}\n")
    sys.exit(0)


def emit_message(msg: str) -> None:
    msg = (msg or "").strip()
    if not msg:
        emit_empty()
    out = {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": msg,
                }
            }
        ]
    }
    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    sys.exit(0)


def truncate_lines(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    lines = text.splitlines()
    kept = []
    total = 0
    for line in lines:
        add = len(line) + 1
        if total + add > limit - 24:
            kept.append("...(truncated)")
            break
        kept.append(line)
        total += add
    return "\n".join(kept).strip()


def expand_path(raw: str) -> str:
    raw = raw.strip().strip("\"\x27")
    if not raw:
        return ""
    return os.path.expandvars(os.path.expanduser(raw))


def load_orch_settings():
    cfg_dir = expand_path(os.environ.get("ORCH_CONFIG_DIR", "")) or os.path.expanduser("~/.config/orch")
    listen = "127.0.0.1:7420"
    state_db = os.path.expanduser("~/.local/share/orch/state.db")
    export_dir = ""

    node_yaml = os.path.join(cfg_dir, "node.yaml")
    if os.path.isfile(node_yaml):
        in_memory = False
        try:
            with open(node_yaml, "r", encoding="utf-8") as f:
                for raw_line in f:
                    line = raw_line.split("#", 1)[0].rstrip()
                    if not line.strip():
                        continue
                    if not raw_line[:1].isspace():
                        in_memory = line.strip() == "memory:"
                        m = re.match(r"^listen:\s*(.+)$", line.strip())
                        if m:
                            listen = m.group(1).strip().strip("\"\x27")
                        m = re.match(r"^state_db:\s*(.+)$", line.strip())
                        if m:
                            state_db = expand_path(m.group(1))
                    elif in_memory:
                        m = re.match(r"^\s+export_dir:\s*(.+)$", line)
                        if m:
                            export_dir = expand_path(m.group(1))
        except Exception:
            pass

    base_url = os.environ.get("ORCH_API_URL", "").strip().rstrip("/")
    if not base_url:
        base_url = f"http://{listen}"

    token = os.environ.get("ORCH_API_TOKEN", "").strip()
    if not token:
        for cand in (
            os.path.join(cfg_dir, "secrets", "local.token"),
            os.path.join(cfg_dir, "api.token"),
        ):
            if os.path.isfile(cand):
                try:
                    with open(cand, "r", encoding="utf-8") as tf:
                        token = tf.read().strip()
                    if token:
                        break
                except Exception:
                    pass

    view_dir = expand_path(os.environ.get("ORCH_MEMORY_VIEW_DIR", "")) or export_dir
    if not view_dir:
        view_dir = os.path.join(os.path.dirname(state_db), "memory-view")
    return base_url, token, view_dir


def derive_project_scope(payload: dict) -> str:
    cwd = (payload.get("cwd") or "").strip()
    ws = payload.get("workspacePaths") or []
    candidate = ""
    if isinstance(ws, list) and ws:
        if cwd:
            for w in ws:
                if isinstance(w, str) and w.strip() and (cwd == w or cwd.startswith(w.rstrip("/") + "/")):
                    candidate = w.strip()
                    break
        if not candidate and isinstance(ws[0], str):
            candidate = ws[0].strip()
    if not candidate:
        candidate = cwd
    if not candidate:
        return ""
    norm = os.path.normpath(candidate)
    home = os.path.normpath(os.path.expanduser("~"))
    if norm in ("/", "/tmp", home):
        return ""
    base = os.path.basename(norm).lower()
    slug = re.sub(r"[^a-z0-9._-]+", "-", base).strip("-._")
    if not slug:
        return ""
    return f"project:{slug}"


def parse_host_port(base_url: str):
    parsed = urllib.parse.urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return host, port


def fetch_summary(base_url: str, token: str, scope: str, max_items: int):
    host, port = parse_host_port(base_url)
    q = urllib.parse.urlencode({"scope": scope, "max_items": str(max_items)})
    conn = http.client.HTTPConnection(host, port, timeout=1.0)
    try:
        conn.request("GET", f"/api/memory/summary?{q}", headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        body = resp.read()
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status}")
        data = json.loads(body.decode("utf-8", errors="replace"))
        return data.get("summary") or {}
    finally:
        conn.close()


def format_memories(scope_label: str, items: list) -> list:
    lines = [f"### {scope_label}"]
    for m in items:
        kind = m.get("kind") or "fact"
        ent = m.get("entity_name") or ""
        ent_part = f" ({ent})" if ent else ""
        tags = m.get("tags") or []
        tags_joined = ", ".join(str(t) for t in tags)
        tag_part = f" [{tags_joined}]" if tags_joined else ""
        content = (m.get("content") or "").strip()
        if content:
            lines.append(f"- [{kind}]{ent_part}: {content}{tag_part}")
    return lines


def read_offline_index(view_dir: str) -> str:
    idx_path = os.path.join(view_dir, "INDEX.md")
    if not os.path.isfile(idx_path):
        return ""
    try:
        with open(idx_path, "r", encoding="utf-8") as f:
            raw = f.read(MAX_CHARS * 2)
    except Exception:
        return ""
    if not raw.strip() or "- **Active Memories:** 0 " in raw:
        return ""
    lines = [ln for ln in raw.splitlines() if not ln.strip().startswith("<!--")]
    cleaned = "\n".join(lines).strip()
    if not cleaned:
        return ""
    body = truncate_lines(cleaned, MAX_CHARS - 64)
    return f"[Shared Memory — offline read-only view]\n\n{body}"


def main() -> None:
    raw_in = sys.stdin.read()
    payload = json.loads(raw_in) if raw_in.strip() else {}
    project_scope = derive_project_scope(payload)
    base_url, token, view_dir = load_orch_settings()

    if token:
        try:
            sections = []
            seen_ids = set()

            scopes = [("global", "Global")]
            if project_scope and project_scope != "global":
                scopes.append((project_scope, f"Workspace ({project_scope})"))

            for sc, label in scopes:
                summary = fetch_summary(base_url, token, sc, 20)
                mems = []
                for m in summary.get("memories") or []:
                    mid = m.get("id")
                    if mid and mid in seen_ids:
                        continue
                    if mid:
                        seen_ids.add(mid)
                    mems.append(m)
                if mems:
                    sections.extend(format_memories(label, mems))

            if not sections:
                emit_empty()

            header = "[Shared Memory — active cross-node context]"
            text = truncate_lines(header + "\n\n" + "\n".join(sections), MAX_CHARS)
            emit_message(text)
        except Exception:
            pass

    offline = read_offline_index(view_dir)
    if offline:
        emit_message(offline)
    emit_empty()


try:
    main()
except Exception:
    emit_empty()
'

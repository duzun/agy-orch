#!/usr/bin/env sh
# PreInvocation hook for orch-memory: runs strictly on invocationNum == 0,
# queries local orchd FTS5 search (<5ms), deduplicates per conversation,
# and injects compact relevant memories. Fails open ({}) on any error.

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

MAX_CHARS = 2000
MIN_INPUT_LEN = 12

STOPWORDS = {
    "about", "after", "again", "also", "always", "because", "before", "being",
    "between", "both", "build", "check", "could", "create", "does", "doing",
    "done", "each", "even", "every", "find", "first", "from", "give", "have",
    "having", "here", "into", "just", "keep", "know", "like", "look", "make",
    "many", "more", "most", "much", "must", "need", "never", "next", "only",
    "other", "over", "please", "right", "same", "should", "show", "some",
    "still", "such", "sure", "take", "tell", "than", "that", "their", "them",
    "then", "there", "these", "they", "thing", "think", "this", "those",
    "through", "under", "update", "using", "very", "want", "well", "were",
    "what", "when", "where", "which", "while", "with", "work", "would", "your",
}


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


def expand_path(raw: str) -> str:
    raw = raw.strip().strip("\"\x27")
    if not raw:
        return ""
    return os.path.expandvars(os.path.expanduser(raw))


def load_orch_endpoint():
    cfg_dir = expand_path(os.environ.get("ORCH_CONFIG_DIR", "")) or os.path.expanduser("~/.config/orch")
    listen = "127.0.0.1:7420"
    node_yaml = os.path.join(cfg_dir, "node.yaml")
    if os.path.isfile(node_yaml):
        try:
            with open(node_yaml, "r", encoding="utf-8") as f:
                for raw_line in f:
                    if raw_line[:1].isspace():
                        continue
                    line = raw_line.split("#", 1)[0].strip()
                    m = re.match(r"^listen:\s*(.+)$", line)
                    if m:
                        listen = m.group(1).strip().strip("\"\x27")
                        break
        except Exception:
            pass

    api_url = os.environ.get("ORCH_API_URL", "").strip()
    if api_url:
        parsed = urllib.parse.urlparse(api_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    else:
        if ":" in listen:
            host, port_s = listen.rsplit(":", 1)
            host = host.strip("[]") or "127.0.0.1"
            port = int(port_s)
        else:
            host, port = listen, 7420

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
    return host, port, token


def extract_keywords(text: str) -> list:
    # Strip fenced code blocks and URLs to avoid noisy query tokens.
    cleaned = re.sub(r"```[\s\S]*?```", " ", text)
    cleaned = re.sub(r"https?://\S+", " ", cleaned)
    raw_tokens = re.findall(r"[A-Za-z0-9_]{3,}", cleaned)
    seen = set()
    keywords = []
    for tok in raw_tokens:
        low = tok.lower()
        if low in STOPWORDS or low.isdigit():
            continue
        if low not in seen:
            seen.add(low)
            keywords.append(tok)
        if len(keywords) >= 8:
            break
    return keywords


def resolve_dedup_path(payload: dict) -> str:
    art_dir = (payload.get("artifactDirectoryPath") or "").strip()
    conv_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", (payload.get("conversationId") or "default").strip()) or "default"
    if art_dir:
        scratch_dir = os.path.join(art_dir, "scratch")
        try:
            os.makedirs(scratch_dir, exist_ok=True)
            cand = os.path.join(scratch_dir, ".orch_memory_injected.json")
            if os.access(scratch_dir, os.W_OK):
                return cand
        except Exception:
            pass
    return f"/tmp/orch-mem-hook-{conv_id}.json"


def load_injected_ids(path: str) -> set:
    if not path or not os.path.isfile(path):
        return set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("ids"), list):
            return set(str(x) for x in data["ids"])
    except Exception:
        pass
    return set()


def save_injected_ids(path: str, ids: set) -> None:
    if not path:
        return
    tmp = f"{path}.tmp.{os.getpid()}"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"ids": sorted(ids)}, f)
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except Exception:
            pass


def query_search(conn: http.client.HTTPConnection, token: str, query_str: str, limit: int = 5) -> list:
    q = urllib.parse.urlencode({"q": query_str, "limit": str(limit)})
    conn.request("GET", f"/api/memory/search?{q}", headers={"Authorization": f"Bearer {token}"})
    resp = conn.getresponse()
    body = resp.read()
    if resp.status != 200:
        return []
    data = json.loads(body.decode("utf-8", errors="replace"))
    return data.get("results") or []


def main() -> None:
    raw_in = sys.stdin.read()
    if not raw_in.strip():
        emit_empty()
    payload = json.loads(raw_in)

    # Gate strictly on invocationNum == 0 (first model call of the user turn).
    inv = payload.get("invocationNum", 0)
    if inv not in (0, None, "0"):
        emit_empty()

    user_input = (payload.get("lastUserInput") or "").strip()
    if len(user_input) < MIN_INPUT_LEN:
        emit_empty()

    keywords = extract_keywords(user_input)
    if not keywords:
        emit_empty()

    host, port, token = load_orch_endpoint()
    if not token:
        emit_empty()

    conn = http.client.HTTPConnection(host, port, timeout=1.0)
    try:
        results = query_search(conn, token, " ".join(keywords), limit=5)
        # If multi-word AND search finds nothing, probe top distinct keywords individually on same socket.
        if not results and len(keywords) > 1:
            ranked = sorted(keywords, key=len, reverse=True)[:3]
            merged = []
            seen_r = set()
            for kw in ranked:
                for item in query_search(conn, token, kw, limit=3):
                    iid = item.get("id")
                    if iid and iid not in seen_r:
                        seen_r.add(iid)
                        merged.append(item)
                if len(merged) >= 5:
                    break
            results = merged[:5]
    finally:
        conn.close()

    if not results:
        emit_empty()

    dedup_path = resolve_dedup_path(payload)
    injected = load_injected_ids(dedup_path)
    fresh = [m for m in results if m.get("id") and m.get("id") not in injected]
    if not fresh:
        emit_empty()

    lines = ["[Shared Memory — relevant recalled items]"]
    total = len(lines[0])
    newly_added = set()
    for m in fresh:
        mid = str(m.get("id"))
        kind = m.get("kind") or "fact"
        scope = m.get("scope") or "global"
        ent = m.get("entity_name") or ""
        ent_part = f" / {ent}" if ent else ""
        content = (m.get("content") or "").strip()
        if not content:
            continue
        bullet = f"- [{kind} | {scope}{ent_part}]: {content}"
        if total + len(bullet) + 1 > MAX_CHARS:
            break
        lines.append(bullet)
        total += len(bullet) + 1
        newly_added.add(mid)

    if not newly_added:
        emit_empty()

    injected.update(newly_added)
    save_injected_ids(dedup_path, injected)
    emit_message("\n".join(lines))


try:
    main()
except Exception:
    emit_empty()
'

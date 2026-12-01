# -*- coding: utf-8 -*-
"""Read common AI-coding-tool session logs and MCP config, normalized for detection.

Supported (best-effort, read-only): OpenAI Codex CLI, Claude Code, Gemini CLI,
Cursor, and MCP server config files across tools. Everything stays local -- nothing
is uploaded. Reads are bounded (max files / events / bytes) and newest-first.

Normalized AI event:
  {tool, source_file, kind, role, tool_name, tool_args, tool_response,
   content, server, ts}      (ts = epoch seconds when the log records it, else None)
kind in: tool_call | tool_output | message | mcp_server | skill
"""
import glob
import json
import os

from .. import util

HOME = os.path.expanduser("~")


def _home(cfg):
    """The home folder to read: `aitools.home` from the config or APTGUARD_AI_HOME if either is
    set (the same override the skill / MCP inventory honours, e.g. a mounted evidence disk or
    another user's profile), else the real home. Reading the analyst's own sessions while the
    inventory looks at someone else's profile would mix two machines in one report."""
    h = ((cfg or {}).get("aitools") or {}).get("home") or os.environ.get("APTGUARD_AI_HOME")
    return os.path.abspath(os.path.expanduser(h)) if h else HOME


def _appdata(home=None):
    home = home or HOME
    if home == HOME:                          # the real home: the real APPDATA
        return os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
    return os.path.join(home, "AppData", "Roaming")


def _any_file(pattern):
    for _ in glob.iglob(pattern, recursive=True):
        return True
    return False


def _clip(s, limit):
    if s is None:
        return None
    s = s if isinstance(s, str) else str(s)
    return s[:limit]


def collect(cfg):
    aicfg = (cfg or {}).get("ai", {})
    if not aicfg.get("scan_sessions", True):
        return {"available": False, "reason": "disabled by config", "events": [], "stats": {}}
    max_files = int(aicfg.get("max_files", 200))
    max_events = int(aicfg.get("max_events", 5000))
    max_bytes = int(aicfg.get("max_file_bytes", 8 * 1024 * 1024))
    max_chars = int(aicfg.get("max_event_chars", 4000))

    home = _home(cfg)
    events = []
    stats = {"files": 0, "codex": 0, "claude": 0, "gemini": 0, "cursor": 0, "mcp": 0,
             "errors": 0, "tailed_files": 0, "skipped_large": 0, "home": home}

    # MCP configs first (tiny, and what a supply-chain compromise changes), then each tool gets
    # an equal share of what is left. Unused share rolls over to the next tool. Before, the first
    # tool parsed (Codex) could use the whole event budget and the others were never read.
    parsers = [("_mcp_configs", lambda *a: _mcp_configs(*a, cfg=cfg), lambda h: True),
               ("_codex", _codex, lambda h: _any_file(os.path.join(h, ".codex", "sessions", "**", "*.jsonl"))),
               ("_claude", _claude, lambda h: _any_file(os.path.join(h, ".claude", "projects", "**", "*.jsonl"))),
               ("_gemini", _gemini, lambda h: _any_file(os.path.join(h, ".gemini", "**", "*.json"))),
               ("_cursor", _cursor, lambda h: any(os.path.isfile(d) for d in _cursor_db_paths(h)))]
    # only tools that have something to read take part in the split, so a machine with just
    # one tool still gets the whole budget
    parsers = [x for x in parsers if x[2](home)]
    for n, (pname, parser, _present) in enumerate(parsers):
        left_events = max_events - len(events)
        left_files = max_files - stats["files"]
        if left_events <= 0 or left_files <= 0:
            break
        todo = len(parsers) - n
        cap = len(events) + max(1, left_events // todo)
        file_cap = stats["files"] + max(1, left_files // todo)
        try:
            parser(home, events, stats, file_cap, cap, max_bytes, max_chars)
        except Exception as e:  # never break collection on one tool
            stats["errors"] += 1
            stats["error_%s" % pname] = str(e)[:200]

    # final clamp
    for ev in events:
        for k in ("content", "tool_args", "tool_response"):
            if ev.get(k):
                ev[k] = _clip(ev[k], max_chars)
    return {"available": True, "events": events[:max_events], "stats": stats}


def _recent_files(patterns, max_files, max_bytes=None):
    """Newest files first. `max_bytes` (if given) drops bigger files: use it for formats that
    cannot be read from the end; JSON-lines logs are read tail-first by _lines instead."""
    found = []
    for pat in patterns:
        for fn in glob.glob(pat, recursive=True):
            try:
                st = os.stat(fn)
            except OSError:
                continue
            if max_bytes is not None and st.st_size > max_bytes:
                continue
            found.append((st.st_mtime, fn))
    found.sort(reverse=True)
    return [fn for _, fn in found[:max_files]]


def _lines(path, max_bytes=None, stats=None):
    """Yield lines of a text file and always close it. A file bigger than `max_bytes` is read
    from its END (the newest entries of an append-only log): a long agent session is exactly the
    kind of file that is big, and skipping it would hide the session that matters most."""
    with open(path, "rb") as fh:
        if max_bytes:
            size = os.fstat(fh.fileno()).st_size
            if size > max_bytes:
                fh.seek(size - max_bytes)
                fh.readline()                      # drop the cut-off first line
                if stats is not None:
                    stats["tailed_files"] += 1
        for raw in fh:
            yield raw.decode("utf-8", "replace")


def _load_json(path):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return json.load(fh)


def _text_from_content(content):
    """Claude/Codex message content may be a list of blocks or a string."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for b in content:
            if isinstance(b, dict):
                parts.append(b.get("text") or b.get("content") or "")
            elif isinstance(b, str):
                parts.append(b)
        return "\n".join(p for p in parts if p)
    return ""


# ---------------------------------------------------------------------------
# OpenAI Codex CLI  (~/.codex/sessions/**/*.jsonl)
# ---------------------------------------------------------------------------

def _codex(home, events, stats, max_files, max_events, max_bytes, max_chars):
    files = _recent_files([os.path.join(home, ".codex", "sessions", "**", "*.jsonl")],
                          max_files - stats["files"])
    for fn in files:
        if len(events) >= max_events:
            break
        stats["files"] += 1
        stats["codex"] += 1
        for line in _lines(fn, max_bytes, stats):
            if len(events) >= max_events:
                break
            try:
                o = json.loads(line)
            except ValueError:
                continue
            p = o.get("payload") if isinstance(o.get("payload"), dict) else o
            ts = util.parse_ts(o.get("timestamp") or p.get("timestamp"))
            t = p.get("type")
            if t == "custom_tool_call" or t == "function_call":
                events.append({"tool": "codex", "source_file": fn, "kind": "tool_call", "ts": ts,
                               "tool_name": p.get("name"),
                               "tool_args": _clip(p.get("input") or p.get("arguments"), max_chars)})
            elif t in ("custom_tool_call_output", "function_call_output"):
                out = p.get("output")
                if isinstance(out, dict):
                    out = out.get("content") or json.dumps(out)[:max_chars]
                events.append({"tool": "codex", "source_file": fn, "kind": "tool_output", "ts": ts,
                               "tool_response": _clip(out, max_chars)})
            elif t == "message":
                events.append({"tool": "codex", "source_file": fn, "kind": "message", "ts": ts,
                               "role": p.get("role"),
                               "content": _clip(_text_from_content(p.get("content")), max_chars)})


# ---------------------------------------------------------------------------
# Claude Code  (~/.claude/projects/**/*.jsonl)
# ---------------------------------------------------------------------------

def _claude(home, events, stats, max_files, max_events, max_bytes, max_chars):
    files = _recent_files([os.path.join(home, ".claude", "projects", "**", "*.jsonl")],
                          max_files - stats["files"])
    for fn in files:
        if len(events) >= max_events:
            break
        stats["files"] += 1
        stats["claude"] += 1
        for line in _lines(fn, max_bytes, stats):
            if len(events) >= max_events:
                break
            try:
                o = json.loads(line)
            except ValueError:
                continue
            msg = o.get("message") if isinstance(o.get("message"), dict) else o
            ts = util.parse_ts(o.get("timestamp") or msg.get("timestamp"))
            role = msg.get("role") or o.get("type")
            content = msg.get("content")
            if isinstance(content, list):
                for b in content:
                    if not isinstance(b, dict):
                        continue
                    bt = b.get("type")
                    if bt == "tool_use":
                        events.append({"tool": "claude", "source_file": fn,
                                       "kind": "tool_call", "ts": ts, "tool_name": b.get("name"),
                                       "tool_args": _clip(json.dumps(b.get("input", {}),
                                                   ensure_ascii=False), max_chars)})
                    elif bt == "tool_result":
                        events.append({"tool": "claude", "source_file": fn,
                                       "kind": "tool_output", "ts": ts,
                                       "tool_response": _clip(_text_from_content(
                                           b.get("content")), max_chars)})
                    elif bt == "text":
                        events.append({"tool": "claude", "source_file": fn,
                                       "kind": "message", "ts": ts, "role": role,
                                       "content": _clip(b.get("text"), max_chars)})
            elif isinstance(content, str) and content:
                events.append({"tool": "claude", "source_file": fn, "kind": "message", "ts": ts,
                               "role": role, "content": _clip(content, max_chars)})


# ---------------------------------------------------------------------------
# Gemini CLI  (~/.gemini/**/*.json with a messages array) -- best effort
# ---------------------------------------------------------------------------

def _gemini(home, events, stats, max_files, max_events, max_bytes, max_chars):
    files = _recent_files([os.path.join(home, ".gemini", "**", "*.json")],
                          max_files - stats["files"])
    for fn in files:
        if len(events) >= max_events:
            break
        try:
            if os.path.getsize(fn) > max_bytes:          # a JSON document cannot be read from the end
                stats["skipped_large"] += 1
                continue
            d = _load_json(fn)
        except (ValueError, OSError):
            continue
        msgs = d.get("messages") if isinstance(d, dict) else (d if isinstance(d, list) else None)
        if not isinstance(msgs, list):
            continue
        stats["files"] += 1
        stats["gemini"] += 1
        for m in msgs:
            if len(events) >= max_events or not isinstance(m, dict):
                break
            ts = util.parse_ts(m.get("timestamp") or m.get("createTime"))
            for tc in (m.get("toolCalls") or m.get("tool_calls") or []):
                if isinstance(tc, dict):
                    events.append({"tool": "gemini", "source_file": fn, "kind": "tool_call", "ts": ts,
                                   "tool_name": tc.get("name"),
                                   "tool_args": _clip(json.dumps(tc.get("args",
                                       tc.get("arguments", {})), ensure_ascii=False), max_chars)})
            txt = m.get("content") or m.get("text")
            if txt:
                events.append({"tool": "gemini", "source_file": fn, "kind": "message", "ts": ts,
                               "role": m.get("role"),
                               "content": _clip(_text_from_content(txt), max_chars)})


# ---------------------------------------------------------------------------
# Cursor  (SQLite state.vscdb -> cursorDiskKV bubbleId:* ) -- best effort
# ---------------------------------------------------------------------------

def _cursor_db_paths(home):
    return [
        os.path.join(home, "Library", "Application Support", "Cursor", "User",
                     "globalStorage", "state.vscdb"),
        os.path.join(_appdata(home), "Cursor", "User", "globalStorage", "state.vscdb"),
        os.path.join(home, ".config", "Cursor", "User", "globalStorage", "state.vscdb"),
    ]


def _open_cursor_db(db):
    """Read-only connection that also sees data still in the write-ahead log (Cursor keeps its
    newest entries there while it runs). `immutable=1` ignores the log, so it is only the
    fallback for a database folder that cannot be opened the normal read-only way."""
    import sqlite3
    last = None
    for mode in ("mode=ro", "mode=ro&immutable=1"):
        con = None
        try:
            con = sqlite3.connect("file:%s?%s" % (db, mode), uri=True, timeout=5)
            con.execute("select 1 from sqlite_master limit 1").fetchall()
            return con
        except sqlite3.Error as e:
            last = e
            if con is not None:
                con.close()
    raise last


def _cursor(home, events, stats, max_files, max_events, max_bytes, max_chars):
    import sqlite3
    for db in _cursor_db_paths(home):
        if not os.path.isfile(db) or len(events) >= max_events:
            continue
        try:
            con = _open_cursor_db(db)
        except sqlite3.Error:
            stats["errors"] += 1
            continue
        stats["files"] += 1
        stats["cursor"] += 1
        try:
            want = max_events - len(events)
            try:       # newest first: the table keeps insertion order in its rowid
                cur = con.execute("select value from cursorDiskKV where key like 'bubbleId:%' "
                                  "order by rowid desc limit ?", (want,))
                rows = cur.fetchall()
            except sqlite3.OperationalError:
                cur = con.execute("select value from cursorDiskKV where key like 'bubbleId:%' limit ?",
                                  (want,))
                rows = cur.fetchall()
            for (val,) in rows:
                if len(events) >= max_events:
                    break
                try:
                    b = json.loads(val)
                except (ValueError, TypeError):
                    continue
                ts = util.parse_ts(b.get("createdAt") or b.get("timestamp"))
                txt = b.get("text") or b.get("richText") or ""
                if txt:
                    events.append({"tool": "cursor", "source_file": db, "kind": "message", "ts": ts,
                                   "role": "user" if b.get("type") == 1 else "assistant",
                                   "content": _clip(_text_from_content(txt), max_chars)})
                for tc in (b.get("toolFormerData") and [b["toolFormerData"]] or []):
                    if isinstance(tc, dict):
                        events.append({"tool": "cursor", "source_file": db,
                                       "kind": "tool_call", "ts": ts, "tool_name": tc.get("name"),
                                       "tool_args": _clip(tc.get("rawArgs") or
                                           json.dumps(tc.get("params", {}), ensure_ascii=False),
                                           max_chars),
                                       "tool_response": _clip(tc.get("result"), max_chars)})
        except sqlite3.Error:
            stats["errors"] += 1
        finally:
            con.close()


# ---------------------------------------------------------------------------
# MCP server config files across tools -> mcp_server events
# ---------------------------------------------------------------------------

def _mcp_configs(home, events, stats, max_files, max_events, max_bytes, max_chars, cfg=None):
    """MCP servers as events, from the SAME inventory the skill / MCP scan uses: every tool and
    location it knows (Claude, Cursor, Windsurf, Gemini, Kiro, VS Code, Codex, Cline, Roo, Zed,
    Continue, project folders, plugins) and its tolerant reader (comments, BOM, YAML, TOML).
    A private, shorter list here used to miss all of those and silently skipped any file that
    was not strict JSON."""
    from ..aitools import inventory
    inv = inventory.build_inventory(home, cfg)
    stats["mcp_errors"] = len(inv.get("errors", []))
    seen_files = set()
    for it in inv["items"]:
        if it.get("kind") != "mcp_server" or len(events) >= max_events:
            continue
        cmd = " ".join([str(it.get("command") or "")] + [str(a) for a in it.get("args", [])]).strip()
        content = "%s %s %s" % (it["name"], cmd, it.get("url") or "")
        events.append({"tool": "mcp-config", "source_file": it["config_path"],
                       "kind": "mcp_server", "server": it["name"], "tool_name": it["name"],
                       "content": _clip(content.strip(), max_chars)})
        seen_files.add(it["config_path"])
    stats["mcp"] += len(seen_files)
    stats["files"] += len(seen_files)

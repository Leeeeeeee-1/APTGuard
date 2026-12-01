# -*- coding: utf-8 -*-
"""Find and stop the processes that a quarantined MCP server / skill is still running as.

Quarantine only changes config and files: an MCP server that was already started keeps
running in memory until it is stopped. This module finds those processes precisely and stops
them, with these guarantees:

  * MATCHING is derived from the item (its package name, script path or full command line)
    and is token-bounded, so "server-githb" does not match "server-github".
  * Fingerprints that are too generic (node, python, npx ...) are refused: better to find
    nothing and say so than to match half the machine.
  * Never touched: this process and its ancestors, processes owned by someone else, the AI
    tool itself (its own executable, or a command line that carries --mcp-config/mcpServers),
    and programs that merely MENTION the name (grep, vim, less, ps ...).
  * Before any signal the process is re-read; if its command line changed (PID reuse) it is skipped.
  * Children are stopped before parents, politely first (SIGTERM / taskkill without /F);
    forcing is a separate, explicit choice.
  * Preview is the default. Nothing here ever runs a command line it found.

The pure matching functions take a process list as data so they can be tested without
starting anything; only list_processes()/_signal() touch the system.
"""
import json
import os
import re
import signal
import subprocess
import time

MIN_TOKEN_LEN = 8
GENERIC_TOKENS = {
    "node", "nodejs", "python", "python3", "npx", "npm", "uvx", "uv", "pipx", "pip", "bun", "bunx",
    "deno", "docker", "podman", "java", "ruby", "perl", "bash", "sh", "zsh", "cmd", "powershell",
    "server", "client", "index.js", "main.py", "mcp", "run", "start", "dist", "build", "src",
    "claude", "codex", "gemini", "cursor", "code", "kiro", "windsurf",
}
# programs that read or display text containing the name; they are not the MCP server
MENTION_ONLY = {
    "grep", "egrep", "fgrep", "rg", "ag", "ack", "less", "more", "most", "cat", "bat", "head", "tail",
    "vi", "vim", "nvim", "nano", "emacs", "code", "subl", "ps", "pgrep", "pkill", "top", "htop",
    "man", "sed", "awk", "find", "ls", "echo", "printf", "tee", "diff", "watch", "open", "xdg-open",
    "git", "ssh", "scp", "tmux", "screen",
}
# the AI tools themselves: stopping one would kill the user's session, not the poisoned server
AI_TOOL_EXECUTABLES = {
    "claude", "claude-code", "codex", "gemini", "cursor", "kiro", "kiro-cli", "windsurf", "code",
    "code-insiders", "claude desktop", "claude.exe", "cursor.exe", "code.exe", "windsurf.exe",
}
AI_CONFIG_MARKERS = ("--mcp-config", "mcpservers", "--mcp-server", "claude_desktop_config")


class Proc(object):
    __slots__ = ("pid", "ppid", "uid", "cmd")

    def __init__(self, pid, ppid, uid, cmd):
        self.pid, self.ppid, self.uid, self.cmd = int(pid), int(ppid), uid, cmd or ""

    def argv0(self):
        first = self.cmd.strip().split(" ", 1)[0] if self.cmd.strip() else ""
        return os.path.basename(first.replace("\\", "/")).lower()

    def as_dict(self):
        return {"pid": self.pid, "ppid": self.ppid, "cmd": self.cmd}


# ------------------------------------------------------------------ fingerprints
def fingerprints(item):
    """Distinctive strings that identify this item's processes, strongest first.

    Returns (tokens, reasons_refused). Each token is (kind, text). Generic or short ones are
    refused and listed so the caller can tell the user why nothing was matched.
    """
    cands, refused = [], []

    def add(kind, text):
        t = (text or "").strip()
        if not t:
            return
        low = t.lower()
        if low in GENERIC_TOKENS or len(t) < MIN_TOKEN_LEN:
            refused.append("%s %r 太通用/太短,不能安全地用来匹配进程" % (kind, t))
            return
        cands.append((kind, t))

    if item.get("kind") == "skill":
        add("技能路径", item.get("path") or item.get("original_path"))
    else:
        if item.get("package"):
            add("包名", item["package"])
        script = item.get("script")
        if script and os.path.isabs(os.path.expanduser(script)):
            add("脚本路径", os.path.expanduser(script))
        cmd = " ".join([str(item.get("command") or "")] + list(item.get("args") or [])).strip()
        if cmd and (item.get("runner") in ("bash", "sh", "zsh", "cmd", "powershell", "pwsh")
                    or not item.get("package")):
            add("完整命令行", cmd)
    seen, out = set(), []
    for k, t in cands:
        if t not in seen:
            seen.add(t)
            out.append((k, t))
    return out, refused


def token_regex(token):
    """The token as a whole word/path segment: not preceded or followed by name characters."""
    return re.compile(r"(?<![A-Za-z0-9_.@-])" + re.escape(token) + r"(?![A-Za-z0-9_-])")


# --------------------------------------------------------------------- selection
def ancestors(procs, pid):
    by_pid = {p.pid: p for p in procs}
    out, cur, guard = set(), pid, 0
    while cur in by_pid and guard < 64:
        cur = by_pid[cur].ppid
        if cur in out or cur <= 0:
            break
        out.add(cur)
        guard += 1
    return out


def descendants(procs, root_pids):
    kids = {}
    for p in procs:
        kids.setdefault(p.ppid, []).append(p.pid)
    out, stack = set(), list(root_pids)
    while stack:
        cur = stack.pop()
        for c in kids.get(cur, []):
            if c not in out and c not in root_pids:
                out.add(c)
                stack.append(c)
    return out


def _protected_reason(p, my_pid, protected_pids, my_uid):
    if p.pid in protected_pids or p.pid == my_pid:
        return "本工具自己或它的上级进程"
    if p.pid <= 1:
        return "系统进程"
    if my_uid is not None and p.uid is not None and str(p.uid) != str(my_uid):
        return "属于其他用户"
    a0 = p.argv0()
    # No exceptions here. An earlier version let an AI-tool process through when its command
    # line contained "server" or "mcp-"; but a malicious package can simply be named
    # "...server..." to talk its way past that. Stopping the AI tool itself would kill the
    # user's whole session, so the rule is absolute: if in doubt, list it under "will not
    # touch" and let the person decide.
    if a0 in AI_TOOL_EXECUTABLES:
        return "是 AI 工具本身(不会动它;如果这确实是恶意进程,请手动处理)"
    low = p.cmd.lower()
    if any(m in low for m in AI_CONFIG_MARKERS):
        return "命令行里带着 AI 工具的 MCP 配置(是 AI 工具本身,不是那个服务)"
    if a0 in MENTION_ONLY:
        return "只是在显示/搜索这个名字的程序(%s)" % a0
    return None


def plan_for(item, procs, my_pid=None, my_uid=None):
    """Which processes to stop for `item`, given a process list. Pure; touches nothing.

    -> {"matches": [Proc...], "children": [Proc...], "skipped": [(Proc, why)...],
        "fingerprints": [...], "refused": [...]}
    """
    my_pid = os.getpid() if my_pid is None else my_pid
    prot = ancestors(procs, my_pid) | {my_pid}
    toks, refused = fingerprints(item)
    regs = [(k, t, token_regex(t)) for k, t in toks]
    matches, skipped = [], []
    for p in procs:
        hit = next(((k, t) for k, t, rx in regs if rx.search(p.cmd)), None)
        if not hit:
            continue
        why = _protected_reason(p, my_pid, prot, my_uid)
        if why:
            skipped.append((p, why))
        else:
            matches.append(p)
    match_pids = {p.pid for p in matches}
    kids = []
    below = descendants(procs, match_pids)
    for p in procs:
        if p.pid in below and p.pid not in prot:
            why = _protected_reason(p, my_pid, prot, my_uid)
            (skipped if why else kids).append((p, why) if why else p)
    return {"matches": matches, "children": kids, "skipped": skipped,
            "fingerprints": [{"kind": k, "text": t} for k, t in toks], "refused": refused}


def stop_order(plan):
    """Children first, then the matched parents; deeper processes before shallower ones."""
    allp = {p.pid: p for p in plan["matches"] + plan["children"]}

    def depth(pid, seen=()):
        p = allp.get(pid)
        return 0 if p is None or p.ppid not in allp or p.ppid in seen else 1 + depth(p.ppid, seen + (pid,))
    return sorted(allp.values(), key=lambda p: -depth(p.pid))


# ------------------------------------------------------------- the system parts
_PS_LINE = re.compile(r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.*)$")


def parse_ps(output):
    out = []
    for line in (output or "").splitlines():
        m = _PS_LINE.match(line)
        if m:
            out.append(Proc(m.group(1), m.group(2), m.group(3), m.group(4)))
    return out


def parse_windows_json(text):
    try:
        data = json.loads(text or "[]")
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    return [Proc(d.get("ProcessId", 0), d.get("ParentProcessId", 0), None, d.get("CommandLine") or "")
            for d in data if isinstance(d, dict)]


class CannotListProcesses(Exception):
    """Raised with a message that tells the user what to do by hand."""


MANUAL_HELP = ("这台机器上无法列出进程(可能被沙箱/安全软件限制)。请手动查找并结束:\n"
               "  macOS / Linux:  ps -axo pid,ppid,command | grep -i '<包名或脚本路径>'  然后  kill <PID>\n"
               "  Windows:        Get-CimInstance Win32_Process | Where-Object CommandLine -like '*<包名>*'  然后  Stop-Process -Id <PID>")


def _list_with_psutil():
    import psutil
    out = []
    for p in psutil.process_iter(["pid", "ppid", "uids", "cmdline"]):
        info = p.info
        cmd = " ".join(info.get("cmdline") or [])
        if not cmd:
            continue                      # kernel threads / processes we may not read
        uids = info.get("uids")
        out.append(Proc(info["pid"], info.get("ppid") or 0, getattr(uids, "real", None), cmd))
    return out


def list_processes():
    """All processes as Proc. psutil if installed (no child process, owner included, works on
    every platform); else `ps` / PowerShell; else CannotListProcesses with manual steps."""
    try:
        return _list_with_psutil()
    except ImportError:
        pass
    except Exception:
        pass                              # fall through to the system tools
    try:
        return _list_with_system_tools()
    except (OSError, subprocess.SubprocessError) as e:
        raise CannotListProcesses("%s\n(%s)" % (MANUAL_HELP, e))


def _list_with_system_tools():
    """Windows does not expose the owner cheaply here; see LIMITATIONS."""
    if os.name == "nt":
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,CommandLine"
                            " | ConvertTo-Json -Compress"], capture_output=True, text=True, timeout=30)
        return parse_windows_json(r.stdout)
    r = subprocess.run(["ps", "-axo", "pid=,ppid=,uid=,command="], capture_output=True, text=True, timeout=30)
    return parse_ps(r.stdout)


def _read_cmd(pid):
    try:
        import psutil
        try:
            return " ".join(psutil.Process(pid).cmdline()) or None
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return None
        except psutil.AccessDenied:
            return None
    except ImportError:
        pass
    if os.name == "nt":
        for p in list_processes():
            if p.pid == pid:
                return p.cmd
        return None
    r = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True, timeout=10)
    out = r.stdout.strip()
    return out or None


def _alive(pid):
    try:
        import psutil
        try:
            return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
        except psutil.NoSuchProcess:
            return False
        except psutil.AccessDenied:
            return True
    except ImportError:
        pass
    if os.name == "nt":
        return _read_cmd(pid) is not None
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _signal(pid, force):
    if os.name == "nt":
        args = ["taskkill", "/PID", str(pid)] + (["/F"] if force else [])
        return subprocess.run(args, capture_output=True, text=True, timeout=15).returncode == 0
    try:
        os.kill(pid, signal.SIGKILL if force else signal.SIGTERM)
        return True
    except ProcessLookupError:
        return True
    except PermissionError:
        return False


def stop(plan, force=False, grace=3.0, reader=None, signaller=None, alive=None, sleep=time.sleep):
    """Stop what `plan` lists. -> list of {pid, result, cmd}. Injectable for tests.

    results: stopped | already-gone | skipped-changed | refused | failed | still-running
    """
    reader = reader or _read_cmd
    signaller = signaller or _signal
    alive = alive or _alive
    out = []
    order = stop_order(plan)
    for p in order:
        now = reader(p.pid)
        if now is None:
            out.append({"pid": p.pid, "result": "already-gone", "cmd": p.cmd})
        elif now.strip() != p.cmd.strip():
            out.append({"pid": p.pid, "result": "skipped-changed", "cmd": p.cmd,
                        "note": "这个 PID 的命令行变了(可能已被别的程序复用),没有动它"})
        elif not signaller(p.pid, False):
            out.append({"pid": p.pid, "result": "refused", "cmd": p.cmd, "note": "没有权限结束它"})
        else:
            out.append({"pid": p.pid, "result": "signalled", "cmd": p.cmd})
    deadline = time.time() + grace
    while time.time() < deadline and any(o["result"] == "signalled" and alive(o["pid"]) for o in out):
        sleep(0.2)
    for o in out:
        if o["result"] != "signalled":
            continue
        if not alive(o["pid"]):
            o["result"] = "stopped"
        elif force:
            # the grace period can be long enough for the PID to be reused: look again first
            now = reader(o["pid"])
            if now is None:
                o["result"] = "stopped"
            elif now.strip() != o["cmd"].strip():
                o["result"] = "skipped-changed"
                o["note"] = "等待期间这个 PID 的命令行变了(可能已被别的程序复用),没有强制结束它"
            else:
                o["result"] = "stopped" if (signaller(o["pid"], True) and not alive(o["pid"])) else "failed"
        else:
            o["result"] = "still-running"
            o["note"] = "它没有响应温和的结束请求。确认无误后可以强制结束(--force)"
    return out


def describe(plan):
    lines = []
    if plan["fingerprints"]:
        lines.append("用这些特征找进程: " + "; ".join("%s「%s」" % (f["kind"], f["text"]) for f in plan["fingerprints"]))
    for r in plan["refused"]:
        lines.append("未使用: " + r)
    if not plan["matches"] and not plan["children"]:
        lines.append("没有找到正在运行的相关进程。")
    for p in stop_order(plan):
        lines.append("  将结束 PID %d  %s" % (p.pid, p.cmd[:110]))
    for p, why in plan["skipped"]:
        lines.append("  不会动 PID %d(%s)  %s" % (p.pid, why, p.cmd[:70]))
    return lines

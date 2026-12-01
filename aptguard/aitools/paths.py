# -*- coding: utf-8 -*-
"""Where AI tools keep their MCP configs and skills, per platform.

Everything is derived from one `home` directory so tests and the demo can point the whole
package at a throw-away fake home and can never touch the real one by accident.
"""
import os


def resolve_home(cfg=None):
    """Config value first, then APTGUARD_AI_HOME, then the real home directory."""
    h = ((cfg or {}).get("aitools") or {}).get("home") or os.environ.get("APTGUARD_AI_HOME")
    return os.path.abspath(os.path.expanduser(h or "~"))


def vault_root(cfg, home):
    v = ((cfg or {}).get("aitools") or {}).get("vault")
    return os.path.abspath(os.path.expanduser(v)) if v else os.path.join(home, ".aptguard", "vault")


def _walk_find(root, filename, max_depth=4, limit=20):
    """Files called `filename` under root, shallow, skipping dependency trees."""
    found = []
    if not os.path.isdir(root):
        return found
    base_depth = root.rstrip(os.sep).count(os.sep)
    for cur, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__")]
        if cur.count(os.sep) - base_depth >= max_depth:
            dirs[:] = []
        if filename in files:
            found.append(os.path.join(cur, filename))
            if len(found) >= limit:
                break
    return found


MAX_PROJECTS = 50

# VS Code and the editors built on it keep extension data in <app>/User/globalStorage.
VSCODE_APPS = ("Code", "Code - Insiders", "Cursor", "Windsurf", "VSCodium")


def _global_storage(home):
    """Every <editor>/User/globalStorage folder, for macOS, Linux and Windows layouts."""
    out = []
    for app in VSCODE_APPS:
        out.append(os.path.join(home, "Library", "Application Support", app, "User", "globalStorage"))
        out.append(os.path.join(home, ".config", app, "User", "globalStorage"))
        out.append(os.path.join(home, "AppData", "Roaming", app, "User", "globalStorage"))
    return out


def _list_files(folder, exts):
    """Direct children of `folder` with one of `exts` (a folder that is missing gives [])."""
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return []
    return [os.path.join(folder, n) for n in names
            if n.lower().endswith(exts) and os.path.isfile(os.path.join(folder, n))]


def _fmt_of(path):
    return "yaml" if path.lower().endswith((".yaml", ".yml")) else "json"


def project_dirs(home, cfg=None):
    """Project folders whose own MCP configs / skills should be inventoried too.

    A repository can carry a `.mcp.json` or `.claude/skills` that its tool loads as soon as
    the folder is opened: the usual way a cloned repo attacks. Two sources, nothing else
    (home is never walked): `aitools.project_dirs` in the config, and the folders Claude Code
    itself lists as opened in ~/.claude.json. Only existing absolute folders are kept."""
    out = []
    for p in ((cfg or {}).get("aitools") or {}).get("project_dirs") or []:
        out.append(os.path.abspath(os.path.expanduser(str(p))))
    try:
        import json
        with open(os.path.join(home, ".claude.json"), "r", encoding="utf-8-sig") as fh:
            projects = (json.load(fh) or {}).get("projects")
        if isinstance(projects, dict):
            out.extend(str(k) for k in projects)
    except (OSError, ValueError, AttributeError):
        pass
    seen, keep = set(), []
    for p in out:
        if not os.path.isabs(p) or p in seen:
            continue
        seen.add(p)
        # never the filesystem root or the home folder itself: those are not "a project"
        if os.path.dirname(p) == p or os.path.abspath(p) == os.path.abspath(home):
            continue
        if os.path.isdir(p):
            keep.append(p)
        if len(keep) >= MAX_PROJECTS:
            break
    return keep


def _project_mcp(projects):
    out = []
    for d in projects:
        j = lambda *p: os.path.join(d, *p)  # noqa: E731
        out += [("project:roo", j(".roo", "mcp.json"), "json"),
                ("project:zed", j(".zed", "settings.json"), "json"),
                ("project:claude-code", j(".mcp.json"), "json"),
                ("project:claude-code", j(".claude", "settings.json"), "json"),
                ("project:claude-code", j(".claude", "settings.local.json"), "json"),
                ("project:cursor", j(".cursor", "mcp.json"), "json"),
                ("project:vscode", j(".vscode", "mcp.json"), "json"),
                ("project:kiro", j(".kiro", "settings", "mcp.json"), "json"),
                ("project:windsurf", j(".windsurf", "mcp.json"), "json"),
                ("project:gemini", j(".gemini", "settings.json"), "json"),
                ("project:codex", j(".codex", "config.toml"), "toml")]
        out += [("project:continue", f, _fmt_of(f))
                for f in _list_files(j(".continue", "mcpServers"), (".json", ".yaml", ".yml"))]
    return out


def _project_skill_roots(projects):
    out = []
    for d in projects:
        j = lambda *p: os.path.join(d, *p)  # noqa: E731
        out += [("project:claude-code", j(".claude", "skills"), "dirs"),
                ("project:claude-code", j(".claude", "commands"), "files"),
                ("project:codex", j(".codex", "skills"), "dirs"),
                ("project:kiro", j(".kiro", "skills"), "dirs"),
                ("project:kiro", j(".kiro", "steering"), "files"),
                ("project:cursor", j(".cursor", "rules"), "files"),
                ("project:cursor", j(".cursor", "commands"), "files"),
                ("project:agents", j(".agents", "skills"), "dirs"),
                ("project:cline", j(".clinerules"), "files"),
                ("project:cline", j(".cline", "rules"), "files"),
                ("project:cline", j(".cline", "skills"), "dirs"),
                ("project:roo", j(".roo", "rules"), "files"),
                ("project:continue", j(".continue", "rules"), "files"),
                ("project:continue", j(".continue", "prompts"), "files")]
    return out


def _plugin_skill_roots(home, limit=60):
    """Claude Code plugins keep skills at <plugin>/skills/<name>."""
    root = os.path.join(home, ".claude", "plugins")
    out = []
    if not os.path.isdir(root):
        return out
    base = root.rstrip(os.sep).count(os.sep)
    for cur, dirs, _files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "__pycache__")]
        if cur.count(os.sep) - base >= 7:
            dirs[:] = []
        if os.path.basename(cur) == "skills":
            out.append(("claude-plugin", cur, "dirs"))
            dirs[:] = []
            if len(out) >= limit:
                break
    return out


def mcp_config_files(home, projects=()):
    """[(tool, path, fmt)] of every place an MCP server can be declared. fmt: json | toml."""
    j = lambda *p: os.path.join(home, *p)  # noqa: E731
    out = [
        ("claude-code", j(".claude.json"), "json"),
        ("claude-code", j(".claude", "settings.json"), "json"),
        ("claude-code", j(".claude", "settings.local.json"), "json"),
        ("claude-desktop", j("Library", "Application Support", "Claude",
                             "claude_desktop_config.json"), "json"),
        ("claude-desktop", j(".config", "Claude", "claude_desktop_config.json"), "json"),
        ("claude-desktop", j("AppData", "Roaming", "Claude", "claude_desktop_config.json"), "json"),
        ("cursor", j(".cursor", "mcp.json"), "json"),
        ("windsurf", j(".codeium", "windsurf", "mcp_config.json"), "json"),
        ("gemini", j(".gemini", "settings.json"), "json"),
        ("kiro", j(".kiro", "settings", "mcp.json"), "json"),
        ("vscode", j("Library", "Application Support", "Code", "User", "mcp.json"), "json"),
        ("vscode", j(".config", "Code", "User", "mcp.json"), "json"),
        ("vscode", j("AppData", "Roaming", "Code", "User", "mcp.json"), "json"),
        ("codex", j(".codex", "config.toml"), "toml"),
    ]
    for p in _walk_find(j(".gemini"), "mcp_config.json"):
        out.append(("gemini", p, "json"))
    for p in _walk_find(j(".claude", "plugins"), ".mcp.json", max_depth=7, limit=60):
        out.append(("claude-plugin", p, "json"))
    for gs in _global_storage(home):
        out.append(("cline", os.path.join(gs, "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), "json"))
        out.append(("roo", os.path.join(gs, "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"), "json"))
        out.append(("roo", os.path.join(gs, "rooveterinaryinc.roo-cline", "settings", "cline_mcp_settings.json"), "json"))
    out.append(("zed", j(".config", "zed", "settings.json"), "json"))
    out.append(("zed", j("AppData", "Roaming", "Zed", "settings.json"), "json"))
    out.append(("continue", j(".continue", "config.yaml"), "yaml"))
    out.append(("continue", j(".continue", "config.yml"), "yaml"))
    out += [("continue", f, _fmt_of(f))
            for f in _list_files(j(".continue", "mcpServers"), (".json", ".yaml", ".yml"))]
    out += _project_mcp(projects)
    seen, uniq = set(), []
    for tool, path, fmt in out:
        if path not in seen:
            seen.add(path)
            uniq.append((tool, path, fmt))
    return uniq


def skill_roots(home, projects=()):
    """[(tool, directory, mode)]. mode 'dirs': each child directory is one skill.
    mode 'files': each child markdown file is one skill/command/rule."""
    j = lambda *p: os.path.join(home, *p)  # noqa: E731
    roots = [
        ("claude-code", j(".claude", "skills"), "dirs"),
        ("claude-code", j(".claude", "commands"), "files"),
        ("codex", j(".codex", "skills"), "dirs"),
        ("codex", j(".codex", "prompts"), "files"),
        ("gemini", j(".gemini", "extensions"), "dirs"),
        ("kiro", j(".kiro", "skills"), "dirs"),
        ("kiro", j(".kiro", "steering"), "files"),
        ("kirocrew", j(".kiro", "crew", "skills"), "dirs"),
        ("cursor", j(".cursor", "rules"), "files"),
        ("cursor", j(".cursor", "commands"), "files"),
        ("agents", j(".agents", "skills"), "dirs"),
        ("cline", j("Documents", "Cline", "Rules"), "files"),
        ("cline", j("Documents", "Cline", "Workflows"), "files"),
        ("cline", j(".cline", "rules"), "files"),
        ("cline", j(".cline", "skills"), "dirs"),
        ("roo", j(".roo", "rules"), "files"),
        ("continue", j(".continue", "rules"), "files"),
        ("continue", j(".continue", "prompts"), "files"),
    ]
    roots += _plugin_skill_roots(home)
    roots += _project_skill_roots(projects)
    seen, uniq = set(), []
    for r in roots:
        if r[1] not in seen:
            seen.add(r[1])
            uniq.append(r)
    return uniq

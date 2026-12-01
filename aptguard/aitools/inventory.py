# -*- coding: utf-8 -*-
"""Inventory of installed AI-tool extensions: MCP servers and skills.

Read-only. Secrets are never stored: for an MCP server's `env` only the variable NAMES are
kept, never the values. Skill content is only hashed here; reading for analysis is scan.py.
"""
import hashlib
import json
import os
import re
import time

from .. import util
from . import paths

MAX_CONFIG_BYTES = 20 * 1024 * 1024
MAX_SKILL_FILES = 20000
MAX_HASH_BYTES = 10 * 1024 * 1024         # a bigger file is hashed by its size + first/last MB
EDGE_BYTES = 1024 * 1024
MAX_TOTAL_HASH_BYTES = 256 * 1024 * 1024
MIN_PREFIX = 6                            # shortest item-id prefix `find_item` accepts
MAX_LOCAL_FILES = 5
SECRET_NAME_RE = re.compile(r"(?i)(token|secret|passw(or)?d|api[_-]?key|private[_-]?key|credential|auth|\bkey\b|_key$)")
SPEC_KEYS = {"command", "url", "args", "type", "serverUrl", "httpUrl", "transport"}


# ------------------------------------------------------------------ lenient JSON
def strip_jsonc(text):
    """`text` without // and /* */ comments and trailing commas, respecting strings.
    VS Code and several editors write such files; json.loads refuses them."""
    out, i, n = [], 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        else:
            out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def loads_lenient(text):
    """(document, info). Strict JSON first; if that fails, tolerate a BOM, comments and
    trailing commas. info: {"bom": bool, "lenient": bool}. Raises ValueError if still bad."""
    bom = text.startswith("\ufeff")
    body = text[1:] if bom else text
    try:
        return json.loads(body), {"bom": bom, "lenient": False}
    except ValueError:
        pass
    return json.loads(strip_jsonc(body)), {"bom": bom, "lenient": True}


# --------------------------------------------------------------------- MCP parsing
def _looks_like_servers(d):
    return any(isinstance(v, dict) and (SPEC_KEYS & set(v.keys())) for v in d.values())


def find_mcp_specs(doc, path=(), depth=0):
    """Yield (key_path, name, spec) for every MCP server declared anywhere in a JSON doc."""
    if depth > 5 or not isinstance(doc, dict):
        return
    for k, v in doc.items():
        if k == "context_servers" and isinstance(v, dict):
            # Zed: entries can be extensions ("source": "extension") with no command at all
            for name, spec in v.items():
                if isinstance(spec, dict):
                    yield path + (k, name), name, spec
        elif k in ("mcpServers", "mcp_servers", "servers") and isinstance(v, dict) \
                and _looks_like_servers(v):
            for name, spec in v.items():
                if isinstance(spec, dict):
                    yield path + (k, name), name, spec
        elif isinstance(v, dict):
            for r in find_mcp_specs(v, path + (k,), depth + 1):
                yield r


def parse_yaml_servers(text):
    """[(name, spec, index)] from a Continue-style `mcpServers:` list in YAML (config.yaml or a
    block file). safe_load only: no tags are constructed, nothing is executed."""
    try:
        import yaml
    except ImportError:
        raise ValueError("读 YAML 需要 PyYAML(pip install pyyaml)")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ValueError("YAML 语法有误: %s" % str(e).splitlines()[0])
    servers = doc.get("mcpServers") if isinstance(doc, dict) else None
    out = []
    if isinstance(servers, list):
        for i, spec in enumerate(servers):
            if isinstance(spec, dict) and isinstance(spec.get("name"), str):
                out.append((spec["name"], spec, i))
    elif isinstance(servers, dict):
        for i, (name, spec) in enumerate(servers.items()):
            if isinstance(spec, dict):
                out.append((str(name), spec, i))
    return out


def parse_codex_toml(text, warnings=None):
    """[(name, spec)] from [mcp_servers.NAME] tables. Uses tomllib when present.

    A file tomllib rejects is NOT dropped: the tolerant line parser below reads what it can
    and a warning is appended to `warnings`, so a syntax slip (or a deliberate one) cannot
    make servers disappear from the inventory."""
    try:
        import tomllib  # Python 3.11+
        data = tomllib.loads(text)
        return [(n, s) for n, s in (data.get("mcp_servers") or {}).items() if isinstance(s, dict)]
    except ImportError:
        pass
    except Exception as e:
        if warnings is not None:
            warnings.append("TOML 语法有误(%s),改用宽松解析" % e)
    specs, cur, sub = {}, None, None
    hdr = re.compile(r"""^\s*\[\s*mcp_servers\s*\.\s*(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_-]+))"""
                     r"""\s*(?:\.\s*([A-Za-z0-9_-]+))?\s*\]\s*$""")
    for line in text.splitlines():
        m = hdr.match(line)
        if m:
            cur = m.group(1) or m.group(2) or m.group(3)
            sub = m.group(4)
            specs.setdefault(cur, {})
            continue
        if re.match(r"^\s*\[", line):
            cur = sub = None
            continue
        if cur is None:
            continue
        kv = re.match(r"^\s*([A-Za-z0-9_-]+)\s*=\s*(.*?)\s*$", line)
        if not kv:
            continue
        key, val = kv.group(1), kv.group(2)
        if sub == "env":
            specs[cur].setdefault("env", {})[key] = "<redacted>"
        elif key in ("command", "url"):
            specs[cur][key] = val.strip("\"'")
        elif key == "args":
            try:
                specs[cur]["args"] = json.loads(val)
            except ValueError:
                specs[cur]["args"] = re.findall(r"""["']([^"']*)["']""", val)
        elif key == "env":
            specs[cur]["env"] = {n: "<redacted>" for n in re.findall(r"([A-Za-z0-9_]+)\s*=", val)}
    return list(specs.items())


# -------------------------------------------------------------- command analysis
DOCKER_VALUE_FLAGS = {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "-w",
                      "--workdir", "--network", "--net", "-u", "--user", "--entrypoint",
                      "--mount", "--platform", "--env-file", "-l", "--label"}


def parse_runner(command, args):
    """What a stdio MCP command actually launches: runner, package, version, pinned."""
    args = [str(a) for a in (args or [])]
    base = os.path.basename(str(command or "")).lower()
    base = re.sub(r"\.(exe|cmd|bat|ps1)$", "", base)
    info = {"runner": base, "package": None, "version": None, "pinned": None,
            "auto_yes": False, "script": None}
    if base in ("npx", "bunx", "pnpx") or (base in ("pnpm", "yarn", "bun") and args[:1] == ["dlx"]):
        rest = args[1:] if base in ("pnpm", "yarn", "bun") else args
        info["auto_yes"] = any(a in ("-y", "--yes") for a in rest)
        pkg = next((a for a in rest if not a.startswith("-")), None)
        if pkg:
            m = re.match(r"^(@?[^@]+)(?:@(.+))?$", pkg)
            info["package"], info["version"] = m.group(1), m.group(2)
            info["pinned"] = bool(m.group(2)) and m.group(2) not in ("latest", "next", "*")
    elif base in ("uvx", "pipx", "uv"):
        rest = [a for a in args if a not in ("run", "tool")]
        pkg = next((a for a in rest if not a.startswith("-")), None)
        if pkg:
            m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)(?:(?:==|@)(.+))?$", pkg)
            if m:
                info["package"], info["version"] = m.group(1), m.group(2)
                info["pinned"] = bool(m.group(2)) and m.group(2) not in ("latest",)
    elif base in ("docker", "podman"):
        if "run" in args:
            i, skip = args.index("run") + 1, False
            while i < len(args):
                a = args[i]
                if skip:
                    skip = False
                elif a in DOCKER_VALUE_FLAGS:
                    skip = True
                elif not a.startswith("-"):
                    img = a
                    info["package"] = img.split("@")[0].rsplit(":", 1)[0] if ":" in img.split("/")[-1] \
                        else img.split("@")[0]
                    tag = img.split(":")[-1] if ":" in img.split("/")[-1] else None
                    info["version"] = tag or ("sha256" if "@sha256:" in img else None)
                    info["pinned"] = "@sha256:" in img or (bool(tag) and tag != "latest")
                    break
                i += 1
    elif base in ("node", "python", "python3", "py", "deno", "bun", "ruby", "perl"):
        info["script"] = next((a for a in args if not a.startswith("-")), None)
    return info


def local_files_of(command, args, script, cwd=None):
    """Existing local files the server launches or loads: absolute (or ~ / cwd-relative)
    paths among its command, arguments and script. At most MAX_LOCAL_FILES, first come first."""
    found = []
    for cand in [script, command] + list(args or []):
        if not cand or not isinstance(cand, str) or cand.startswith("-") or "://" in cand:
            continue
        pth = os.path.expanduser(cand)
        if not os.path.isabs(pth) and cwd:
            pth = os.path.join(os.path.expanduser(str(cwd)), pth)
        if not os.path.isabs(pth):
            continue
        pth = os.path.normpath(pth)
        try:
            ok = os.path.isfile(pth)
        except OSError:
            ok = False
        if ok and pth not in found:
            found.append(pth)
        if len(found) >= MAX_LOCAL_FILES:
            break
    return found


_FP_CACHE = {}
_FP_CACHE_MAX = 60000


def _file_fingerprint(path):
    """Content hash of one local file (bounded: big files by size and both ends).

    Remembered per file while its size, inode and modification AND change times are all
    unchanged. The change time cannot be set from user space (writing a file or resetting its
    mtime both move it), so a swapped file cannot hide behind a restored mtime. This keeps a
    rescan of a big node_modules from re-reading every file each time."""
    try:
        st = os.stat(path)
        key = (path, st.st_size, st.st_ino, st.st_mtime_ns, st.st_ctime_ns)
        hit = _FP_CACHE.get(key)
        if hit:
            return hit
        size = st.st_size
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            if size <= MAX_HASH_BYTES:
                for block in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(block)
            else:
                h.update(fh.read(EDGE_BYTES))
                fh.seek(max(0, size - EDGE_BYTES))
                h.update(fh.read(EDGE_BYTES))
                h.update(str(size).encode())
        digest = h.hexdigest()
        if len(_FP_CACHE) >= _FP_CACHE_MAX:
            _FP_CACHE.clear()
        _FP_CACHE[key] = digest
        return digest
    except OSError:
        return "unreadable"


def _mcp_item(tool, config_path, fmt, key_path, name, spec):
    command = spec.get("command")
    args = [str(a) for a in (spec.get("args") or []) if a is not None]
    inner_env = {}
    if isinstance(command, dict):
        # Zed's older form: "command": {"path": ..., "args": [...], "env": {...}}
        args = [str(a) for a in (command.get("args") or []) if a is not None]
        inner_env = command.get("env") if isinstance(command.get("env"), dict) else {}
        command = command.get("path")
    url = spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl")
    # Names (never values) of everything that can hold a credential: env, an extension's
    # `settings` (Zed) and request `headers`. Only the names are kept.
    env = {}
    for src in (inner_env, spec.get("env"), spec.get("settings"), spec.get("headers")):
        if isinstance(src, dict):
            env.update(src)
    env_keys = sorted(str(k) for k in env)
    literal = sorted(k for k, v in env.items()
                     if SECRET_NAME_RE.search(str(k)) and isinstance(v, str) and v
                     and not v.startswith("${") and v != "<redacted>")
    transport = spec.get("type") or spec.get("transport") or ("http" if url else "stdio")
    run = parse_runner(command, args) if command else {}
    cwd = spec.get("cwd") if isinstance(spec.get("cwd"), str) else None
    locals_ = local_files_of(command, args, run.get("script"), cwd)
    # What the server RUNS is part of its identity: trusting a server must stop applying the
    # moment the script it launches is rewritten, not only when its config line changes.
    digest = hashlib.sha256(json.dumps(
        {"c": command, "a": args, "u": url, "e": env_keys, "cwd": cwd,
         "f": {f: _file_fingerprint(f) for f in locals_}}, sort_keys=True).encode()).hexdigest()
    return {
        "id": util.stable_id("aitool", "mcp", tool, config_path, "/".join(map(str, key_path))),
        "kind": "mcp_server", "tool": tool, "name": str(name),
        "location": config_path, "config_path": config_path, "fmt": fmt,
        "key_path": list(key_path), "command": command, "args": args, "url": url,
        "transport": transport, "env_keys": env_keys, "literal_secret_env": literal,
        "runner": run.get("runner"), "package": run.get("package"),
        "version": run.get("version"), "pinned": run.get("pinned"),
        "auto_yes": run.get("auto_yes", False), "script": run.get("script"),
        "cwd": cwd, "local_files": locals_,
        "content_hash": digest, "mtime": _mtime(config_path),
    }


# ----------------------------------------------------------------- skill hashing
def _mtime(path):
    try:
        return os.path.getmtime(path)
    except OSError:
        return None


def _hash_dirs(dirs, cur, rel_root):
    """Which sub-folders of the walk to enter. `.git` is entered only for its config and
    hooks: its object store changes on every fetch without the skill itself changing."""
    keep = []
    for d in sorted(dirs):
        if d == ".git" and cur == rel_root:
            continue
        keep.append(d)
    return keep


def hash_tree(path):
    """(content_hash, files, total_bytes, truncated). Does not follow symlinks.

    Covers EVERYTHING that can run or be read, including node_modules and .git/hooks:
    a hash that skipped them would call a skill unchanged while its payload was swapped.
    A symlink contributes where it points (and, for a file, what is behind it)."""
    h = hashlib.sha256()
    files = total = hashed = 0
    truncated = False
    if os.path.isfile(path):
        entries = [("", path)]
    else:
        entries = []
        for cur, dirs, fs in os.walk(path, followlinks=False):
            for d in dirs:
                full = os.path.join(cur, d)
                if os.path.islink(full):
                    entries.append((os.path.relpath(full, path), full))
            dirs[:] = [d for d in _hash_dirs(dirs, cur, path)
                       if not os.path.islink(os.path.join(cur, d))]
            for fn in sorted(fs):
                entries.append((os.path.relpath(os.path.join(cur, fn), path),
                                os.path.join(cur, fn)))
            if len(entries) >= MAX_SKILL_FILES:
                truncated = True
                break
        for sub in (os.path.join(".git", "config"),):
            full = os.path.join(path, sub)
            if os.path.isfile(full):
                entries.append((sub, full))
        hooks = os.path.join(path, ".git", "hooks")
        if os.path.isdir(hooks):
            for fn in sorted(os.listdir(hooks)):
                entries.append((os.path.join(".git", "hooks", fn), os.path.join(hooks, fn)))
        entries.sort(key=lambda e: e[0])
    for rel, full in entries:
        try:
            if os.path.islink(full):
                line = "L:%s>%s" % (rel, os.readlink(full))
                if os.path.isfile(full):                 # a link to a file: what is behind it counts
                    line += ":" + _file_fingerprint(full)
                h.update((line + "\n").encode("utf-8", "replace"))
                continue
            size = os.path.getsize(full)
            if hashed > MAX_TOTAL_HASH_BYTES:
                truncated = True
                h.update(("S:%s:%d\n" % (rel, size)).encode("utf-8", "replace"))
            else:
                h.update(("F:%s:%s\n" % (rel, _file_fingerprint(full))).encode("utf-8", "replace"))
                hashed += min(size, MAX_HASH_BYTES)
            files += 1
            total += size
        except OSError:
            continue
    return h.hexdigest(), files, total, truncated


def _skill_item(tool, root, mode, entry):
    is_link = os.path.islink(entry)
    target = os.readlink(entry) if is_link else None
    real = os.path.realpath(entry)
    digest, files, size, trunc = hash_tree(real if os.path.exists(real) else entry)
    return {
        "id": util.stable_id("aitool", "skill", tool, entry),
        "kind": "skill", "tool": tool, "name": os.path.basename(entry),
        "location": entry, "path": entry, "root": root, "mode": mode,
        "is_symlink": is_link, "link_target": target, "files": files, "bytes": size,
        "truncated": trunc, "content_hash": digest, "mtime": _mtime(entry),
    }


# ------------------------------------------------------------------------ public
def build_inventory(home=None, cfg=None):
    """Everything installed under `home`, plus the project folders from `paths.project_dirs`.
    Never raises for one bad file; what could not be read is listed in `errors`, and
    `warnings` lists files that were read only with leniency (comments, BOM, bad TOML)."""
    home = home or paths.resolve_home(cfg)
    projects = paths.project_dirs(home, cfg)
    items, errors, warnings = [], [], []
    for tool, path, fmt in paths.mcp_config_files(home, projects):
        if not os.path.isfile(path):
            continue
        try:
            if os.path.getsize(path) > MAX_CONFIG_BYTES:
                errors.append("%s: too large, skipped" % path)
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            if fmt == "yaml":
                for name, spec, idx in parse_yaml_servers(text):
                    it = _mcp_item(tool, path, fmt, ("mcpServers", name), name, spec)
                    it["yaml_index"] = idx
                    items.append(it)
            elif fmt == "toml":
                warn = []
                for name, spec in parse_codex_toml(text, warn):
                    items.append(_mcp_item(tool, path, fmt, ("mcp_servers", name), name, spec))
                warnings.extend("%s: %s" % (path, w) for w in warn)
            else:
                doc, info = loads_lenient(text)
                if info["lenient"]:
                    warnings.append("%s: 含注释或多余逗号,按宽松 JSON 读取(隔离时注释会从配置里消失,原文件已备份)" % path)
                for key_path, name, spec in find_mcp_specs(doc):
                    it = _mcp_item(tool, path, fmt, key_path, name, spec)
                    it["lenient_json"] = info["lenient"]
                    items.append(it)
        except (OSError, ValueError) as e:
            errors.append("%s: %s" % (path, e))
    for tool, root, mode in paths.skill_roots(home, projects):
        if not os.path.isdir(root):
            continue
        try:
            for entry in sorted(os.listdir(root)):
                full = os.path.join(root, entry)
                if mode == "dirs" and (os.path.isdir(full) or os.path.islink(full)):
                    items.append(_skill_item(tool, root, mode, full))
                elif mode == "files" and entry.lower().endswith((".md", ".mdc", ".txt", ".toml")) \
                        and os.path.isfile(full):
                    items.append(_skill_item(tool, root, mode, full))
        except OSError as e:
            errors.append("%s: %s" % (root, e))
    return {"home": home, "generated": time.time(), "items": items, "errors": errors,
            "warnings": warnings, "projects": projects}


def find_item(inv, item_id):
    """Item by full id or unique prefix; None if absent or ambiguous."""
    if not item_id:
        return None
    exact = [i for i in inv["items"] if i["id"] == item_id]
    if exact:
        return exact[0]
    if len(item_id) < MIN_PREFIX:       # a short prefix is a typo waiting to hit the wrong item
        return None
    pref = [i for i in inv["items"] if i["id"].startswith(item_id)]
    return pref[0] if len(pref) == 1 else None

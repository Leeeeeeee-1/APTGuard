# -*- coding: utf-8 -*-
"""The vault: reversible quarantine of skills and MCP servers.

  skill dir/file -> moved into the vault, executable bits removed, hash recorded
  MCP server     -> entry removed from the tool's config, original text kept in the vault
Restoring puts back exactly what was taken (hash-checked), and refuses rather than
overwrite anything that appeared at the original place in the meantime.

Safety rules enforced here, not left to callers:
  * a skill can only be quarantined if it is a DIRECT child of a known skill root
  * an MCP entry can only be removed from a config file the inventory found
  * a config is re-read right before writing; if the AI tool changed it meanwhile, abort
  * nothing is deleted. `purge` is separate and needs an explicit confirm
The vault holds copies of removed config entries, which may contain secrets (the same
secrets that were in the config). Directory is 0700, files 0600.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import time

from . import inventory, paths

MAX_RETRY = 2
MIN_PREFIX = 6                   # shortest vault-id prefix `find` accepts


class VaultError(Exception):
    pass


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _file_map(path):
    """{relpath: sha256} of a file or tree (symlinks recorded, not followed)."""
    out = {}
    if os.path.isfile(path) and not os.path.islink(path):
        return {"": _sha256_file(path)}
    for cur, dirs, fs in os.walk(path, followlinks=False):
        for name in sorted(dirs):
            full = os.path.join(cur, name)
            if os.path.islink(full):
                out[os.path.relpath(full, path)] = "L>" + os.readlink(full)
        for fn in sorted(fs):
            full = os.path.join(cur, fn)
            rel = os.path.relpath(full, path)
            out[rel] = ("L>" + os.readlink(full)) if os.path.islink(full) else _sha256_file(full)
    return out


def _mode_map(path):
    modes = {}
    if os.path.isfile(path):
        return {"": stat.S_IMODE(os.stat(path).st_mode)}
    for cur, dirs, fs in os.walk(path, followlinks=False):
        for name in fs:
            full = os.path.join(cur, name)
            if not os.path.islink(full):
                modes[os.path.relpath(full, path)] = stat.S_IMODE(os.stat(full).st_mode)
    return modes


def _strip_exec(path):
    if os.name == "nt":
        return
    targets = [path] if os.path.isfile(path) else [
        os.path.join(c, f) for c, _, fs in os.walk(path, followlinks=False) for f in fs]
    for t in targets:
        if not os.path.islink(t):
            os.chmod(t, stat.S_IMODE(os.stat(t).st_mode) & ~0o111)


def _atomic_write(path, data, mode=None):
    tmp = path + ".aptguard.tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    if mode is not None:
        os.chmod(tmp, mode)
    os.replace(tmp, path)


class Vault(object):
    def __init__(self, root):
        self.root = root
        self.items_dir = os.path.join(root, "items")
        os.makedirs(self.items_dir, exist_ok=True)
        try:
            os.chmod(root, 0o700)
        except OSError:
            pass

    # -------------------------------------------------------------- bookkeeping
    def _dir(self, vid):
        if not re.match(r"^[0-9a-f]{6,64}$", vid or ""):
            raise VaultError("bad vault id")
        return os.path.join(self.items_dir, vid)

    def _write_manifest(self, vid, m):
        d = self._dir(vid)
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o700) if os.name != "nt" else None
        p = os.path.join(d, "manifest.json")
        _atomic_write(p, json.dumps(m, ensure_ascii=False, indent=2).encode("utf-8"), 0o600)

    def manifest(self, vid):
        p = os.path.join(self._dir(vid), "manifest.json")
        try:
            with open(p, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return None

    def list(self, states=("quarantined",)):
        out = []
        for vid in sorted(os.listdir(self.items_dir)):
            m = self.manifest(vid) if re.match(r"^[0-9a-f]{6,64}$", vid) else None
            if m and (states is None or m.get("state") in states):
                out.append(m)
        out.sort(key=lambda m: m.get("time", 0), reverse=True)
        return out

    def find(self, vid):
        """Manifest by full id or unique prefix."""
        if not vid:
            return None
        exact = [m for m in self.list(states=None) if m["vault_id"] == vid]
        if exact:
            return exact[0]
        if len(vid) < MIN_PREFIX:       # a short prefix is a typo waiting to hit the wrong entry
            return None
        matches = [m for m in self.list(states=None)
                   if m["vault_id"] == vid or m["vault_id"].startswith(vid)]
        return matches[0] if len(matches) == 1 else None

    # ------------------------------------------------------------------ trust
    def _json_file(self, name):
        return os.path.join(self.root, name)

    def trusted(self):
        try:
            with open(self._json_file("trusted.json"), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def trust(self, item, note=""):
        t = self.trusted()
        t[item["id"]] = item["content_hash"]
        _atomic_write(self._json_file("trusted.json"),
                      json.dumps(t, indent=2).encode(), 0o600)
        return t

    def untrust(self, item_id):
        t = self.trusted()
        t.pop(item_id, None)
        _atomic_write(self._json_file("trusted.json"), json.dumps(t, indent=2).encode(), 0o600)

    # ---------------------------------------------------------------- baseline
    def save_baseline(self, inv):
        base = {i["id"]: {"name": i["name"], "kind": i["kind"], "tool": i["tool"],
                          "hash": i["content_hash"]} for i in inv["items"]}
        _atomic_write(self._json_file("baseline.json"),
                      json.dumps({"saved": time.time(), "items": base}, indent=2).encode(), 0o600)
        return len(base)

    def diff_baseline(self, inv):
        """new / changed / removed items since the saved baseline (rug-pull detection)."""
        try:
            with open(self._json_file("baseline.json"), encoding="utf-8") as fh:
                base = json.load(fh)["items"]
        except (OSError, ValueError, KeyError):
            return None
        now = {i["id"]: i for i in inv["items"]}
        return {
            "new": [now[k]["name"] for k in now if k not in base],
            "changed": [now[k]["name"] for k in now if k in base and base[k]["hash"] != now[k]["content_hash"]],
            "removed": [v["name"] for k, v in base.items() if k not in now],
        }


# ============================================================ quarantine: skills
def _known_root_children(home, projects=()):
    roots = [r for _, r, _ in paths.skill_roots(home, projects)]
    return roots


def _check_skill_path(item, home, projects=()):
    p = os.path.abspath(item["path"])
    if os.path.dirname(p) not in [os.path.abspath(r) for r in _known_root_children(home, projects)]:
        raise VaultError("refused: %s is not a direct child of a known skill folder" % p)
    if not os.path.lexists(p):
        raise VaultError("not found: %s" % p)
    return p


def plan_skill(item, home, vault, projects=()):
    p = _check_skill_path(item, home, projects)
    vid = item["id"][:12]
    steps = ["把 %s %s 整个移进保险库 %s" % (
        "符号链接" if os.path.islink(p) else ("文件" if os.path.isfile(p) else "目录"), p,
        os.path.join(vault.items_dir, vid, "payload")),
        "去掉里面所有文件的可执行权限(还原时会恢复)",
        "记下每个文件的 SHA-256,还原时先核对再放回",
        "原位置不再有这个技能,AI 工具下次启动就不会加载它"]
    return {"vault_id": vid, "path": p, "steps": steps}


def quarantine_skill(item, home, vault, reason="", scan=None, apply=False, projects=()):
    plan = plan_skill(item, home, vault, projects)
    if not apply:
        return plan, None
    p, vid = plan["path"], plan["vault_id"]
    if vault.manifest(vid) and vault.manifest(vid).get("state") == "quarantined":
        raise VaultError("already quarantined (vault id %s)" % vid)
    if os.path.abspath(vault.root).startswith(p + os.sep) or os.path.abspath(vault.root) == p:
        raise VaultError("refused: the vault is inside the item being moved")
    d = vault._dir(vid)
    os.makedirs(d, exist_ok=True)
    if os.name != "nt":
        os.chmod(d, 0o700)
    payload = os.path.join(d, "payload")
    if os.path.exists(payload):
        raise VaultError("vault slot %s is not empty" % vid)
    m = {"vault_id": vid, "item_id": item["id"], "kind": "skill", "tool": item["tool"],
         "name": item["name"], "original_path": p, "is_symlink": os.path.islink(p),
         "link_target": os.readlink(p) if os.path.islink(p) else None,
         "time": time.time(), "reason": reason, "state": "pending",
         "content_hash": item["content_hash"],
         "scan": {"verdict": (scan or {}).get("verdict"),
                  "top_hits": [{k: h.get(k) for k in ("rule", "title", "severity", "file", "line",
                                                      "category", "snippet")}
                               for h in ((scan or {}).get("hits") or [])[:10]]}}
    if m["is_symlink"]:
        m["files"], m["modes"] = {}, {}
        vault._write_manifest(vid, m)
        os.unlink(p)             # only the link goes; the target is not touched
    else:
        m["files"], m["modes"] = _file_map(p), _mode_map(p)
        vault._write_manifest(vid, m)            # write the plan first: a crash stays recoverable
        shutil.move(p, payload)
        if _file_map(payload) != m["files"]:
            shutil.move(payload, p)               # copy was not faithful: put it back untouched
            m["state"] = "failed"
            vault._write_manifest(vid, m)
            raise VaultError("integrity check failed after the move; original left in place")
        _strip_exec(payload)
    m["state"] = "quarantined"
    vault._write_manifest(vid, m)
    return plan, m


def restore_skill(m, vault, apply=False):
    dest = m["original_path"]
    steps = ["把保险库里的内容放回 %s" % dest, "先核对每个文件的 SHA-256,恢复原来的权限"]
    if os.path.lexists(dest):
        raise VaultError("refused: something already exists at %s; nothing was overwritten" % dest)
    payload = os.path.join(vault._dir(m["vault_id"]), "payload")
    if not m.get("is_symlink"):
        if not os.path.exists(payload):
            raise VaultError("payload missing from the vault: %s" % payload)
        if _file_map(payload) != m["files"]:
            raise VaultError("refused: the quarantined files no longer match their recorded hashes")
    if not apply:
        return {"steps": steps}, None
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if m.get("is_symlink"):
        os.symlink(m["link_target"], dest)
    else:
        shutil.move(payload, dest)
        for rel, mode in (m.get("modes") or {}).items():
            full = dest if rel == "" else os.path.join(dest, rel)
            if os.path.exists(full) and not os.path.islink(full) and os.name != "nt":
                os.chmod(full, mode)
        if _file_map(dest) != m["files"]:
            raise VaultError("restored files do not match the recorded hashes (check %s)" % dest)
    m["state"] = "restored"
    m["restored"] = time.time()
    vault._write_manifest(m["vault_id"], m)
    return {"steps": steps}, m


# ================================================================= quarantine: MCP
def _json_indent(text):
    m = re.search(r"\n([ \t]+)\S", text)
    if not m:
        return 2
    return "\t" if "\t" in m.group(1) else len(m.group(1))


def _read_config(path):
    with open(path, "rb") as fh:
        raw = fh.read()
    return raw, hashlib.sha256(raw).hexdigest()


def _get_parent(doc, key_path):
    cur = doc
    for k in key_path[:-1]:
        if not isinstance(cur, dict) or k not in cur:
            return None
        cur = cur[k]
    return cur if isinstance(cur, dict) else None


def _toml_ranges(lines, name):
    """Line ranges [start, end) of every table belonging to mcp_servers.<name>."""
    names = [re.escape(name), '"%s"' % re.escape(name), "'%s'" % re.escape(name)]
    own = re.compile(r"^\s*\[\s*mcp_servers\s*\.\s*(%s)\s*(\.[^\]]+)?\]\s*$" % "|".join(names))
    ranges, i = [], 0
    while i < len(lines):
        if own.match(lines[i]):
            j = i + 1
            while j < len(lines) and not re.match(r"^\s*\[", lines[j]):
                j += 1
            # the blank lines that follow belong to this block: taking them out and putting
            # them back together keeps remove/restore exactly symmetric
            ranges.append((i, j))
            i = j
        else:
            i += 1
    return ranges


# ---- YAML (Continue): the list item is cut out and put back as whole lines -----------------
_YAML_KEY_RE = re.compile(r"^(\s*)mcpServers\s*:\s*(#.*)?(\r?\n)?$")


def _yaml_mod():
    try:
        import yaml
        return yaml
    except ImportError:
        raise VaultError("refused: editing a YAML config needs PyYAML (pip install pyyaml)")


def _yaml_find(text, name):
    """(lines, key_node, seq_node, item_index, item_node) for the mcpServers entry `name`.
    Only a plain block list is handled; anything unusual is refused rather than guessed."""
    yaml = _yaml_mod()
    try:
        root = yaml.compose(text)
    except yaml.YAMLError as e:
        raise VaultError("refused: the YAML config does not parse (%s)" % str(e).splitlines()[0])
    if not isinstance(root, yaml.MappingNode):
        raise VaultError("refused: the YAML config is not a mapping")
    for k, v in root.value:
        if getattr(k, "value", None) != "mcpServers":
            continue
        if not isinstance(v, yaml.SequenceNode) or v.flow_style:
            raise VaultError("refused: mcpServers is not a plain block list; remove the entry by hand")
        for i, it in enumerate(v.value):
            if isinstance(it, yaml.MappingNode):
                for kk, vv in it.value:
                    if getattr(kk, "value", None) == "name" and getattr(vv, "value", None) == name:
                        return text.splitlines(True), k, v, i, it
        return text.splitlines(True), k, v, None, None
    return text.splitlines(True), None, None, None, None


def _yaml_names(text):
    return [n for n, _s, _i in inventory.parse_yaml_servers(text)]


def _yaml_remove(text, name):
    """-> (new_text, info). Cuts the whole list item (and, if it was the only one, turns
    `mcpServers:` into `mcpServers: []` so the file stays valid)."""
    lines, k, seq, idx, item = _yaml_find(text, name)
    if item is None:
        raise VaultError("entry %s not found in the YAML config (already removed?)" % name)
    a, b = item.start_mark.line, item.end_mark.line
    if b >= len(lines):
        b = len(lines)                       # runs to the end of the file
    elif lines[b][:item.end_mark.column].strip() == "":
        pass                                 # the next token starts its own line
    elif b == len(lines) - 1:
        b = len(lines)                       # the last line has no newline
    else:
        raise VaultError("refused: cannot tell where the YAML entry ends; remove it by hand")
    if not re.match(r"^\s*-\s", lines[a]) or b <= a:
        raise VaultError("refused: the YAML entry is not laid out as a plain list item; remove it by hand")
    info = {"yaml_index": idx, "yaml_start": a, "yaml_block": "".join(lines[a:b]), "yaml_key_line": None}
    new = lines[:a] + lines[b:]
    if len(seq.value) == 1:
        ki = k.start_mark.line
        m = _YAML_KEY_RE.match(lines[ki])
        if not m:
            raise VaultError("refused: `mcpServers:` has a layout that is not safe to edit; remove it by hand")
        info["yaml_key_line"] = [ki, lines[ki]]
        new[ki] = "%smcpServers: []%s" % (m.group(1), m.group(3) or "\n")
    out = "".join(new)
    try:
        left = _yaml_names(out)
    except ValueError as e:
        raise VaultError("refused: the edited YAML would not parse (%s)" % e)
    expected = _yaml_names(text)
    expected.remove(name)
    if left != expected:
        raise VaultError("refused: the edit would change more than the one entry")
    return out, info


def _yaml_insert(text, m):
    """The text with the quarantined list item put back (merge path: the file changed since)."""
    name = m["name"]
    if name in _yaml_names(text):
        raise VaultError("refused: an entry named %s already exists" % name)
    block = m["yaml_block"]
    if block and not block.endswith("\n"):
        block += "\n"
    lines = text.splitlines(True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    yaml = _yaml_mod()
    root = yaml.compose(text)
    k = seq = None
    if isinstance(root, yaml.MappingNode):
        for kk, vv in root.value:
            if getattr(kk, "value", None) == "mcpServers":
                k, seq = kk, vv
    key_line = m.get("yaml_key_line")
    if seq is not None and isinstance(seq, yaml.SequenceNode) and seq.flow_style and not seq.value and key_line:
        ki = k.start_mark.line
        lines[ki] = key_line[1] if key_line[1].endswith("\n") else key_line[1] + "\n"
        lines[ki + 1:ki + 1] = block.splitlines(True)
    elif seq is not None and isinstance(seq, yaml.SequenceNode) and not seq.flow_style and seq.value:
        first = seq.value[0].start_mark.line
        last = seq.value[-1].end_mark.line
        pos = min(max(m.get("yaml_start", last), first), last)
        lines[pos:pos] = block.splitlines(True)
    else:
        raise VaultError("refused: the `mcpServers:` list is no longer where it was; "
                         "put the entry back by hand (its text is in the vault)")
    out = "".join(lines)
    try:
        names = _yaml_names(out)
    except ValueError as e:
        raise VaultError("refused: the restored YAML would not parse (%s)" % e)
    if name not in names:
        raise VaultError("refused: the restored YAML does not contain the entry")
    return out


def plan_mcp(item):
    where = " / ".join(str(k) for k in item["key_path"])
    return {"vault_id": item["id"][:12], "config": item["config_path"],
            "steps": ["先把整个配置文件备份进保险库: %s" % item["config_path"],
                      "从配置里摘掉 MCP 条目「%s」(位置: %s)" % (item["name"], where),
                      "条目原文存进保险库,还原时原样放回",
                      "它不再随 %s 启动;已经在运行的进程不会被结束,请重启该 AI 工具" % item["tool"]]
            + (["注意: 这个配置带注释或多余逗号,改写后注释会从配置里消失;原文件已整体备份,"
                "在配置没被别的程序改过时还原会逐字节放回"] if item.get("lenient_json") else [])}


def quarantine_mcp(item, home, vault, reason="", scan=None, apply=False, projects=()):
    known = {p for _, p, _ in paths.mcp_config_files(home, projects)}
    cfg = os.path.abspath(item["config_path"])
    if cfg not in {os.path.abspath(p) for p in known}:
        raise VaultError("refused: %s is not a known MCP config file" % cfg)
    plan = plan_mcp(item)
    if not apply:
        return plan, None
    vid = plan["vault_id"]
    for attempt in range(MAX_RETRY + 1):
        raw, digest = _read_config(cfg)
        text = raw.decode("utf-8", "replace")
        m = {"vault_id": vid, "item_id": item["id"], "kind": "mcp_server", "tool": item["tool"],
             "name": item["name"], "config_path": cfg, "fmt": item["fmt"],
             "key_path": item["key_path"], "time": time.time(), "reason": reason,
             "state": "pending", "content_hash": item["content_hash"], "config_sha256_before": digest,
             "scan": {"verdict": (scan or {}).get("verdict"),
                      "top_hits": [{k: h.get(k) for k in ("rule", "title", "severity", "file", "line",
                                                          "category", "snippet")}
                                   for h in ((scan or {}).get("hits") or [])[:10]]}}
        if item["fmt"] == "toml":
            lines = text.splitlines(True)
            ranges = _toml_ranges(lines, item["name"])
            if not ranges:
                raise VaultError("entry %s not found in %s (already removed?)" % (item["name"], cfg))
            m["toml_blocks"] = ["".join(lines[a:b]) for a, b in ranges]
            m["toml_starts"] = [a for a, _ in ranges]
            m["toml_total_lines"] = len(lines)
            keep = [ln for idx, ln in enumerate(lines) if not any(a <= idx < b for a, b in ranges)]
            new = "".join(keep).encode("utf-8")
        elif item["fmt"] == "yaml":
            new_text, yinfo = _yaml_remove(text, item["name"])
            m.update(yinfo)
            for n, spec, _i in inventory.parse_yaml_servers(text):
                if n == item["name"]:
                    m["entry"] = json.loads(json.dumps(spec, default=str))
            new = new_text.encode("utf-8")
        else:
            doc, info = inventory.loads_lenient(text)
            m["json_bom"] = info["bom"]
            m["json_lenient"] = info["lenient"]
            parent = _get_parent(doc, item["key_path"])
            name = item["key_path"][-1]
            if parent is None or name not in parent:
                raise VaultError("entry %s not found in %s (already removed?)" % (item["name"], cfg))
            m["entry"] = parent[name]
            keys = list(parent.keys())
            idx = keys.index(name)
            m["after_key"] = keys[idx - 1] if idx > 0 else None   # None = it was first
            del parent[name]
            tail = "\n" if text.endswith("\n") else ""
            new = (("\ufeff" if info["bom"] else "")
                   + json.dumps(doc, indent=_json_indent(text), ensure_ascii=False) + tail).encode("utf-8")
        d = vault._dir(vid)
        os.makedirs(d, exist_ok=True)
        if os.name != "nt":
            os.chmod(d, 0o700)
        _atomic_write(os.path.join(d, "config_backup.bak"), raw, 0o600)
        vault._write_manifest(vid, m)
        # the AI tool may rewrite its own config at any time: only write if it is unchanged
        if _read_config(cfg)[1] != digest:
            if attempt < MAX_RETRY:
                continue
            raise VaultError("%s keeps changing (the AI tool is probably running); "
                             "close it and try again. Nothing was modified." % cfg)
        target = os.path.realpath(cfg)   # a symlinked config: write the real file, keep the link
        mode = stat.S_IMODE(os.stat(target).st_mode)
        _atomic_write(target, new, mode)
        m["config_sha256_after"] = hashlib.sha256(new).hexdigest()
        m["state"] = "quarantined"
        vault._write_manifest(vid, m)
        return plan, m
    raise VaultError("could not update the config")


def _exact_bytes(m, vault, current_digest):
    """The original config bytes, if the config is still exactly as we left it.

    Rewriting JSON re-formats the file, so merging the entry back would not give the
    original bytes. When nothing else touched the file since the quarantine, put the
    backup back instead. Returns None when the config changed (caller merges instead)."""
    if not m.get("config_sha256_after") or current_digest != m["config_sha256_after"]:
        return None
    try:
        with open(os.path.join(vault._dir(m["vault_id"]), "config_backup.bak"), "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    if hashlib.sha256(raw).hexdigest() != m.get("config_sha256_before"):
        return None
    return raw


def restore_mcp(m, vault, apply=False):
    cfg = m["config_path"]
    steps = ["把 MCP 条目「%s」原样放回 %s" % (m["name"], cfg),
             "只加回这一条,不会覆盖这段时间你对配置做的其他修改"]
    if not os.path.isfile(cfg):
        raise VaultError("config file is gone: %s" % cfg)
    raw, digest = _read_config(cfg)
    exact = _exact_bytes(m, vault, digest)
    if exact is not None:
        if not apply:
            return {"steps": steps}, None
        target = os.path.realpath(cfg)
        _atomic_write(target, exact, stat.S_IMODE(os.stat(target).st_mode))
        m["state"] = "restored"
        m["restored"] = time.time()
        _drop_secrets(m, vault)           # the config is back; keeping a copy of it is only a leak
        vault._write_manifest(m["vault_id"], m)
        return {"steps": steps}, m
    text = raw.decode("utf-8", "replace")
    if m["fmt"] == "yaml":
        new = _yaml_insert(text, m).encode("utf-8")
    elif m["fmt"] == "toml":
        if _toml_ranges(text.splitlines(True), m["name"]):
            raise VaultError("refused: an entry named %s already exists in %s" % (m["name"], cfg))
        lines = text.splitlines(True)
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        # The recorded starts are indexes into the ORIGINAL file. Put the blocks back in
        # ascending order: each insert pushes the later ones down by exactly its own length,
        # which is what the original indexes already account for.
        starts = m.get("toml_starts") or [len(lines)] * len(m["toml_blocks"])
        for start, block in sorted(zip(starts, m["toml_blocks"]), key=lambda t: t[0]):
            at = min(start, len(lines))
            blk = block if block.endswith("\n") else block + "\n"
            lines[at:at] = blk.splitlines(True)
        new = "".join(lines).encode("utf-8")
    else:
        doc, info = inventory.loads_lenient(text)
        cur = doc
        for k in m["key_path"][:-1]:
            if not isinstance(cur.get(k), dict):
                cur[k] = {}
            cur = cur[k]
        if m["key_path"][-1] in cur:
            raise VaultError("refused: an entry named %s already exists in %s" % (m["name"], cfg))
        cur_items = list(cur.items())
        pos = 0   # first, unless the entry that preceded it is still there
        if m.get("after_key") is not None:
            names = [k for k, _ in cur_items]
            pos = names.index(m["after_key"]) + 1 if m["after_key"] in names else len(cur_items)
        cur_items.insert(pos, (m["key_path"][-1], m["entry"]))
        cur.clear()
        cur.update(cur_items)
        tail = "\n" if text.endswith("\n") else ""
        new = (("\ufeff" if info["bom"] else "")
               + json.dumps(doc, indent=_json_indent(text), ensure_ascii=False) + tail).encode("utf-8")
    if not apply:
        return {"steps": steps}, None
    if _read_config(cfg)[1] != digest:
        raise VaultError("%s changed while restoring; close the AI tool and retry" % cfg)
    target = os.path.realpath(cfg)
    _atomic_write(target, new, stat.S_IMODE(os.stat(target).st_mode))
    m["state"] = "restored"
    m["restored"] = time.time()
    _drop_secrets(m, vault)
    vault._write_manifest(m["vault_id"], m)
    return {"steps": steps}, m


# =================================================================== entry points
def quarantine(item, home, vault, reason="", scan=None, apply=False, projects=()):
    if item["kind"] == "skill":
        return quarantine_skill(item, home, vault, reason, scan, apply, projects)
    return quarantine_mcp(item, home, vault, reason, scan, apply, projects)


def _later_entries_same_config(m, vault):
    """Quarantined entries taken from the SAME config file AFTER this one."""
    if m["kind"] != "mcp_server":
        return []
    return [o for o in vault.list(states=("quarantined",))
            if o["kind"] == "mcp_server" and o["config_path"] == m["config_path"]
            and o["vault_id"] != m["vault_id"] and o.get("time", 0) > m.get("time", 0)]


def restore(m, vault, apply=False):
    """Restore one entry. Entries taken from one config file remember their position as it
    was at that moment, so they must come back last-in-first-out to land byte-exact.
    Instead of asking the user to remember the order, restoring an older one first brings
    back the newer ones from the same file before it."""
    if m.get("state") != "quarantined":
        raise VaultError("not quarantined (state: %s)" % m.get("state"))
    later = sorted(_later_entries_same_config(m, vault), key=lambda o: -o.get("time", 0))
    if later and apply:
        for o in later:       # newest first
            restore_mcp(o, vault, apply=True)
    res = restore_skill(m, vault, apply) if m["kind"] == "skill" else restore_mcp(m, vault, apply)
    if later:
        plan = res[0]
        plan["steps"] = ["同一个配置文件里还有 %d 项是之后隔离的,为了精确复原会先把它们按后进先出的顺序放回: %s"
                         % (len(later), ", ".join(o["name"] for o in later))] + plan["steps"]
        plan["also_restored"] = [o["name"] for o in later]
    return res


def env_names(m):
    """Names (never values) of the environment variables the quarantined MCP entry carried."""
    if m.get("kind") != "mcp_server":
        return []
    if m.get("env_keys") is not None:
        return list(m["env_keys"])
    entry = m.get("entry") or {}
    if m.get("fmt") == "toml" or not entry:
        entry = dict(inventory.parse_codex_toml("".join(m.get("toml_blocks") or []))).get(m.get("name"), {})
    env = entry.get("env") if isinstance(entry, dict) else None
    return sorted(env) if isinstance(env, dict) else []


def _drop_secrets(m, vault):
    """Remove what an MCP record holds that could leak: the backup of the WHOLE config file
    (every other server's secrets are in it) and the stored entry text (its env values).
    Keeps the record itself: name, tool, time, verdict, hashes and the variable NAMES."""
    m["env_keys"] = env_names(m)
    for key in ("entry", "toml_blocks", "yaml_block"):
        m.pop(key, None)
    if m.get("yaml_key_line"):
        m["yaml_key_line"] = None
    for h in (m.get("scan") or {}).get("top_hits", []):
        h["snippet"] = ""
    backup = os.path.join(vault._dir(m["vault_id"]), "config_backup.bak")
    try:
        if os.path.lexists(backup):
            os.remove(backup)
    except OSError:
        pass


def purge(m, vault):
    """Irreversibly delete what the vault holds for a quarantined entry. Callers must have
    confirmation.

    A skill: its payload. An MCP server: see _drop_secrets."""
    if m.get("state") != "quarantined":
        raise VaultError("not quarantined (state: %s)" % m.get("state"))
    d = vault._dir(m["vault_id"])
    payload = os.path.join(d, "payload")
    if os.path.isdir(payload) and not os.path.islink(payload):
        shutil.rmtree(payload)
    elif os.path.lexists(payload):
        os.remove(payload)
    _drop_secrets(m, vault)
    m["state"] = "purged"
    m["purged"] = time.time()
    vault._write_manifest(m["vault_id"], m)
    return m

# -*- coding: utf-8 -*-
"""Glue used by the web UI, the executor and the CLI: one place that decides what is allowed.

Everything resolves ids through a FRESH inventory under the configured home, so a caller
can only name an item the inventory itself found; there is no free-form path argument.
"""
import os
import time

from . import inventory, paths, procs as procs_mod, scan as scan_mod, vault as vault_mod
from .exposure import checklist


def context(cfg):
    home = paths.resolve_home(cfg)
    return home, vault_mod.Vault(paths.vault_root(cfg, home))


def snapshot(cfg, ai_intel=None, ai_sessions=None):
    """Inventory + scan + vault, in the shape the UI and reports use."""
    home, vault = context(cfg)
    inv = inventory.build_inventory(home, cfg)
    trusted = vault.trusted()
    scans = scan_mod.scan_inventory(inv, ai_intel, trusted)
    diff = vault.diff_baseline(inv)
    rows = []
    for it in inv["items"]:
        s = scans[it["id"]]
        row = {k: it[k] for k in ("id", "kind", "tool", "name", "location", "content_hash")}
        row.update({"verdict": s["verdict"], "score": s["score"], "n_hits": len(s["hits"]),
                    "hits": s["hits"][:12], "notes": s["notes"], "trusted": s["trusted"],
                    "detail": _detail(it)})
        rows.append(row)
    order = {"likely-malicious": 0, "suspicious": 1, "review": 2, "clean": 3, "trusted": 4}
    rows.sort(key=lambda r: (order.get(r["verdict"], 5), -r["score"], r["name"]))
    return {"home": home, "generated": time.time(), "items": rows, "errors": inv["errors"],
            "vault": vault.list(states=("quarantined",)), "baseline_diff": diff,
            "warnings": inv.get("warnings", []), "projects": inv.get("projects", []),
            "counts": {"items": len(rows),
                       "flagged": sum(1 for r in rows if r["verdict"] in ("likely-malicious", "suspicious")),
                       "quarantined": len(vault.list(states=("quarantined",)))}}, inv, scans


def _detail(it):
    if it["kind"] == "mcp_server":
        return {"command": " ".join([str(it.get("command") or "")] + it.get("args", []))[:200],
                "url": it.get("url"), "package": it.get("package"), "version": it.get("version"),
                "pinned": it.get("pinned"), "env_keys": it.get("env_keys"),
                "config": it["config_path"]}
    return {"path": it["path"], "files": it.get("files"), "bytes": it.get("bytes"),
            "symlink": it.get("link_target")}


def _fail(msg):
    return False, msg, {}


def run_quarantine(cfg, item_id, dry_run=True, reason="", ai_intel=None):
    """-> (ok, text, extra). dry_run=True changes nothing."""
    home, vault = context(cfg)
    inv = inventory.build_inventory(home, cfg)
    item = inventory.find_item(inv, item_id)
    if item is None:
        return _fail("no such item (or the id is ambiguous): %s" % item_id)
    sc = scan_mod.scan_item(item, ai_intel, vault.trusted())
    try:
        plan, m = vault_mod.quarantine(item, home, vault, reason or
                                       "scan verdict: %s" % sc["verdict"], sc, apply=not dry_run,
                                       projects=inv.get("projects") or ())
    except vault_mod.VaultError as e:
        return _fail("refused: %s" % e)
    except Exception as e:  # never leave the caller without an answer
        return _fail("error: %s" % e)
    lines = ["%s: %s「%s」(%s)" % ("预览(未做任何修改)" if dry_run else "已隔离", item["kind"],
                                  item["name"], item["tool"])] + ["  - " + s for s in plan["steps"]]
    if not dry_run:
        lines.append("还原命令: python -m aptguard.aitools restore %s --apply" % plan["vault_id"])
    return True, "\n".join(lines), {"vault_id": plan["vault_id"], "dry_run": dry_run,
                                    "disabled": not dry_run}


def run_restore(cfg, vault_id, dry_run=True):
    home, vault = context(cfg)
    m = vault.find(vault_id)
    if m is None:
        return _fail("no such vault entry (or the id is ambiguous): %s" % vault_id)
    try:
        plan, _ = vault_mod.restore(m, vault, apply=not dry_run)
    except vault_mod.VaultError as e:
        return _fail("refused: %s" % e)
    except Exception as e:
        return _fail("error: %s" % e)
    head = "预览(未做任何修改)" if dry_run else "已还原"
    return True, "%s: %s「%s」\n" % (head, m["kind"], m["name"]) + "\n".join(
        "  - " + s for s in plan["steps"]), {"dry_run": dry_run}


def run_purge(cfg, vault_id, confirm=False):
    if not confirm:
        return _fail("refused: purge permanently deletes the quarantined copy; pass confirm")
    home, vault = context(cfg)
    m = vault.find(vault_id)
    if m is None:
        return _fail("no such vault entry: %s" % vault_id)
    try:
        vault_mod.purge(m, vault)
    except vault_mod.VaultError as e:
        return _fail("refused: %s" % e)
    return True, "已永久删除保险库里的副本: %s(无法还原)" % m["name"], {}


def run_checklist(cfg, item_id, ai_intel=None, ai_sessions=None):
    home, vault = context(cfg)
    inv = inventory.build_inventory(home, cfg)
    item = inventory.find_item(inv, item_id)
    quarantined = False
    if item is None:
        m = vault.find(item_id)
        if m is None:
            return None
        # item already moved out of the inventory: rebuild a minimal view from the manifest
        item = {"id": m["item_id"], "name": m["name"], "kind": m["kind"], "tool": m["tool"],
                "env_keys": vault_mod.env_names(m)}
        sc = {"hits": [{"snippet": h.get("snippet") or "", "category": h.get("category") or "",
                        "rule": h["rule"], "title": h.get("title", "")}
                       for h in (m.get("scan") or {}).get("top_hits", [])]}
        return checklist(item, sc, ai_sessions, quarantined=True)
    sc = scan_mod.scan_item(item, ai_intel, vault.trusted())
    return checklist(item, sc, ai_sessions, quarantined=quarantined)


def _item_for_processes(cfg, ref):
    """The item whose processes to look for: a live inventory item, or a quarantined one rebuilt
    from its vault record (after quarantine the config entry / skill folder is already gone)."""
    home, vault = context(cfg)
    inv = inventory.build_inventory(home, cfg)
    item = inventory.find_item(inv, ref)
    if item is not None:
        return item, None
    m = vault.find(ref)
    if m is None:
        return None, None
    if m["kind"] == "skill":
        return {"kind": "skill", "name": m["name"], "path": m["original_path"]}, m
    entry = m.get("entry") or {}
    if m.get("fmt") == "toml" or not entry:
        # TOML entries are stored as text blocks; parse them the same way the inventory does
        parsed = dict(inventory.parse_codex_toml("".join(m.get("toml_blocks") or [])))
        entry = parsed.get(m["name"], {})
    return inventory._mcp_item(m["tool"], m.get("config_path", ""), m.get("fmt", "json"),
                               tuple(m.get("key_path") or ()), m["name"], entry), m


def run_stop_processes(cfg, ref, dry_run=True, force=False, process_lister=None):
    """-> (ok, text, extra). dry_run=True lists what would be stopped and stops nothing."""
    item, _ = _item_for_processes(cfg, ref)
    if item is None:
        return _fail("no such item or vault entry (or the id is ambiguous): %s" % ref)
    try:
        listing = (process_lister or procs_mod.list_processes)()
    except procs_mod.CannotListProcesses as e:
        return _fail(str(e))
    except Exception as e:
        return _fail("could not list processes: %s\n%s" % (e, procs_mod.MANUAL_HELP))
    my_uid = os.getuid() if hasattr(os, "getuid") else None
    plan = procs_mod.plan_for(item, listing, my_uid=my_uid)
    lines = ["%s: %s「%s」" % ("预览(未结束任何进程)" if dry_run else "结束进程",
                              "技能" if item["kind"] == "skill" else "MCP 服务", item["name"])]
    lines += procs_mod.describe(plan)
    extra = {"dry_run": dry_run, "matches": [p.as_dict() for p in procs_mod.stop_order(plan)]}
    if dry_run:
        if plan["matches"] or plan["children"]:
            lines.append("确认无误后再执行;它会先温和地请求结束,3 秒内没退出才需要你另外选择强制。")
        return True, "\n".join(lines), extra
    results = procs_mod.stop(plan, force=force)
    extra["results"] = results
    for r in results:
        lines.append("  PID %d: %s%s" % (r["pid"], r["result"], ("  " + r["note"]) if r.get("note") else ""))
    bad = [r for r in results if r["result"] in ("failed", "refused", "still-running")]
    if bad:
        lines.append("有 %d 个进程没有结束。可以重试并加上强制,或手动处理。" % len(bad))
    return (not bad), "\n".join(lines), extra

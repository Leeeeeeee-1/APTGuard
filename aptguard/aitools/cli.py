# -*- coding: utf-8 -*-
"""Command line for developers and responders.

    python -m aptguard.aitools inventory
    python -m aptguard.aitools scan [--all]
    python -m aptguard.aitools quarantine ITEM_ID            # preview only
    python -m aptguard.aitools quarantine ITEM_ID --apply    # do it (reversible)
    python -m aptguard.aitools stop ITEM_OR_VAULT_ID          # preview the running processes
    python -m aptguard.aitools stop ITEM_OR_VAULT_ID --apply  # stop them (politely; --force if needed)
    python -m aptguard.aitools vault
    python -m aptguard.aitools restore VAULT_ID [--apply]
    python -m aptguard.aitools checklist ITEM_ID
    python -m aptguard.aitools trust ITEM_ID                 # I reviewed it; trust THIS content
    python -m aptguard.aitools baseline save|diff
    python -m aptguard.aitools purge VAULT_ID --confirm      # irreversible

Every command that changes something is a preview unless --apply is given.
Use --home to point at a different home directory (for testing); nothing outside it is read.
"""
import argparse
import json
import sys
import time

from . import actions, inventory, scan as scan_mod
from .exposure import render_text
from ..audit import AuditLog
from ..config import load_config, find_file

SEV_MARK = {"critical": "!!!", "high": "!! ", "medium": "!  ", "low": ".  ", "info": "   "}


def _cfg(args):
    cfg = load_config(find_file(args.config))
    cfg.setdefault("aitools", {})
    if args.home:
        cfg["aitools"]["home"] = args.home
    if args.vault:
        cfg["aitools"]["vault"] = args.vault
    return cfg


def _ai_intel(cfg):
    try:
        from ..ai_intel import AIIntel
        return AIIntel(cfg)
    except Exception:
        return None


def _audit(cfg, action, params, ok, output):
    try:
        AuditLog(cfg).record({"ts": int(time.time()), "actor": "cli", "action": action,
                              "params": params, "ok": ok, "elevated": False, "degraded": False,
                              "output": output})
    except Exception as e:  # an audit failure must be loud, but must not hide the result
        print("[APTGuard][ERROR] audit write failed: %s" % e, file=sys.stderr)


def cmd_inventory(args, cfg):
    snap, inv, _ = actions.snapshot(cfg, _ai_intel(cfg))
    if args.json:
        print(json.dumps(snap, ensure_ascii=False, indent=2, default=str))
        return 0
    print("主目录: %s" % snap["home"])
    print("%-5s %-9s %-14s %-24s %s" % ("ID", "类型", "工具", "名称", "位置"))
    for r in snap["items"]:
        print("%-12s %-10s %-14s %-24s %s" % (r["id"][:12], r["kind"], r["tool"], r["name"][:24], r["location"]))
    for e in snap["errors"]:
        print("  读取失败: %s" % e)
    for w in snap.get("warnings", []):
        print("  宽松读取: %s" % w)
    if snap.get("projects"):
        print("  同时检查了 %d 个项目目录" % len(snap["projects"]))
    diff = snap.get("baseline_diff")
    if diff and (diff["new"] or diff["changed"] or diff["removed"]):
        print("\n和基线相比: 新增 %s | 内容变了 %s | 已移除 %s" % (diff["new"], diff["changed"], diff["removed"]))
    print("\n共 %d 项" % len(snap["items"]))
    return 0


def cmd_scan(args, cfg):
    snap, inv, scans = actions.snapshot(cfg, _ai_intel(cfg))
    if args.json:
        print(json.dumps(snap, ensure_ascii=False, indent=2, default=str))
        return 0
    shown = 0
    for r in snap["items"]:
        if r["verdict"] in ("clean", "trusted") and not args.all:
            continue
        shown += 1
        print("\n[%s] %s「%s」(%s)  评分 %d  id=%s" % (
            scan_mod.VERDICT_ZH.get(r["verdict"], r["verdict"]), r["kind"], r["name"], r["tool"],
            r["score"], r["id"][:12]))
        for h in scans[r["id"]]["hits"][:8]:
            where = h["file"] if r["kind"] == "mcp_server" else "%s:%s" % (h["file"], h["line"] or "-")
            print("   %s %-9s %s  %s" % (SEV_MARK[h["severity"]], h["rule"], where, h["title"]))
            print("        %s" % h["snippet"])
        for n in r["notes"]:
            print("   注: %s" % n)
    print("\n共扫描 %d 项,需要关注 %d 项。" % (len(snap["items"]), shown))
    if shown:
        print("预览隔离:  python -m aptguard.aitools quarantine <id>")
    return 1 if any(r["verdict"] in ("likely-malicious",) for r in snap["items"]) else 0


def cmd_quarantine(args, cfg):
    ok, text, extra = actions.run_quarantine(cfg, args.item, dry_run=not args.apply,
                                             reason=args.reason or "", ai_intel=_ai_intel(cfg))
    print(text)
    if not args.apply and ok:
        print("\n这只是预览,什么都没改。确认无误后加 --apply 执行。")
    if args.apply:
        _audit(cfg, "aitool_quarantine", {"item": args.item}, ok, text)
    return 0 if ok else 2


def cmd_stop(args, cfg):
    ok, text, extra = actions.run_stop_processes(cfg, args.ref, dry_run=not args.apply, force=args.force)
    print(text)
    if not args.apply:
        if ok:
            print("\n这只是预览,没有结束任何进程。确认后加 --apply 执行。")
    else:
        _audit(cfg, "aitool_stop_processes", {"ref": args.ref, "force": args.force}, ok, text)
    return 0 if ok else 2


def cmd_vault(args, cfg):
    home, vault = actions.context(cfg)
    items = vault.list(states=None if args.all else ("quarantined",))
    if args.json:
        print(json.dumps(items, ensure_ascii=False, indent=2, default=str))
        return 0
    if not items:
        print("保险库是空的。")
        return 0
    for m in items:
        print("%-12s %-12s %-9s %-24s %s" % (m["vault_id"], m["state"], m["kind"], m["name"],
                                            time.strftime("%Y-%m-%d %H:%M", time.localtime(m["time"]))))
    return 0


def cmd_restore(args, cfg):
    home, vault = actions.context(cfg)
    ids = [m["vault_id"] for m in vault.list(states=("quarantined",))] if args.vault_id == "all" else [args.vault_id]
    if not ids:
        print("保险库里没有可还原的项目。")
        return 0
    rc = 0
    for vid in ids:
        ok, text, _ = actions.run_restore(cfg, vid, dry_run=not args.apply)
        print(text)
        if args.apply:
            _audit(cfg, "aitool_restore", {"vault_id": vid}, ok, text)
        rc = rc or (0 if ok else 2)
    if not args.apply and rc == 0:
        print("\n这只是预览。确认后加 --apply 执行。")
    return rc


def cmd_checklist(args, cfg):
    cl = actions.run_checklist(cfg, args.item, _ai_intel(cfg))
    if cl is None:
        print("找不到: %s" % args.item)
        return 2
    print(json.dumps(cl, ensure_ascii=False, indent=2) if args.json else render_text(cl))
    return 0


def cmd_trust(args, cfg):
    home, vault = actions.context(cfg)
    inv = inventory.build_inventory(home, cfg)
    item = inventory.find_item(inv, args.item)
    if item is None:
        print("找不到: %s" % args.item)
        return 2
    if args.undo:
        vault.untrust(item["id"])
        print("已取消信任: %s" % item["name"])
    else:
        vault.trust(item)
        print("已标记可信: %s。只对**当前这份内容**有效,内容一变就会重新报警。" % item["name"])
    _audit(cfg, "aitool_trust", {"item": item["id"], "undo": args.undo}, True, item["name"])
    return 0


def cmd_baseline(args, cfg):
    home, vault = actions.context(cfg)
    inv = inventory.build_inventory(home, cfg)
    if args.what == "save":
        print("已保存基线: %d 项" % vault.save_baseline(inv))
        return 0
    d = vault.diff_baseline(inv)
    if d is None:
        print("还没有基线。先运行: python -m aptguard.aitools baseline save")
        return 2
    print("新增: %s\n内容变了: %s\n已移除: %s" % (d["new"] or "-", d["changed"] or "-", d["removed"] or "-"))
    return 1 if d["changed"] else 0


def cmd_purge(args, cfg):
    ok, text, _ = actions.run_purge(cfg, args.vault_id, confirm=args.confirm)
    print(text)
    _audit(cfg, "aitool_purge", {"vault_id": args.vault_id}, ok, text)
    return 0 if ok else 2


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m aptguard.aitools",
                                 description="AI 工具(技能 / MCP)的清点、扫描、隔离与还原")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--home", help="要检查的主目录(默认当前用户的主目录)")
    ap.add_argument("--vault", help="保险库目录(默认 <主目录>/.aptguard/vault)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("inventory"); s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_inventory)
    s = sub.add_parser("scan"); s.add_argument("--all", action="store_true")
    s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_scan)
    s = sub.add_parser("quarantine"); s.add_argument("item"); s.add_argument("--apply", action="store_true")
    s.add_argument("--reason"); s.set_defaults(fn=cmd_quarantine)
    s = sub.add_parser("stop", help="结束某个 MCP 服务/技能仍在运行的进程(默认只预览)")
    s.add_argument("ref", help="清单里的编号,或保险库编号(隔离之后用这个)")
    s.add_argument("--apply", action="store_true"); s.add_argument("--force", action="store_true", help="温和结束无效时才用")
    s.set_defaults(fn=cmd_stop)
    s = sub.add_parser("vault"); s.add_argument("--all", action="store_true")
    s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_vault)
    s = sub.add_parser("restore"); s.add_argument("vault_id", help="保险库编号,或 all")
    s.add_argument("--apply", action="store_true"); s.set_defaults(fn=cmd_restore)
    s = sub.add_parser("checklist"); s.add_argument("item"); s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_checklist)
    s = sub.add_parser("trust"); s.add_argument("item"); s.add_argument("--undo", action="store_true")
    s.set_defaults(fn=cmd_trust)
    s = sub.add_parser("baseline"); s.add_argument("what", choices=["save", "diff"]); s.set_defaults(fn=cmd_baseline)
    s = sub.add_parser("purge"); s.add_argument("vault_id"); s.add_argument("--confirm", action="store_true")
    s.set_defaults(fn=cmd_purge)
    args = ap.parse_args(argv)
    return args.fn(args, _cfg(args))


if __name__ == "__main__":
    sys.exit(main())

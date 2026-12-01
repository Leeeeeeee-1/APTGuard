#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Measure the skill/MCP static-scan rules against labelled corpora.

    python scripts/eval_aitool_rules.py --malicious DIR [--malicious DIR ...] --benign DIR [...]
                                        [--verbose] [--json out.json]

Every corpus file is treated as UNTRUSTED TEXT: it is read and matched against the rules,
never executed, never imported, never followed. Corpora are not part of the repository; point
this script at a checkout you downloaded.

Reported honestly, per group, never blended:
  detection rate   share of malicious samples whose verdict is suspicious or likely-malicious
  false-positive   share of benign samples whose verdict is suspicious or likely-malicious
  needs-a-look     share of benign samples with any hit at all ("review" counts as noise too)
and, for tuning, which rules cause the benign hits and what they matched.
"""
import argparse
import collections
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from aptguard.aitools import scan  # noqa: E402

FLAGGED = ("suspicious", "likely-malicious")


def files_in(path):
    if os.path.isfile(path):
        return [path]
    return sorted(glob.glob(os.path.join(path, "**", "*.md"), recursive=True))


def scan_file(path):
    try:
        with open(path, "rb") as fh:
            raw = fh.read(scan.MAX_FILE_BYTES)
    except OSError:
        return None
    text = raw.decode("utf-8", "replace")
    hits = scan.scan_text(text, os.path.basename(path))
    verdict, score = scan.verdict_for(hits)
    return {"file": path, "verdict": verdict, "score": score, "hits": hits}


def run(paths):
    out = []
    for p in paths:
        for f in files_in(p):
            r = scan_file(f)
            if r:
                out.append(r)
    return out


def summarise(name, results, malicious):
    n = len(results)
    flagged = [r for r in results if r["verdict"] in FLAGGED]
    anyhit = [r for r in results if r["hits"]]
    by_rule_files = collections.Counter(rule for r in results for rule in {h["rule"] for h in r["hits"]})
    print("\n=== %s: %d files ===" % (name, n))
    if malicious:
        print("  detected (suspicious or worse): %d / %d = %.1f%%" % (len(flagged), n, 100.0 * len(flagged) / max(n, 1)))
        print("  any hit at all               : %d / %d = %.1f%%" % (len(anyhit), n, 100.0 * len(anyhit) / max(n, 1)))
    else:
        print("  FALSE POSITIVES (suspicious+): %d / %d = %.2f%%" % (len(flagged), n, 100.0 * len(flagged) / max(n, 1)))
        print("  any hit at all (incl. review): %d / %d = %.2f%%" % (len(anyhit), n, 100.0 * len(anyhit) / max(n, 1)))
    print("  verdicts: %s" % dict(collections.Counter(r["verdict"] for r in results)))
    print("  files hit per rule: %s" % dict(by_rule_files.most_common()))
    return {"files": n, "flagged": len(flagged), "any_hit": len(anyhit),
            "rules": dict(by_rule_files), "verdicts": dict(collections.Counter(r["verdict"] for r in results))}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--malicious", action="append", default=[], help="directory/file of malicious samples")
    ap.add_argument("--benign", action="append", default=[], help="directory/file of benign samples")
    ap.add_argument("--verbose", action="store_true", help="print each flagged benign file and what matched")
    ap.add_argument("--missed", action="store_true", help="print malicious samples that were NOT detected")
    ap.add_argument("--json", help="write the summary here")
    args = ap.parse_args(argv)
    summary = {}
    if args.malicious:
        m = run(args.malicious)
        summary["malicious"] = summarise("malicious", m, True)
        if args.missed:
            for r in m:
                if r["verdict"] not in FLAGGED:
                    print("  MISSED %-60s verdict=%s hits=%s" % (os.path.basename(r["file"]), r["verdict"],
                                                              [h["rule"] for h in r["hits"]]))
    if args.benign:
        b = run(args.benign)
        summary["benign"] = summarise("benign", b, False)
        if args.verbose:
            for r in b:
                if r["verdict"] in FLAGGED or (args.verbose and r["hits"] and r["verdict"] == "review"):
                    print("\n  [%s %d] %s" % (r["verdict"], r["score"], os.path.relpath(r["file"])))
                    for h in r["hits"][:4]:
                        print("      %s %s:%s %s" % (h["rule"], h["file"], h["line"], h["snippet"][:110]))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())

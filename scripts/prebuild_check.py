#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Pre-package gate: nothing gets built unless this passes.

    python scripts/prebuild_check.py              # strict: UI tests must really run
    python scripts/prebuild_check.py --skip-ui    # explicit opt-out, loudly reported

Steps (all must PASS; exit code 0 only then):
  1. required files   web assets, example configs, spec, licence are present
  2. example JSON     config.example.json and iocs.example.json parse
  3. compile          every .py compiles
  4. ECharts bundled  aptguard/web/echarts.min.js matches the pinned SHA-256
                      (otherwise the offline EXE would reach for a CDN)
  5. unit tests       the default suite, with ResourceWarning treated as an error
  6. UI tests         real-browser tests (tests/ui). In strict mode a SKIPPED UI test is a
                      FAILURE: a gate that passes because no browser was found proves
                      nothing. Only the deliberately slow timer test may be skipped.

Environment variables for the UI tests are passed through unchanged
(APTGUARD_CHROME, APTGUARD_UI_NO_SANDBOX, ...; see tests/ui/test_timeline_ui.py).
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import fetch_echarts  # noqa: E402  (holds the pinned version + hash)

REQUIRED_FILES = [
    "main.py", "APTGuard.spec", "LICENSE", "README.md",
    "config.example.json", "iocs.example.json", "requirements.txt",
    os.path.join("aptguard", "web", "index.html"),
    os.path.join("aptguard", "web", "app.js"),
    os.path.join("aptguard", "web", "style.css"),
    os.path.join("aptguard", "web", "echarts.min.js"),
    os.path.join("scripts", "smoke_frozen.py"),          # build.bat runs it on the built EXE
]
UI_MODULES = ["tests.ui.test_timeline_ui", "tests.ui.test_tabs_ui", "tests.ui.test_aitools_ui", "tests.ui.test_wincheck_ui"]
# The only skip a strict run tolerates: the test that waits for the real 15 s timer.
ALLOWED_SKIP_MARKERS = ("APTGUARD_UI_SLOW",)

PASS, FAIL, SKIP = "PASS", "FAIL", "SKIPPED"


# ----------------------------------------------------------------- pure helpers
def find_disallowed_skips(output):
    """Reasons of skipped tests in `unittest -v` output that a strict run must not accept."""
    bad = []
    for m in re.finditer(r"skipped '([^']*)'", output):
        reason = m.group(1)
        if not any(tok in reason for tok in ALLOWED_SKIP_MARKERS):
            bad.append(reason)
    return bad


def tests_ran(output):
    m = re.search(r"^Ran (\d+) tests? in", output, re.M)
    return int(m.group(1)) if m else 0


def tail(text, n=25):
    lines = (text or "").strip().splitlines()
    return "\n".join(lines[-n:])


def run(cmd, timeout):
    t0 = time.time()
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or ""), time.time() - t0


# ------------------------------------------------------------------------ steps
def step_files():
    missing = [f for f in REQUIRED_FILES if not os.path.isfile(os.path.join(ROOT, f))]
    if missing:
        hint = ""
        if os.path.join("aptguard", "web", "echarts.min.js") in missing:
            hint = "\n  fix: python scripts/fetch_echarts.py"
        return FAIL, "missing: %s%s" % (", ".join(missing), hint)
    return PASS, "%d required files present" % len(REQUIRED_FILES)


def step_json():
    bad = []
    for f in ("config.example.json", "iocs.example.json"):
        try:
            with open(os.path.join(ROOT, f), encoding="utf-8") as fh:
                json.load(fh)
        except Exception as e:
            bad.append("%s: %s" % (f, e))
    return (FAIL, "; ".join(bad)) if bad else (PASS, "example configs are valid JSON")


def step_compile():
    errors, n = [], 0
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "dist", "build", "__pycache__",
                                                "node_modules", "quarantine")]
        for fn in files:
            if fn.endswith(".py"):
                n += 1
                path = os.path.join(base, fn)
                try:
                    # compile() in memory: checks syntax, writes no .pyc and no files at all
                    with open(path, "rb") as fh:
                        compile(fh.read(), path, "exec")
                except SyntaxError as e:
                    errors.append("%s:%s %s" % (os.path.relpath(path, ROOT), e.lineno, e.msg))
    return (FAIL, "; ".join(errors[:5])) if errors else (PASS, "%d python files compile" % n)


def step_echarts():
    path = os.path.join(ROOT, "aptguard", "web", "echarts.min.js")
    if not os.path.isfile(path):
        return FAIL, "echarts.min.js missing\n  fix: python scripts/fetch_echarts.py"
    got = fetch_echarts.sha256_file(path)
    if got != fetch_echarts.ECHARTS_SHA256:
        return FAIL, ("echarts.min.js does not match the pinned ECharts %s (sha256 %s...)\n"
                      "  fix: python scripts/fetch_echarts.py --force"
                      % (fetch_echarts.ECHARTS_VERSION, got[:12]))
    return PASS, "ECharts %s bundled, sha256 verified" % fetch_echarts.ECHARTS_VERSION


def step_unit():
    code, out, dt = run([sys.executable, "-W", "error::ResourceWarning", "-m", "unittest",
                         "discover", "-s", "tests"], timeout=600)
    n = tests_ran(out)
    if code != 0 or n == 0:
        return FAIL, "unit tests failed (ran %d)\n%s" % (n, tail(out))
    return PASS, "%d unit tests passed in %.1fs" % (n, dt)


def step_ui(strict):
    code, out, dt = run([sys.executable, "-m", "unittest", "-v"] + UI_MODULES, timeout=1500)
    n = tests_ran(out)
    if code != 0:
        return FAIL, "UI tests failed (ran %d)\n%s" % (n, tail(out, 40))
    if strict:
        bad = find_disallowed_skips(out)
        if bad:
            return FAIL, ("UI tests were SKIPPED, so they proved nothing: %s\n"
                          "  fix the cause (browser / websockets / ECharts), or pass --skip-ui "
                          "to build without them on purpose" % "; ".join(sorted(set(bad))))
        if n < 50:
            return FAIL, "only %d UI tests ran, expected the full set (50+)" % n
    return PASS, "%d UI tests passed in %.1fs" % (n, dt)


# ------------------------------------------------------------------------- main
def main(argv=None):
    ap = argparse.ArgumentParser(description="Pre-package checks for APTGuard.")
    ap.add_argument("--skip-ui", action="store_true",
                    help="do not run the real-browser UI tests (reported loudly)")
    args = ap.parse_args(argv)

    steps = [("required files", step_files), ("example JSON", step_json),
             ("compile", step_compile), ("ECharts bundled", step_echarts),
             ("unit tests", step_unit)]
    if args.skip_ui:
        steps.append(("UI tests", lambda: (SKIP, "skipped on request (--skip-ui)")))
    else:
        steps.append(("UI tests", lambda: step_ui(strict=True)))

    results = []
    print("APTGuard pre-build checks\n" + "=" * 25)
    for name, fn in steps:
        sys.stdout.write("  %-16s " % name)
        sys.stdout.flush()
        try:
            status, detail = fn()
        except subprocess.TimeoutExpired:
            status, detail = FAIL, "timed out"
        except Exception as e:  # a crashing check must fail the gate, never pass it
            status, detail = FAIL, "check crashed: %s" % e
        results.append((name, status, detail))
        print("%-8s %s" % (status, detail.splitlines()[0]))
        for extra in detail.splitlines()[1:]:
            print("      " + extra)

    failed = [r for r in results if r[1] == FAIL]
    skipped = [r for r in results if r[1] == SKIP]
    print("-" * 25)
    if failed:
        print("RESULT: FAILED (%s). Do not package." % ", ".join(r[0] for r in failed))
        return 1
    if skipped:
        print("RESULT: PASSED WITH SKIPS (%s) -- this build was NOT checked by those steps."
              % ", ".join(r[0] for r in skipped))
        return 0
    print("RESULT: ALL CHECKS PASSED. Safe to package.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

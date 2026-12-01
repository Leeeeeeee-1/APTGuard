#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Download the pinned ECharts build into aptguard/web/ so the packaged EXE works offline.

Why this exists: the web UI loads ./echarts.min.js and only falls back to a CDN when the
file is missing. An EXE built without the file would break the charts on an offline
machine. The version is pinned and the SHA-256 is checked before anything is written, so
a changed or tampered download is refused instead of being shipped.

    python scripts/fetch_echarts.py            # fetch if missing
    python scripts/fetch_echarts.py --force    # re-download and overwrite

ECharts is Apache-2.0 licensed (the licence header stays inside the file).
The hash below was taken from the first download of this version (trust on first use);
compare it with another source if you need stronger assurance, then update it together
with ECHARTS_VERSION when you upgrade.
"""
import argparse
import hashlib
import os
import sys
import tempfile
import urllib.request

ECHARTS_VERSION = "5.5.1"
ECHARTS_URL = ("https://cdn.jsdelivr.net/npm/echarts@%s/dist/echarts.min.js" % ECHARTS_VERSION)
ECHARTS_SHA256 = "e84270bd0cd5bdf60fefc26d00c2a391cb2e81f4d26a7a9ee16185a54773a3cf"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEST = os.path.join(ROOT, "aptguard", "web", "echarts.min.js")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def is_pinned(path):
    """True when `path` exists and matches the pinned SHA-256."""
    return os.path.isfile(path) and sha256_file(path) == ECHARTS_SHA256


def fetch(dest=DEST, url=ECHARTS_URL, expected=ECHARTS_SHA256, timeout=60):
    """Download to a temp file, verify the hash, then move into place. Raises on mismatch."""
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="echarts_", suffix=".part", dir=os.path.dirname(dest))
    os.close(fd)
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp, open(tmp, "wb") as out:
            while True:
                chunk = resp.read(1024 * 256)
                if not chunk:
                    break
                out.write(chunk)
        got = sha256_file(tmp)
        if got != expected:
            raise RuntimeError("SHA-256 mismatch for %s\n  expected %s\n  got      %s\n"
                               "Refusing to install it." % (url, expected, got))
        os.replace(tmp, dest)
        try:
            os.chmod(dest, 0o644)   # mkstemp creates 0600; match the other web assets
        except OSError:
            pass
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    return dest


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--force", action="store_true", help="re-download even if present")
    args = ap.parse_args(argv)
    if is_pinned(DEST) and not args.force:
        print("[fetch_echarts] already present and matches the pinned hash: %s" % DEST)
        return 0
    if os.path.exists(DEST) and not args.force:
        print("[fetch_echarts] %s exists but does NOT match the pinned hash.\n"
              "  Re-run with --force to replace it." % DEST, file=sys.stderr)
        return 1
    print("[fetch_echarts] downloading ECharts %s ..." % ECHARTS_VERSION)
    try:
        fetch()
    except Exception as e:
        print("[fetch_echarts] failed: %s" % e, file=sys.stderr)
        return 1
    print("[fetch_echarts] installed %s (sha256 verified)" % DEST)
    return 0


if __name__ == "__main__":
    sys.exit(main())

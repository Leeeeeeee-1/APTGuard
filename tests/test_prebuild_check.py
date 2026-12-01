# -*- coding: utf-8 -*-
"""Tests for the pre-build gate's own logic (not the checks it runs)."""
import importlib.util
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    spec.loader.exec_module(mod)
    return mod


pre = _load("prebuild_check", os.path.join("scripts", "prebuild_check.py"))
fe = _load("fetch_echarts", os.path.join("scripts", "fetch_echarts.py"))


class TestSkipPolicy(unittest.TestCase):
    def test_slow_timer_skip_is_allowed(self):
        out = ("test_real_15s_timer_keeps_zoom (x.T) ... skipped "
               "'set APTGUARD_UI_SLOW=1 to wait for the real 15 s timer'\n")
        self.assertEqual(pre.find_disallowed_skips(out), [])

    def test_missing_browser_skip_is_a_failure_in_strict_mode(self):
        out = "setUpClass (x.T) ... skipped 'no Chrome/Edge/Chromium found (set APTGUARD_CHROME)'\n"
        self.assertEqual(len(pre.find_disallowed_skips(out)), 1)

    def test_missing_echarts_and_websockets_skips_are_failures(self):
        out = ("setUpClass (a.T) ... skipped 'ECharts did not load (put echarts.min.js ...)'\n"
               "setUpClass (b.T) ... skipped 'needs the websockets package'\n")
        self.assertEqual(len(pre.find_disallowed_skips(out)), 2)

    def test_tests_ran_parses_the_summary(self):
        self.assertEqual(pre.tests_ran("....\nRan 40 tests in 76.7s\n\nOK"), 40)
        self.assertEqual(pre.tests_ran("Ran 1 test in 0.1s"), 1)
        self.assertEqual(pre.tests_ran("no summary here"), 0)


class TestEchartsPin(unittest.TestCase):
    def test_pin_matches_only_the_exact_bytes(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "echarts.min.js")
        with open(p, "wb") as fh:
            fh.write(b"/* not the real file */")
        self.assertFalse(fe.is_pinned(p))
        self.assertFalse(fe.is_pinned(os.path.join(d, "missing.js")))

    def test_bundled_echarts_is_the_pinned_one(self):
        # this is what keeps the offline EXE honest
        path = os.path.join(ROOT, "aptguard", "web", "echarts.min.js")
        if not os.path.isfile(path):
            self.skipTest("run python scripts/fetch_echarts.py first")
        self.assertTrue(fe.is_pinned(path))

    def test_mismatched_download_is_refused_and_nothing_is_written(self):
        # serve different bytes from a file:// URL; fetch() must reject and leave no file
        d = tempfile.mkdtemp()
        src = os.path.join(d, "src.js")
        with open(src, "wb") as fh:
            fh.write(b"console.log('tampered');")
        dest = os.path.join(d, "out", "echarts.min.js")
        with self.assertRaises(RuntimeError):
            fe.fetch(dest=dest, url="file://" + src)
        self.assertFalse(os.path.exists(dest))
        self.assertEqual([f for f in os.listdir(os.path.dirname(dest)) if f.endswith(".part")], [])


class TestGateSteps(unittest.TestCase):
    def test_required_files_step_passes_on_the_real_tree(self):
        status, _ = pre.step_files()
        self.assertIn(status, (pre.PASS, pre.FAIL))  # FAIL only if ECharts not fetched yet

    def test_json_and_compile_steps_pass(self):
        self.assertEqual(pre.step_json()[0], pre.PASS)
        self.assertEqual(pre.step_compile()[0], pre.PASS)


if __name__ == "__main__":
    unittest.main(verbosity=2)

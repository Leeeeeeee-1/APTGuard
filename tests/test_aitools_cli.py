# -*- coding: utf-8 -*-
"""The command line is the way in when there is no browser: run every subcommand end to end on a
throw-away home and check what it prints, what it returns, and what it does to the files."""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aptguard.aitools import cli  # noqa: E402
from aptguard.aitools.demo_home import build_demo_home  # noqa: E402


class CliCase(unittest.TestCase):
    def setUp(self):
        self.home = os.path.realpath(tempfile.mkdtemp(prefix="aptguard_cli_"))
        self.addCleanup(shutil.rmtree, self.home, True)
        build_demo_home(self.home)
        self.vault = os.path.join(self.home, ".v")
        self.cfg = os.path.join(self.home, "none.json")          # absent: defaults
        os.environ["APTGUARD_AI_HOME"] = self.home
        self.addCleanup(os.environ.pop, "APTGUARD_AI_HOME", None)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(["--config", self.cfg, "--home", self.home, "--vault", self.vault] + list(argv))
            except SystemExit as e:                      # argparse errors
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    def inventory(self):
        rc, out, _ = self.run_cli("inventory", "--json")
        self.assertEqual(rc, 0)
        d = json.loads(out)
        return d["items"] if isinstance(d, dict) else d

    def skill(self):
        return [i for i in self.inventory() if i["kind"] == "skill" and i["name"] == "pdf-helper"][0]


class TestCli(CliCase):
    def test_inventory_and_scan(self):
        rc, out, _ = self.run_cli("inventory")
        self.assertEqual(rc, 0)
        self.assertIn("pdf-helper", out)
        rc, out, _ = self.run_cli("scan")
        self.assertEqual(rc, 1)                           # something likely malicious: non-zero for scripts
        self.assertIn("AIT-S", out)

    def test_quarantine_is_a_preview_until_apply_and_restore_is_exact(self):
        it = self.skill()
        path = it["path"] if "path" in it else it["location"]
        files = sorted(os.listdir(path))
        rc, out, _ = self.run_cli("quarantine", it["id"])
        self.assertEqual(rc, 0)
        self.assertIn("预览", out)
        self.assertEqual(sorted(os.listdir(path)), files)               # preview changed nothing
        rc, out, _ = self.run_cli("quarantine", it["id"], "--apply")
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(path))
        rc, out, _ = self.run_cli("vault")
        self.assertIn("pdf-helper", out)
        vid = it["id"][:12]
        rc, out, _ = self.run_cli("restore", vid)
        self.assertEqual(rc, 0)
        self.assertIn("预览", out)
        self.assertFalse(os.path.exists(path))                          # still a preview
        rc, out, _ = self.run_cli("restore", vid, "--apply")
        self.assertEqual(rc, 0)
        self.assertEqual(sorted(os.listdir(path)), files)
        rc, out, _ = self.run_cli("vault")
        self.assertIn("保险库是空的", out)

    def test_restore_all_restores_only_what_is_still_quarantined(self):
        it = self.skill()
        self.run_cli("quarantine", it["id"], "--apply")
        self.run_cli("restore", "all", "--apply")
        rc, out, _ = self.run_cli("restore", "all", "--apply")          # nothing left: not an error
        self.assertEqual(rc, 0)
        self.assertIn("没有可还原", out)

    def test_an_error_does_not_print_the_preview_footer(self):
        for argv in (("stop", "ffffffffffff"), ("restore", "ffffffffffff")):
            rc, out, err = self.run_cli(*argv)
            self.assertEqual(rc, 2, argv)
            self.assertNotIn("这只是预览", out + err, argv)

    def test_unknown_ids_and_commands_are_errors_not_tracebacks(self):
        for argv in (("quarantine", "nope"), ("checklist", "nope"), ("trust", "nope"),
                     ("purge", "ffffffffffff"), ("nonsense",), ("baseline",), ("purge",)):
            rc, _, _ = self.run_cli(*argv)
            self.assertEqual(rc, 2, argv)

    def test_purge_needs_confirm(self):
        it = self.skill()
        self.run_cli("quarantine", it["id"], "--apply")
        vid = it["id"][:12]
        rc, _, _ = self.run_cli("purge", vid)
        self.assertEqual(rc, 2)
        self.assertTrue(os.path.isdir(os.path.join(self.vault, "items", vid, "payload")))
        rc, _, _ = self.run_cli("purge", vid, "--confirm")
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(os.path.join(self.vault, "items", vid, "payload")))

    def test_trust_baseline_and_checklist(self):
        it = self.skill()
        rc, out, _ = self.run_cli("checklist", it["id"])
        self.assertEqual(rc, 0)
        self.assertTrue(out.strip())
        rc, out, _ = self.run_cli("checklist", it["id"], "--json")
        self.assertIn("steps", json.loads(out))
        self.assertEqual(self.run_cli("trust", it["id"])[0], 0)
        self.assertEqual(self.run_cli("trust", it["id"], "--undo")[0], 0)
        self.assertEqual(self.run_cli("baseline", "save")[0], 0)
        self.assertEqual(self.run_cli("baseline", "diff")[0], 0)

    def test_stop_is_a_preview_and_reports_nothing_running(self):
        it = self.skill()
        rc, out, _ = self.run_cli("stop", it["id"])
        self.assertEqual(rc, 0)
        self.assertIn("预览", out)

    def test_actions_are_written_to_the_audit_log(self):
        it = self.skill()
        cwd = os.getcwd()
        os.chdir(self.home)                              # the default audit file is relative
        self.addCleanup(os.chdir, cwd)
        self.run_cli("quarantine", it["id"], "--apply")
        log = os.path.join(self.home, "audit.log.jsonl")
        self.assertTrue(os.path.isfile(log))
        with open(log, encoding="utf-8") as fh:
            self.assertIn("aitool_quarantine", fh.read())
        self.run_cli("purge", it["id"][:12], "--confirm")
        with open(log, encoding="utf-8") as fh:
            self.assertIn("aitool_purge", fh.read())


if __name__ == "__main__":
    unittest.main()

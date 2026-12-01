# -*- coding: utf-8 -*-
"""config.py and main.py: refuse a half-read config, wrong types, start folder, command line."""
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import main as main_mod  # noqa: E402
from aptguard import config as C  # noqa: E402


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="apt_cfg_")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name, text, mode="w", **kw):
        p = os.path.join(self.tmp, name)
        with open(p, mode, **kw) as f:
            f.write(text)
        return p

    def load(self, text, **kw):
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            cfg = C.load_config(self.write("c.json", text, encoding="utf-8"), **kw)
        return cfg, err.getvalue()


class TestLoadConfig(Tmp):
    def test_a_bom_from_notepad_is_accepted(self):
        p = self.write("b.json", b"\xef\xbb\xbf" + b'{"server": {"port": 6000}}', mode="wb")
        self.assertEqual(C.load_config(p, strict=True)["server"]["port"], 6000)

    def test_strict_refuses_a_broken_file_instead_of_using_defaults(self):
        with self.assertRaises(C.ConfigError):
            self.load('{"execute": {"allow_disposition": false,', strict=True)
        with self.assertRaises(C.ConfigError):
            self.load("[1]", strict=True)

    def test_not_strict_still_warns_and_uses_defaults(self):
        cfg, err = self.load("{oops")
        self.assertEqual(cfg["server"]["port"], 5000)
        self.assertIn("failed to parse", err)

    def test_wrong_types_fall_back_per_value_and_warn(self):
        cfg, err = self.load(json.dumps({
            "server": {"port": "5000", "access_token": 12345, "open_browser": 1},
            "capture": {"max_flows": 1.5}, "execute": None, "intel": {"online_lookup": "yes"},
            "analysis": {"heartbeat_cv_max": 1}}))
        self.assertEqual(cfg["server"]["port"], 5000)
        self.assertEqual(cfg["server"]["access_token"], "")
        self.assertIs(cfg["server"]["open_browser"], True)
        self.assertEqual(cfg["capture"]["max_flows"], 20000)
        self.assertEqual(cfg["execute"], C.DEFAULTS["execute"])
        self.assertIs(cfg["intel"]["online_lookup"], False)
        self.assertEqual(cfg["analysis"]["heartbeat_cv_max"], 1)         # int is fine for a float
        for name in ("server.port", "server.access_token", "capture.max_flows", "execute", "online_lookup"):
            self.assertIn(name, err)

    def test_a_bool_is_not_a_number(self):
        cfg, _ = self.load('{"server": {"port": true}, "capture": {"max_flows": false}}')
        self.assertEqual((cfg["server"]["port"], cfg["capture"]["max_flows"]), (5000, 20000))

    def test_out_of_range_values_fall_back(self):
        cfg, err = self.load('{"server": {"port": 99999}, "capture": {"duration": -5}}')
        self.assertEqual((cfg["server"]["port"], cfg["capture"]["duration"]), (5000, 0))
        self.assertIn("out of range", err)

    def test_an_unknown_setting_is_reported_as_a_likely_typo(self):
        cfg, err = self.load('{"server": {"acess_token": "x"}, "bogus": 1}')
        self.assertIn("server.acess_token", err)
        self.assertEqual(cfg["server"]["access_token"], "")

    def test_underscore_keys_are_comments_and_free_form_values_are_kept(self):
        cfg, err = self.load('{"_note": "hi", "capture": {"iface": "Ethernet 2"}, "aitools": {"home": "C:/x"}}')
        self.assertEqual(err, "")
        self.assertEqual((cfg["capture"]["iface"], cfg["aitools"]["home"]), ("Ethernet 2", "C:/x"))

    def test_a_good_config_is_silent(self):
        _, err = self.load(json.dumps(C.DEFAULTS))
        self.assertEqual(err, "")

    def test_ioc_file_with_bom_and_plain_lists(self):
        p = self.write("i.json", b"\xef\xbb\xbf" + json.dumps(
            {"ip": ["1.2.3.4"], "domain": ["EVIL.com"], "hash": {"AB": {"note": 1}}}).encode(), mode="wb")
        s = C.load_iocs(p)
        self.assertIn("1.2.3.4", s["ip"])
        self.assertIn("evil.com", s["domain"])
        self.assertIn("ab", s["hash"])


class TestStartFolder(Tmp):
    def test_output_folders_are_anchored_next_to_the_config(self):
        cfg = C.load_config(None)
        C.anchor_paths(cfg, self.tmp)
        for sec, key in (("paths", "reports"), ("paths", "uploads"), ("paths", "quarantine"),
                         ("audit", "path")):
            self.assertEqual(os.path.dirname(cfg[sec][key]), self.tmp, (sec, key))

    def test_absolute_home_relative_and_empty_values_are_left_alone(self):
        cfg = C.load_config(None)
        cfg["paths"]["reports"] = os.path.join(self.tmp, "r")
        cfg["aitools"]["vault"] = "~/vault"
        cfg["ai"]["atr_rules_dir"] = None
        C.anchor_paths(cfg, "/elsewhere")
        self.assertEqual(cfg["paths"]["reports"], os.path.join(self.tmp, "r"))
        self.assertEqual(cfg["aitools"]["vault"], "~/vault")
        self.assertIsNone(cfg["ai"]["atr_rules_dir"])

    def test_find_file_prefers_the_current_folder_then_the_program_folder(self):
        base = os.path.join(self.tmp, "app")
        os.makedirs(base)
        with open(os.path.join(base, "only_there.json"), "w") as f:
            f.write("{}")
        with open(os.path.join(self.tmp, "here.json"), "w") as f:
            f.write("{}")
        old = os.getcwd()
        os.chdir(self.tmp)
        try:
            self.assertEqual(C.find_file("here.json", base), "here.json")
            self.assertEqual(C.find_file("only_there.json", base), os.path.join(base, "only_there.json"))
            self.assertEqual(C.find_file("nowhere.json", base), "nowhere.json")
            self.assertEqual(C.find_file("/abs/x.json", base), "/abs/x.json")
        finally:
            os.chdir(old)


class TestMain(Tmp):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            rc = main_mod.main(["--no-browser"] + list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_a_config_that_exists_but_is_broken_stops_the_program(self):
        p = self.write("bad.json", '{"execute": {"allow_disposition": false,')
        rc, _, err = self.run_main("--config", p, "--collect-only")
        self.assertEqual(rc, 2)
        self.assertIn("cannot read config", err)

    def test_a_named_config_that_is_missing_is_an_error_the_default_name_is_not(self):
        rc, _, err = self.run_main("--config", os.path.join(self.tmp, "nope.json"), "--collect-only")
        self.assertEqual(rc, 2)
        self.assertIn("not found", err)

    def test_cleanup_works_even_with_a_broken_config(self):
        p = self.write("bad.json", "{")
        rc, out, _ = self.run_main("--config", p, "--cleanup")
        self.assertEqual(rc, 0)

    def test_bad_argument_combinations(self):
        cfg = self.write("c.json", "{}")
        for argv, needle in ((["--demo", "--pcap", cfg], "cannot be used together"),
                             (["--pcap", os.path.join(self.tmp, "no.pcap")], "pcap file not found"),
                             (["--port", "70000"], "--port"), (["--port", "-1"], "--port"),
                             (["--duration", "-3"], "--duration")):
            rc, _, err = self.run_main("--config", cfg, *argv)
            self.assertEqual(rc, 2, argv)
            self.assertIn(needle, err)

    def test_an_unreadable_pcap_is_an_error_message_not_a_traceback(self):
        cfg = self.write("c.json", "{}")
        bad = self.write("bad.pcap", "this is not a capture")
        rc, _, err = self.run_main("--config", cfg, "--pcap", bad, "--report-html",
                                   os.path.join(self.tmp, "r.html"), "--report-json", os.path.join(self.tmp, "r.json"))
        self.assertEqual(rc, 2)
        self.assertIn("cannot read pcap", err)

    def test_import_of_a_missing_feed_is_an_error_message(self):
        cfg = self.write("c.json", json.dumps({"paths": {"reports": self.tmp}}))
        rc, _, err = self.run_main("--config", cfg, "--iocs", os.path.join(self.tmp, "i.json"),
                                   "--import-intel", os.path.join(self.tmp, "nofeed.txt"))
        self.assertEqual(rc, 2)
        self.assertIn("cannot read feed", err)

    def test_main_anchors_output_folders_to_the_config_folder_not_the_start_folder(self):
        cfg = self.write("c.json", json.dumps({"aitools": {"enabled": False}, "ai": {"scan_sessions": False}}))
        seen = {}

        class Stop(Exception):
            pass

        def spy(cfg_, *a, **k):
            seen.update(cfg_["paths"])
            seen["audit"] = cfg_["audit"]["path"]
            raise Stop()
        other = tempfile.mkdtemp(prefix="apt_cwd_")
        self.addCleanup(shutil.rmtree, other, True)
        old = os.getcwd()
        os.chdir(other)
        try:
            with mock.patch.object(main_mod, "_oneshot_report", side_effect=spy), \
                    mock.patch("aptguard.collectors.collect_forensics", return_value={"available": False}):
                with self.assertRaises(Stop):
                    self.run_main("--config", cfg, "--iocs", os.path.join(self.tmp, "i.json"), "--collect-only")
        finally:
            os.chdir(old)
        for k in ("reports", "uploads", "quarantine", "audit"):
            self.assertEqual(os.path.dirname(os.path.realpath(seen[k])), os.path.realpath(self.tmp), k)

    def test_the_page_address_for_each_kind_of_bind(self):
        d = main_mod.display_url
        self.assertEqual(d("127.0.0.1", 5000), "http://127.0.0.1:5000/")
        self.assertEqual(d("0.0.0.0", 5000), "http://127.0.0.1:5000/")
        self.assertEqual(d("::", 5000), "http://127.0.0.1:5000/")
        self.assertEqual(d("::1", 5000), "http://[::1]:5000/")
        self.assertEqual(d("10.0.0.5", 80), "http://10.0.0.5:80/")
        self.assertEqual(d("localhost", 5000), "http://localhost:5000/")

    def test_ctrl_c_during_an_incident_capture_still_writes_the_report(self):
        cfg = self.write("c.json", json.dumps({"aitools": {"enabled": False}, "ai": {"scan_sessions": False}}))
        h, j = os.path.join(self.tmp, "r.html"), os.path.join(self.tmp, "r.json")
        stopped = []
        with mock.patch("aptguard.capture.Capture.start_live", return_value=True), \
                mock.patch("aptguard.capture.Capture.stop_live", side_effect=lambda: stopped.append(1)), \
                mock.patch.object(main_mod, "_countdown", side_effect=KeyboardInterrupt), \
                mock.patch("aptguard.collectors.collect_forensics", return_value={"available": False}):
            rc, out, _ = self.run_main("--config", cfg, "--iocs", os.path.join(self.tmp, "i.json"), "--incident",
                                       "--report-html", h, "--report-json", j)
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isfile(j))
        self.assertTrue(stopped)

    def test_the_firewall_cleanup_finds_rules_in_any_language_and_reports_failures(self):
        listing = ("规则名称：                            APTGuard_block_out_203.0.113.9\n"
                   "Rule Name:                            APTGuard_block_in_203.0.113.9\n"
                   "Rule Name:                            Other\n"
                   "Rule Name:                            APTGuard_block_out_2001:db8::1\n")
        calls = []

        def fake_run(cmd, **kw):
            calls.append(cmd)
            r = mock.Mock()
            r.stdout, r.returncode = (listing, 0) if "show" in cmd else ("", 0 if "2001" not in cmd[-1] else 1)
            return r
        with mock.patch.object(sys, "platform", "win32"), mock.patch("subprocess.run", side_effect=fake_run):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
                rc = main_mod._cleanup()
        deleted = [c[-1] for c in calls if "delete" in c]
        self.assertEqual(sorted(deleted), ["name=APTGuard_block_in_203.0.113.9",
                                           "name=APTGuard_block_out_2001:db8::1",
                                           "name=APTGuard_block_out_203.0.113.9"])
        self.assertEqual(rc, 1)
        self.assertIn("removed 2", out.getvalue())
        self.assertIn("1 rule(s) could not be removed", err.getvalue())


if __name__ == "__main__":
    unittest.main()

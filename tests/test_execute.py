# -*- coding: utf-8 -*-
"""Disposition actions in execute.py that can be tested without Windows.

The commands are replaced by a recorder, so nothing real is run. The hosts file and the
quarantine folder are in a temporary directory.
"""
import glob
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aptguard.config import load_config  # noqa: E402
from aptguard.execute import Executor  # noqa: E402


class NullAudit(object):
    def record(self, rec):
        pass


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aptguard_x_")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.ex = Executor(load_config(None), NullAudit())
        self.ex.quarantine_dir = os.path.join(self.tmp, "q")
        self.calls = []
        self.ex._exec = lambda args, timeout=30: (self.calls.append(args) or (0, "ok", ""))

    def run_action(self, name, params):
        return self.ex.run(name, params, confirm=True)


class TestQuarantineFolderIsConfigured(Base):
    def test_default_is_in_the_config_defaults(self):
        self.assertEqual(load_config(None)["paths"]["quarantine"], "quarantine")

    def test_configured_absolute_path_is_used_for_files_and_registry_exports(self):
        cfg = load_config(None)
        target = os.path.join(self.tmp, "my-evidence")
        cfg["paths"]["quarantine"] = target
        ex = Executor(cfg, NullAudit())
        self.assertEqual(ex.quarantine_dir, target)
        calls = []

        def fake(args, timeout=30):
            calls.append(args)
            if args[:2] == ["reg", "export"]:
                with open(args[3], "w") as fh:
                    fh.write("x")
            return (0, "ok", "")
        ex._exec = fake
        r = ex.run("delete_reg_value", {"hive": "HKCU", "path": "Software\\Run", "name": "u"}, confirm=True)
        self.assertTrue(r["evidence"]["reg_export"].startswith(target + os.sep))
        f = os.path.join(self.tmp, "f.bin")
        with open(f, "w") as fh:
            fh.write("data")
        r = ex.run("quarantine_file", {"path": f}, confirm=True)
        self.assertTrue(r["evidence"]["quarantine_path"].startswith(target + os.sep))

    def test_partial_user_config_keeps_the_default(self):
        import json as _json
        p = os.path.join(self.tmp, "c.json")
        with open(p, "w") as fh:
            _json.dump({"paths": {"reports": "r"}}, fh)
        cfg = load_config(p)
        self.assertEqual(cfg["paths"]["quarantine"], "quarantine")
        self.assertEqual(cfg["paths"]["reports"], "r")


@unittest.skipIf(os.name == "nt", "POSIX permission bits")
class TestQuarantineFolderIsPrivate(Base):
    def mode(self, p):
        return os.stat(p).st_mode & 0o777

    def mk(self, name, data="x", mode=0o755):
        p = os.path.join(self.tmp, name)
        with open(p, "w") as fh:
            fh.write(data)
        os.chmod(p, mode)
        return p

    def test_new_folder_is_owner_only(self):
        self.run_action("quarantine_file", {"path": self.mk("a.bin")})
        self.assertEqual(self.mode(self.ex.quarantine_dir), 0o700)

    def test_files_are_owner_only_and_not_executable(self):
        r = self.run_action("quarantine_file", {"path": self.mk("a.bin", mode=0o755)})
        self.assertEqual(self.mode(r["evidence"]["quarantine_path"]), 0o600)
        self.assertEqual(self.mode(r["evidence"]["quarantine_path"] + ".json"), 0o600)

    def test_startup_item_is_private_and_a_second_one_with_the_same_name_is_kept(self):
        os.makedirs(os.path.join(self.tmp, "one"))
        os.makedirs(os.path.join(self.tmp, "two"))
        a = self.mk("one/x.lnk", "A")
        b = self.mk("two/x.lnk", "B")
        self.assertTrue(self.run_action("remove_startup_item", {"path": a})["ok"])
        self.assertTrue(self.run_action("remove_startup_item", {"path": b})["ok"])
        got = sorted(f for f in os.listdir(self.ex.quarantine_dir) if f.startswith("startup_"))
        self.assertEqual(len(got), 2)
        for f in got:
            self.assertEqual(self.mode(os.path.join(self.ex.quarantine_dir, f)), 0o600)

    def test_registry_export_is_private(self):
        def fake(args, timeout=30):
            if args[:2] == ["reg", "export"]:
                with open(args[3], "w") as fh:
                    fh.write("x")
                os.chmod(args[3], 0o644)
            return (0, "ok", "")
        self.ex._exec = fake
        r = self.run_action("delete_reg_value", {"hive": "HKCU", "path": "Software\\Run", "name": "u"})
        self.assertEqual(self.mode(r["evidence"]["reg_export"]), 0o600)

    def test_an_existing_folder_the_user_chose_is_not_chmodded(self):
        os.makedirs(self.ex.quarantine_dir)
        os.chmod(self.ex.quarantine_dir, 0o755)
        self.run_action("quarantine_file", {"path": self.mk("a.bin")})
        self.assertEqual(self.mode(self.ex.quarantine_dir), 0o755)


class TestKillProcessTree(Base):
    def test_system_pids_refused(self):
        for pid in (0, 1, 4):
            r = self.run_action("kill_process_tree", {"pid": pid})
            self.assertFalse(r["ok"], pid)
        self.assertEqual(self.calls, [])

    def test_this_tool_and_its_parent_refused(self):
        for pid in (os.getpid(), os.getppid()):
            r = self.run_action("kill_process_tree", {"pid": pid})
            self.assertFalse(r["ok"], pid)
            self.assertIn("refused", r["output"])
        self.assertEqual(self.calls, [])

    def test_bool_is_not_a_pid(self):
        self.assertFalse(self.run_action("kill_process_tree", {"pid": True})["ok"])
        self.assertEqual(self.calls, [])

    def test_expect_guard_refuses_a_reused_pid(self):
        from aptguard.aitools import procs
        orig = procs._read_cmd
        procs._read_cmd = lambda pid: "notepad.exe C:\\notes.txt"
        self.addCleanup(setattr, procs, "_read_cmd", orig)
        r = self.run_action("kill_process_tree", {"pid": 99999, "expect": "evil.exe"})
        self.assertFalse(r["ok"])
        self.assertEqual(self.calls, [])
        r = self.run_action("kill_process_tree", {"pid": 99999, "expect": "notepad"})
        self.assertTrue(r["ok"])
        self.assertEqual(self.calls[-1][:3], ["taskkill", "/PID", "99999"])


class TestRegistryEvidence(Base):
    """The original value must be saved before it is deleted; no copy means no delete."""

    def setUp(self):
        super().setUp()
        self.export_ok = True

        def fake(args, timeout=30):
            self.calls.append(args)
            if args[:2] == ["reg", "export"]:
                if not self.export_ok:
                    return (1, "", "access denied")
                with open(args[3], "w") as fh:
                    fh.write("Windows Registry Editor Version 5.00\n")
            return (0, "ok", "")
        self.ex._exec = fake

    def verbs(self):
        return [c[1] for c in self.calls if c[0] == "reg"]

    PARAMS = {"hive": "HKCU", "path": "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "name": "Updater"}

    def test_value_is_exported_before_it_is_deleted(self):
        r = self.run_action("delete_reg_value", self.PARAMS)
        self.assertTrue(r["ok"], r["output"])
        self.assertEqual(self.verbs(), ["export", "delete"])
        saved = r["evidence"]["reg_export"]
        self.assertTrue(os.path.isfile(saved))
        self.assertTrue(saved.startswith(self.ex.quarantine_dir))
        self.assertIn(saved, r["output"])

    def test_no_copy_means_no_delete(self):
        self.export_ok = False
        r = self.run_action("delete_reg_value", self.PARAMS)
        self.assertFalse(r["ok"])
        self.assertEqual(self.verbs(), ["export"])

    def test_export_that_reports_success_but_wrote_nothing_is_not_trusted(self):
        self.ex._exec = lambda args, timeout=30: (self.calls.append(args) or (0, "ok", ""))
        r = self.run_action("delete_reg_value", self.PARAMS)
        self.assertFalse(r["ok"])
        self.assertNotIn("delete", self.verbs())

    def test_ifeo_is_exported_before_it_is_deleted(self):
        r = self.run_action("delete_ifeo", {"image": "notepad.exe"})
        self.assertTrue(r["ok"], r["output"])
        self.assertEqual(self.verbs(), ["export", "delete"])
        self.export_ok = False
        self.calls[:] = []
        self.assertFalse(self.run_action("delete_ifeo", {"image": "notepad.exe"})["ok"])
        self.assertEqual(self.verbs(), ["export"])

    def test_two_deletions_do_not_overwrite_each_others_copy(self):
        a = self.run_action("delete_reg_value", self.PARAMS)["evidence"]["reg_export"]
        b = self.run_action("delete_reg_value", self.PARAMS)["evidence"]["reg_export"]
        self.assertNotEqual(a, b)

    def test_failed_delete_falls_back_to_blanking_and_still_names_the_copy(self):
        def fake(args, timeout=30):
            self.calls.append(args)
            if args[1] == "export":
                with open(args[3], "w") as fh:
                    fh.write("x")
            return (1, "", "denied") if args[1] == "delete" else (0, "ok", "")
        self.ex._exec = fake
        r = self.run_action("delete_reg_value", self.PARAMS)
        self.assertTrue(r["degraded"])
        self.assertTrue(os.path.isfile(r["evidence"]["reg_export"]))

    def test_unknown_hive_refused(self):
        bad = dict(self.PARAMS, hive="HKLM\\..\\x")
        self.assertFalse(self.run_action("delete_reg_value", bad)["ok"])
        self.assertEqual(self.calls, [])


class TestKillActionsCarryWhatWasSeen(unittest.TestCase):
    """Findings must hand the executor the process name, so a reused PID is refused."""

    def run_detect(self, forensics):
        from aptguard import threat
        from aptguard.intel import IntelStore
        cfg = load_config(None)
        intel = IntelStore(cfg, path="/nonexistent", demo=True)
        return threat.detect_system(forensics, intel, cfg)

    def kills(self, findings):
        return [a for f in findings for a in f["actions"] if a["type"] == "kill_process_tree"]

    def test_collector_process_findings_carry_expect(self):
        fs = self.run_detect({"processes": [
            {"pid": 321, "ppid": 4, "name": "svchost.exe", "path": "C:\\Users\\x\\AppData\\svchost.exe",
             "parent": "explorer.exe", "cmdline": "svchost.exe"}]})
        ks = self.kills(fs)
        self.assertTrue(ks)
        for a in ks:
            self.assertEqual(a["params"], {"pid": 321, "expect": "svchost.exe"})

    def test_memscan_and_sysmon_findings_carry_expect(self):
        fs = self.run_detect({
            "memscan": {"processes": [
                {"pid": 9, "name": "evil.exe", "image_base_type": "image",
                 "regions": [{"base": "0x1", "size": 4096, "protect": "RWX",
                              "type": "private", "has_pe": True}], "threads": []}]},
            "sysmon": {"events": [
                {"event_id": 8, "SourceImage": "C:\\a\\inj.exe", "SourceProcessId": "5",
                 "TargetImage": "C:\\b\\notepad.exe", "StartAddress": "0x1",
                 "StartModule": "", "StartFunction": ""}]}})
        got = {a["params"]["pid"]: a["params"].get("expect") for a in self.kills(fs)}
        self.assertEqual(got.get(9), "evil.exe")
        self.assertEqual(got.get(5), "inj.exe")

    def test_every_kill_in_the_demo_data_names_its_process(self):
        from aptguard.demo import build_demo
        from aptguard import threat
        from aptguard.intel import IntelStore
        cfg = load_config(None)
        intel = IntelStore(cfg, path="/nonexistent", demo=True)
        _, _, _, forensics = build_demo(cfg)
        ks = self.kills(threat.detect_system(forensics, intel, cfg))
        self.assertTrue(ks)
        self.assertTrue(all(a["params"].get("expect") for a in ks), ks)


class TestCleanHosts(Base):
    def setUp(self):
        super().setUp()
        etc = os.path.join(self.tmp, "System32", "drivers", "etc")
        os.makedirs(etc)
        self.hosts = os.path.join(etc, "hosts")
        old = os.environ.get("SystemRoot")
        os.environ["SystemRoot"] = self.tmp
        self.addCleanup(lambda: os.environ.__setitem__("SystemRoot", old) if old is not None
                        else os.environ.pop("SystemRoot", None))

    def put(self, data):
        with open(self.hosts, "wb") as fh:
            fh.write(data)

    def get(self, path=None):
        with open(path or self.hosts, "rb") as fh:
            return fh.read()

    def backups(self):
        return sorted(glob.glob(self.hosts + ".aptguard.bak*"))

    def test_removes_the_line_with_that_name_only(self):
        self.put(b"127.0.0.1 localhost\n1.2.3.4 evil.example # c\n5.6.7.8 good.example\n")
        self.assertTrue(self.run_action("clean_hosts", {"host": "evil.example"})["ok"])
        self.assertEqual(self.get(), b"127.0.0.1 localhost\n5.6.7.8 good.example\n")

    def test_a_second_run_does_not_overwrite_the_first_backup(self):
        original = b"127.0.0.1 localhost\n1.2.3.4 evil.example\n9.9.9.9 evil2.example\n"
        self.put(original)
        self.run_action("clean_hosts", {"host": "evil.example"})
        self.run_action("clean_hosts", {"host": "evil2.example"})
        copies = [self.get(b) for b in self.backups()]
        self.assertEqual(len(copies), 2)
        self.assertIn(original, copies)

    def test_non_utf8_content_survives_byte_for_byte(self):
        keep = u"# 注释: 本机\n".encode("gbk")
        self.put(keep + b"1.2.3.4 evil.example\r\n" + keep)
        self.assertTrue(self.run_action("clean_hosts", {"host": "evil.example"})["ok"])
        self.assertEqual(self.get(), keep + keep)

    def test_an_ip_or_junk_is_not_a_host(self):
        original = b"127.0.0.1 localhost\n"
        self.put(original)
        for bad in ("127.0.0.1", "::1", "", "a b", "x;y", "-x"):
            self.assertFalse(self.run_action("clean_hosts", {"host": bad})["ok"], bad)
        self.assertEqual(self.get(), original)
        self.assertEqual(self.backups(), [])

    def test_the_address_column_is_never_matched(self):
        original = b"localhost 1.2.3.4\n"        # a name in the address column is not a host entry
        self.put(original)
        self.run_action("clean_hosts", {"host": "localhost"})
        self.assertEqual(self.get(), original)


class TestQuarantineFile(Base):
    def mk(self, name, data):
        p = os.path.join(self.tmp, name)
        with open(p, "w") as fh:
            fh.write(data)
        return p

    def test_same_content_from_two_places_keeps_both_records(self):
        a, b = self.mk("a.bin", "same"), self.mk("b.bin", "same")
        self.assertTrue(self.run_action("quarantine_file", {"path": a})["ok"])
        self.assertTrue(self.run_action("quarantine_file", {"path": b})["ok"])
        metas = []
        for f in glob.glob(os.path.join(self.ex.quarantine_dir, "*.json")):
            with open(f) as fh:
                metas.append(json.load(fh))
        self.assertEqual(sorted(os.path.basename(m["original_path"]) for m in metas), ["a.bin", "b.bin"])
        for m in metas:                          # every record points at a file that exists
            self.assertTrue(os.path.isfile(m["quarantine_path"]))
        self.assertFalse(os.path.exists(a) or os.path.exists(b))


if __name__ == "__main__":
    unittest.main(verbosity=2)

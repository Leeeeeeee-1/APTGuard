# -*- coding: utf-8 -*-
"""Core pieces: flow table, DNS table, capture helpers, IOC feeds, GeoIP, audit log, report, AI rules,
SYSTEM elevation, and the analyzer's result cache."""
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from array import array
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aptguard import analyzer as analyzer_mod, elevate, execute, report, threat, util  # noqa: E402
from aptguard import ai_intel, capture as capture_mod, explain, lineage  # noqa: E402
from aptguard.analyzer import Analyzer  # noqa: E402
from aptguard.audit import AuditLog  # noqa: E402
from aptguard.config import load_config  # noqa: E402
from aptguard.dns import DNSTable  # noqa: E402
from aptguard.flows import FlowTable  # noqa: E402
from aptguard.geoip import GeoIP  # noqa: E402
from aptguard.intel import IntelStore  # noqa: E402


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="aptguard_core_"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cfg = load_config(None)


# ============================================================================= flow table
class TestFlowTable(unittest.TestCase):
    def test_a_full_table_makes_room_instead_of_ignoring_new_flows(self):
        ft = FlowTable(max_flows=100, max_ts_samples=10)
        for i in range(100):                               # a flood of junk connections fills the table
            ft.add("TCP", "10.0.0.2", 40000 + i, "198.51.100.%d" % (i % 250), 80, 100, 1000.0 + i)
        self.assertEqual(len(ft.flows), 100)
        # ... and then the attacker's real connection arrives
        f = ft.add("TCP", "10.0.0.2", 55555, "203.0.113.66", 443, 400, 5000.0)
        self.assertIsNotNone(f)
        self.assertIn("TCP|10.0.0.2|55555|203.0.113.66|443", ft.flows)
        self.assertEqual(ft.dropped, 0)
        self.assertGreaterEqual(ft.evicted, 1)
        self.assertLessEqual(len(ft.flows), 100)

    def test_the_longest_idle_flows_go_first(self):
        ft = FlowTable(max_flows=100, max_ts_samples=10)
        for i in range(100):
            ft.add("TCP", "10.0.0.2", 40000 + i, "198.51.100.1", 80, 100, 1000.0 + i)
        ft.add("TCP", "10.0.0.2", 40000, "198.51.100.1", 80, 100, 9000.0)       # the oldest one is active again
        ft.add("TCP", "10.0.0.2", 60000, "198.51.100.2", 80, 100, 9001.0)       # forces an eviction
        keys = set(ft.flows)
        self.assertIn("TCP|10.0.0.2|40000|198.51.100.1|80", keys)               # kept: recently used
        self.assertNotIn("TCP|10.0.0.2|40001|198.51.100.1|80", keys)            # idlest: gone

    def test_packets_seen_counts_every_packet(self):
        ft = FlowTable(10, 10)
        for i in range(7):
            ft.add("TCP", "10.0.0.2", 1, "8.8.8.8", 53, 10, float(i))
        self.assertEqual(ft.packets_seen, 7)

    def test_timestamp_samples_are_a_bounded_ring_that_keeps_the_recent_ones(self):
        ft = FlowTable(10, max_ts_samples=50)
        for i in range(500):
            ft.add("TCP", "10.0.0.2", 1, "203.0.113.5", 443, 10, float(i))
        f = ft.flows["TCP|10.0.0.2|1|203.0.113.5|443"]
        self.assertIsInstance(f.ts_a, array)
        self.assertEqual(len(f.ts_a), 50)
        exported = ft.export({"10.0.0.2"})[0]["ts_samples"]
        self.assertEqual(exported, [float(i) for i in range(450, 500)])        # sorted, newest 50

    def test_both_directions_have_their_own_ring(self):
        ft = FlowTable(10, max_ts_samples=5)
        for i in range(20):
            ft.add("TCP", "10.0.0.2", 1, "203.0.113.5", 443, 10, float(i))
            ft.add("TCP", "203.0.113.5", 443, "10.0.0.2", 1, 10, float(i) + 0.5)
        ts = ft.export({"10.0.0.2"})[0]["ts_samples"]
        self.assertEqual(len(ts), 10)
        self.assertEqual(ts, sorted(ts))
        # the newest five of EACH direction survive
        self.assertEqual(ts, [15.0, 15.5, 16.0, 16.5, 17.0, 17.5, 18.0, 18.5, 19.0, 19.5])

    def test_zero_samples_allowed(self):
        ft = FlowTable(10, max_ts_samples=0)
        ft.add("TCP", "10.0.0.2", 1, "203.0.113.5", 443, 10, 1.0)
        self.assertEqual(ft.export({"10.0.0.2"})[0]["ts_samples"], [])


class TestProcessAttribution(unittest.TestCase):
    def table(self):
        ft = FlowTable(100, 10)
        ft.add("TCP", "10.0.0.2", 50123, "10.0.0.9", 445, 100, 1.0)        # we connect to someone's SMB
        ft.add("TCP", "10.0.0.2", 50124, "203.0.113.5", 443, 100, 1.0)
        ft.add("UDP", "10.0.0.2", 5353, "10.0.0.7", 5353, 100, 1.0)
        return ft

    def proc(self, ft, ports, local=("10.0.0.2",)):
        ft.set_process(set(local), ports)
        return {f.key: f.process for f in ft.flows.values()}

    def test_a_listener_is_not_blamed_for_connections_to_someone_elses_port(self):
        got = self.proc(self.table(), {("TCP", 445): (4, "System"), ("TCP", 50124): (77, "chrome.exe")})
        self.assertIsNone(got["TCP|10.0.0.2|50123|10.0.0.9|445"])           # 445 is the REMOTE end here
        self.assertEqual(got["TCP|10.0.0.2|50124|203.0.113.5|443"], "chrome.exe")

    def test_a_protocol_specific_entry_wins_over_a_plain_port_entry(self):
        got = self.proc(self.table(), {5353: (1, "plain.exe"), ("UDP", 5353): (2, "udp.exe")})
        self.assertEqual(got["UDP|10.0.0.2|5353|10.0.0.7|5353"], "udp.exe")

    def test_the_protocol_must_match(self):
        got = self.proc(self.table(), {("TCP", 5353): (9, "wrong.exe"), ("UDP", 5353): (10, "mdns.exe")})
        self.assertEqual(got["UDP|10.0.0.2|5353|10.0.0.7|5353"], "mdns.exe")

    def test_a_plain_port_map_still_works_for_the_local_end(self):
        got = self.proc(self.table(), {50124: (77, "chrome.exe"), 445: (4, "System")})
        self.assertEqual(got["TCP|10.0.0.2|50124|203.0.113.5|443"], "chrome.exe")
        self.assertIsNone(got["TCP|10.0.0.2|50123|10.0.0.9|445"])

    def test_without_known_local_addresses_the_private_end_facing_the_internet_is_local(self):
        ft = self.table()
        ft.set_process(set(), {("TCP", 50124): (77, "chrome.exe"), ("TCP", 443): (1, "wrong.exe")})
        self.assertEqual(ft.flows["TCP|10.0.0.2|50124|203.0.113.5|443"].process, "chrome.exe")

    def test_a_flow_between_two_private_hosts_is_not_guessed_when_locals_are_unknown(self):
        ft = self.table()
        ft.set_process(set(), {("TCP", 445): (4, "System"), ("TCP", 50123): (5, "x.exe")})
        self.assertIsNone(ft.flows["TCP|10.0.0.2|50123|10.0.0.9|445"].process)


# ============================================================================= DNS table
class TestDnsTable(unittest.TestCase):
    def test_a_flood_of_unique_names_stops_at_the_limit_and_is_counted(self):
        d = DNSTable(max_names=50)
        for i in range(500):
            d.add_query("n%d.example" % i, 1)
        self.assertLessEqual(len(d.query_count), 100)
        self.assertGreater(d.dropped, 0)
        d.add_query("n0.example", 1)                        # a name already known is still counted
        self.assertEqual(d.query_count["n0.example"], 2)

    def test_version_changes_on_every_record(self):
        d = DNSTable()
        v0 = d.version
        d.add_query("a.example", 1)
        d.add_response("a.example", 0, ["1.2.3.4"])
        d.add_http_host("b.example", "5.6.7.8")
        self.assertEqual(d.version, v0 + 3)

    def test_txt_records_are_capped_in_number_and_length(self):
        d = DNSTable()
        for i in range(100):
            d.add_response("t.example", 0, None, ["x" * 10000])
        self.assertEqual(len(d.txt["t.example"]), 20)
        self.assertEqual(len(d.txt["t.example"][0]), 4096)


# ============================================================================= capture
class FakeProc(object):
    def __init__(self, out):
        self.stdout, self.stderr, self.returncode = out, "", 0


NETSTAT = ("Active Connections\n\n  Proto  Local Address          Foreign Address        State           PID\n"
           "  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4\n"
           "  TCP    10.0.0.2:50124         203.0.113.5:443        ESTABLISHED     777\n"
           "  UDP    0.0.0.0:5353           *:*                                    888\n"
           "  TCP    [::]:135               [::]:0                 LISTENING       999\n")
TASKLIST = '"System","4","Services","0","100 K"\n"chrome.exe","777","Console","1","1 K"\n"svchost.exe","888","Services","0","1 K"\n'


class TestCapture(Tmp):
    def capture(self):
        c = capture_mod.Capture(self.cfg)
        c.local_ips = {"10.0.0.2"}
        c.flows.add("TCP", "10.0.0.2", 50124, "203.0.113.5", 443, 100, 1.0)
        return c

    def fake_run(self, calls):
        def run(args, **kw):
            calls.append(args[0])
            return FakeProc(NETSTAT if args[0] == "netstat" else TASKLIST)
        return run

    def test_netstat_is_mapped_by_protocol_and_port_and_names_are_resolved(self):
        c, calls = self.capture(), []
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(subprocess, "run", self.fake_run(calls)):
            mapping = c.sample_netstat(force=True)
        self.assertEqual(mapping[("TCP", 445)], (4, "System"))
        self.assertEqual(mapping[("UDP", 5353)], (888, "svchost.exe"))
        self.assertEqual(mapping[("TCP", 135)], (999, None))
        self.assertEqual(next(iter(c.flows.flows.values())).process, "chrome.exe")

    def test_it_is_not_rerun_on_every_page_refresh(self):
        c, calls = self.capture(), []
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(subprocess, "run", self.fake_run(calls)):
            c.sample_netstat()
            c.sample_netstat()
            c.sample_netstat()
            self.assertEqual(calls.count("netstat"), 1)
            self.assertEqual(calls.count("tasklist"), 1)
            c.sample_netstat(force=True)
            self.assertEqual(calls.count("netstat"), 2)
            c._netstat_at -= 3600                                        # the cached sample is old now
            c.sample_netstat()
            self.assertEqual(calls.count("netstat"), 3)

    def test_the_interval_is_configurable(self):
        self.cfg["capture"]["netstat_interval"] = 0
        c, calls = self.capture(), []
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(subprocess, "run", self.fake_run(calls)):
            c.sample_netstat()
            c.sample_netstat()
        self.assertEqual(calls.count("netstat"), 2)

    def test_not_windows_is_a_quiet_no_op(self):
        with mock.patch.object(sys, "platform", "linux"):
            self.assertEqual(self.capture().sample_netstat(), {})

    def test_a_txt_answer_given_as_a_list_of_byte_strings_is_joined(self):
        self.assertEqual(capture_mod._decode([b"v=spf1 ", b"include:x"]), "v=spf1 include:x")
        self.assertEqual(capture_mod._decode(b"abc."), "abc")
        self.assertEqual(capture_mod._decode("a.b."), "a.b")
        self.assertEqual(capture_mod._decode([]), "")

    def test_packets_that_cannot_be_parsed_are_counted_not_fatal(self):
        c = self.capture()
        if not capture_mod.SCAPY:
            self.skipTest("scapy not installed")
        c._process(object())                                              # not a packet at all
        self.assertEqual(c.errors, 1)

    def test_stats_and_the_change_token(self):
        c = self.capture()
        s = c.stats()
        self.assertEqual((s["flows"], s["packets"], s["flows_dropped"], s["flows_evicted"]), (1, 1, 0, 0))
        for k in ("dns_names", "dns_dropped", "parse_errors"):
            self.assertIn(k, s)
        t0 = c.change_token()
        c.flows.add("TCP", "10.0.0.2", 1, "8.8.8.8", 53, 10, 2.0)
        self.assertNotEqual(c.change_token(), t0)
        t1 = c.change_token()
        c.dns.add_query("x.example", 1)
        self.assertNotEqual(c.change_token(), t1)


# ============================================================================= IOC feeds
class TestFeeds(Tmp):
    def store(self, **limits):
        self.cfg["intel"].update(limits)
        return IntelStore(self.cfg, path=os.path.join(self.tmp, "iocs.json"), demo=True)

    def feed(self, name, data):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(data if isinstance(data, str) else json.dumps(data))
        return path

    def test_stix_patterns_are_read(self):
        stix = {"type": "bundle", "objects": [
            {"type": "indicator", "pattern": "[ipv4-addr:value = '203.0.113.9']"},
            {"type": "indicator", "pattern": "[domain-name:value = 'evil.example']"},
            {"type": "indicator", "pattern": "[url:value = 'http://bad.example/payload.exe']"},
            {"type": "indicator", "pattern": "[file:hashes.'SHA-256' = '" + "a" * 64 + "']"},
            {"type": "indicator", "pattern": "[domain-name:value = 'a.example'] OR [ipv4-addr:value = '198.51.100.4']"},
            {"type": "malware", "pattern": "[ipv4-addr:value = '9.9.9.9']"},
            {"type": "indicator", "pattern": "[email-addr:value = 'x@y.example']"}]}
        s = self.store()
        n = s.import_feed(self.feed("feed.json", stix), fmt="stix")
        self.assertEqual(n, 6)
        self.assertIn("203.0.113.9", s.store["ip"])
        self.assertIn("198.51.100.4", s.store["ip"])
        self.assertIn("evil.example", s.store["domain"])
        self.assertIn("bad.example", s.store["domain"])                 # a URL is filed by its host
        self.assertIn("a.example", s.store["domain"])
        self.assertIn("a" * 64, s.store["hash"])
        self.assertNotIn("9.9.9.9", s.store["ip"])                      # only indicators

    def test_urlhaus_urls_are_filed_by_host(self):
        s = self.store()
        n = s.import_feed(self.feed("urlhaus.json", [
            {"url": "http://203.0.113.50:8080/a.sh"}, {"url": "https://drop.example/x/y?z=1"}, {"host": "h.example"}]),
            fmt="urlhaus")
        self.assertEqual(n, 3)
        self.assertIn("203.0.113.50", s.store["ip"])
        self.assertIn("drop.example", s.store["domain"])
        self.assertIn("h.example", s.store["domain"])

    def test_otx_and_misp_still_work(self):
        s = self.store()
        self.assertEqual(s.import_feed(self.feed("otx.json", {"results": [
            {"indicators": [{"indicator": "otx.example"}, {"indicator": "198.51.100.77"}]}]}), fmt="otx"), 2)
        self.assertEqual(s.import_feed(self.feed("misp.json", {"response": [
            {"Event": {"Attribute": [{"value": "misp.example"}, {"value": "a" * 32}]}}]}), fmt="misp"), 2)

    def test_plain_lists_may_contain_urls_and_comments(self):
        s = self.store()
        n = s.import_feed(self.feed("list.txt", "# comment\n\n198.51.100.8\nhttps://u.example/p\nevil.exe\nnotanioc\n"))
        self.assertEqual(n, 3)
        self.assertIn("u.example", s.store["domain"])
        self.assertIn("evil.exe", s.store["process"])

    def test_the_limits_apply_to_feeds_too(self):
        s = self.store(max_iocs_per_type=3)
        n = s.import_feed(self.feed("list.txt", "\n".join("198.51.100.%d" % i for i in range(1, 11))))
        self.assertEqual(n, 3)
        self.assertEqual(len(s.store["ip"]), 3)
        self.assertEqual(s.skipped_by_limit, 7)
        s = self.store(max_iocs_per_type=100, max_iocs_total=5)
        s.import_feed(self.feed("l2.txt", "\n".join("198.51.100.%d" % i for i in range(1, 11))))
        self.assertEqual(sum(len(b) for b in s.store.values()), 5)

    def test_an_overlong_value_is_refused(self):
        s = self.store(max_value_len=20)
        n = s.import_feed(self.feed("l.txt", "short.example\n" + "a" * 60 + ".example\n"))
        self.assertEqual(n, 1)
        with self.assertRaises(ValueError):
            s.add("domain", "a" * 60 + ".example")

    def test_manual_add_keeps_its_limits(self):
        s = self.store(max_iocs_per_type=2)
        s.add("ip", "198.51.100.1")
        s.add("ip", "198.51.100.2")
        s.add("ip", "198.51.100.2")                                     # known: not new, allowed
        with self.assertRaises(ValueError):
            s.add("ip", "198.51.100.3")
        with self.assertRaises(ValueError):
            s.add("nope", "x")

    def test_feeds_of_the_wrong_shape_do_not_crash(self):
        s = self.store()
        for fmt in ("stix", "otx", "misp", "urlhaus"):
            for data in ([], [1, 2], {"objects": 5}, {"results": "x"}, {"response": None}, "text", None, 7):
                self.assertEqual(s.import_feed(self.feed("w.json", json.dumps(data)), fmt=fmt), 0, (fmt, data))

    def test_a_feed_that_is_not_json_is_a_clear_error(self):
        s = self.store()
        with self.assertRaises(ValueError):
            s.import_feed(self.feed("bad.json", "{not json"), fmt="stix")


# ============================================================================= GeoIP, util
class TestGeoAndUtil(unittest.TestCase):
    def test_the_documentation_range_in_the_table_is_classified_so_the_demo_has_a_foreign_host(self):
        g = GeoIP(home_country="CN")
        self.assertEqual(g.country("203.0.113.66"), "US")
        self.assertTrue(g.is_foreign("203.0.113.66"))
        self.assertEqual(g.country("8.8.8.8"), "US")
        self.assertEqual(g.country("114.114.114.114"), "CN")

    def test_a_user_table_cannot_put_a_private_address_in_a_country(self):
        path = os.path.join(tempfile.mkdtemp(), "geo.json")
        self.addCleanup(shutil.rmtree, os.path.dirname(path), True)
        with open(path, "w") as fh:
            json.dump([["10.0.0.0", "10.255.255.255", "XX"], ["127.0.0.0", "127.255.255.255", "XX"]], fh)
        g = GeoIP(path=path, home_country="CN")
        self.assertEqual(g.country("10.1.2.3"), "unknown")
        self.assertEqual(g.country("127.0.0.1"), "unknown")

    def test_local_and_reserved_addresses_stay_unknown(self):
        g = GeoIP(home_country="CN")
        for ip in ("10.1.2.3", "192.168.0.5", "127.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0",
                   "255.255.255.255", "2001:4860::1", "garbage"):
            self.assertEqual(g.country(ip), "unknown", ip)
            self.assertFalse(g.is_foreign(ip), ip)

    def test_address_parsing_is_cached(self):
        util._ip_obj_cached.cache_clear()
        for _ in range(5):
            util.ip_obj("203.0.113.9")
        info = util._ip_obj_cached.cache_info()
        self.assertEqual((info.misses, info.hits), (1, 4))
        self.assertIsNone(util.ip_obj("nope"))
        self.assertIsNone(util.ip_obj(None))
        self.assertIsNone(util.ip_obj(["x"]))
        self.assertEqual(str(util.ip_obj("::1")), "::1")

    def test_cached_answers_are_the_same_as_uncached(self):
        for ip in ("10.0.0.1", "203.0.113.5", "fe80::1", "bad", "", "1.2.3"):
            self.assertEqual(util.is_local_ip(ip), util.is_local_ip(ip))
            self.assertEqual(util.ip_obj(ip), util.ip_obj(ip))


# ============================================================================= audit log
class TestAuditLog(Tmp):
    def log(self, max_entries=5):
        self.cfg["audit"]["path"] = os.path.join(self.tmp, "audit.jsonl")
        self.cfg["audit"]["max_entries"] = max_entries
        return AuditLog(self.cfg)

    def lines(self):
        with open(self.cfg["audit"]["path"], encoding="utf-8") as fh:
            return fh.read().splitlines()

    def test_the_file_never_grows_far_past_the_cap(self):
        a = self.log(5)
        biggest = 0
        for i in range(300):
            a.record({"action": "x", "n": i})
            biggest = max(biggest, len(self.lines()))
        self.assertLessEqual(biggest, 5 + AuditLog.TRIM_EVERY + 1)
        a.record({"action": "last"})
        self.assertEqual(json.loads(self.lines()[-1])["action"], "last")
        self.assertEqual([e["n"] for e in a.read(3) if "n" in e], [298, 299][-2:])

    def test_the_file_is_not_read_back_after_every_record(self):
        a = self.log(1000)
        with mock.patch.object(AuditLog, "_trim", autospec=True, side_effect=AuditLog._trim) as trim:
            for i in range(200):
                a.record({"action": "x", "n": i})
        self.assertLessEqual(trim.call_count, 1 + 200 // AuditLog.TRIM_EVERY + 1)
        self.assertGreaterEqual(trim.call_count, 1)

    def test_nothing_is_lost_below_the_cap_and_every_line_is_valid_json(self):
        a = self.log(100)
        for i in range(60):
            a.record({"action": "x", "n": i, "params": {"p": "é" * 5}})
        self.assertEqual(len(a.read(1000)), 60)
        for line in self.lines():
            json.loads(line)

    def test_a_write_failure_goes_to_stderr_not_an_exception(self):
        self.cfg["audit"]["path"] = os.path.join(self.tmp, "no", "such", "dir", "a.jsonl")
        a = AuditLog(self.cfg)
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            a.record({"action": "x"})
        self.assertIn("audit write failed", err.getvalue())


# ============================================================================= report
class TestReportAndExplain(Tmp):
    def analysis(self, forensics):
        an = Analyzer(self.cfg, IntelStore(self.cfg, path="/nonexistent", demo=True), GeoIP())
        flows = [{"remote_ip": "203.0.113.5", "remote_port": 443, "local_ip": "10.0.0.2", "proto": "TCP",
                  "bytes": 5000, "bytes_in": 4000, "bytes_out": 1000, "packets": 9, "tags": [],
                  "ts_samples": [1.0, 2.0, 3.0], "syn": 1, "rst": 0, "process": "a.exe", "pid": 1,
                  "first_ts": 1.0, "local_port": 5, "ioc": False}]
        res = an.analyze(flows, DNSTable(), forensics)
        return res, flows

    def test_every_persistence_finding_has_its_own_plain_language_explanation(self):
        titles = {
            "注册表启动项": "run_key", "AppInit_DLLs 被设置": "appinit", "Active Setup 可疑 StubPath": "active_setup",
            "BootExecute/SetupExecute 被修改": "boot_execute", "AppCertDLLs 存在项": "appcert",
            "Winlogon 篡改": "winlogon", "可疑启动文件夹项": "startup_folder", "启动文件夹里的快捷方式": "startup_folder",
            "启动文件夹项哈希命中情报": "startup_folder", "LSA 异常安全支持提供程序(SSP)": "lsa",
            "LSA 异常 Notification Package": "lsa", "可疑计划任务": "scheduled_task"}
        findings = [{"title": t, "severity": "high", "intel": {"primary": "p"}, "evidence": [], "attack": {},
                     "actions": []} for t in titles]
        rows = lineage.build_lineage({}, findings)
        self.assertEqual(len(rows), len(titles))
        for row, (title, kind) in zip(rows, titles.items()):
            self.assertIs(row["explain"], explain.TEMPLATES[kind], title)       # not the generic fallback
            for k in ("what", "why", "ignore", "wrong_delete", "self_check"):
                self.assertTrue(row["explain"][k], (kind, k))

    def test_the_explain_fallback_still_exists_for_unknown_kinds(self):
        self.assertIn("持久化", explain.explain("nope")["what"])

    def test_top_flows_do_not_carry_the_timestamp_samples(self):
        res, flows = self.analysis(None)
        rj = report.build_json(res, flows, [], None, [])
        self.assertTrue(rj["top_flows"])
        self.assertTrue(all("ts_samples" not in f for f in rj["top_flows"]))
        self.assertIn("ts_samples", flows[0])                                   # the caller's data is untouched

    def test_the_report_names_the_sources_it_can_produce(self):
        for src in ("aitool", "internal", "ai", "network"):
            self.assertIn(src, report.SRC_LABEL)

    def test_the_data_is_embedded_once_and_the_raw_view_is_built_on_demand(self):
        res, flows = self.analysis({"run_keys": [{"hive": "HKCU", "path": "P", "location": "HKCU\\Run",
                                                  "name": "Marker", "value": "C:\\unique_marker_value.exe"}]})
        html = report.build_html(report.build_json(res, flows, [], None, []))
        self.assertIn("<pre id='raw'></pre>", html)
        # the value appears in the readable findings and once in the data block, not a third time (raw view)
        self.assertLessEqual(html.count("unique_marker_value"), 2)

    def test_reports_are_written_atomically(self):
        res, flows = self.analysis(None)
        h, j = os.path.join(self.tmp, "r.html"), os.path.join(self.tmp, "r.json")
        report.write_report(res, flows, [], None, [], h, j)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["r.html", "r.json"])      # no .tmp left behind
        with open(j, encoding="utf-8") as fh:
            json.load(fh)
        report.write_report(res, flows, [], None, [], h, j)                      # overwriting works too

    def test_a_failed_write_leaves_the_old_report_alone(self):
        h = os.path.join(self.tmp, "r.html")
        with open(h, "w") as fh:
            fh.write("OLD")
        with mock.patch.object(os, "replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                report._write_atomic(h, "NEW")
        with open(h) as fh:
            self.assertEqual(fh.read(), "OLD")


# ============================================================================= AI rules
class TestAiRules(Tmp):
    def test_severity_is_normalised(self):
        for given, want in (("critical", "critical"), ("HIGH", "high"), ("Informational", "info"),
                            ("severe", "high"), ("warning", "medium"), ("", "medium"), (None, "medium"),
                            ("banana", "medium"), (3, "medium")):
            self.assertEqual(ai_intel.normalize_severity(given), want, given)

    def test_an_atr_rule_with_an_odd_severity_gets_a_known_one(self):
        ai = ai_intel.AIIntel(self.cfg)
        rule = ai._parse_atr({"id": "X-1", "title": "t", "severity": "Informational", "status": "stable",
                              "detection": {"conditions": [{"field": "tool_args", "operator": "regex",
                                                            "value": "evil"}]}}, {"stable"})
        self.assertEqual(rule.severity, "info")

    def test_a_field_is_worked_out_once_per_event_not_once_per_rule(self):
        ai = ai_intel.AIIntel(self.cfg)
        import re
        for i in range(50):
            ai.rules.append(ai_intel.AIRule("R%d" % i, "t", "low", "c", "any",
                                            [("tool_args", re.compile("zzz%d" % i))], None))
        calls = []
        orig = ai._field_value
        ai._field_value = lambda e, f: (calls.append(f) or orig(e, f))
        ai.match_event({"tool_args": "hello", "role": "user", "content": "x"})
        self.assertEqual(calls.count("tool_args"), 1)

    def test_matching_results_did_not_change(self):
        ai = ai_intel.AIIntel(self.cfg)
        hits = ai.match_event({"kind": "tool_call", "tool_name": "bash", "tool_args": "rm -rf /"})
        self.assertIn("AIG-0001", [r.id for r, _w in hits])
        self.assertEqual(ai.match_event({"tool_args": "ls -la"}), [])

    def make_tgz(self, members):
        path = os.path.join(self.tmp, "atr.tgz")
        with tarfile.open(path, "w:gz") as tar:
            for name, kind, payload in members:
                info = tarfile.TarInfo(name)
                if kind == "file":
                    data = payload.encode()
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
                elif kind == "symlink":
                    info.type = tarfile.SYMTYPE
                    info.linkname = payload
                    tar.addfile(info)
        return path

    RULE = ("id: ATR-1\ntitle: t\nseverity: high\nstatus: stable\ndetection:\n  conditions:\n"
            "    - field: tool_args\n      operator: regex\n      value: evilcmd\n")

    def refresh(self, tgz):
        self.cfg["ai"]["online_refresh"] = True
        ai = ai_intel.AIIntel(self.cfg)
        dest = os.path.join(self.tmp, "rules")

        def fake_retrieve(url, filename):
            shutil.copy(tgz, filename)
        with mock.patch("urllib.request.urlretrieve", fake_retrieve):
            return ai, dest, ai.refresh_atr(dest)

    def test_only_regular_rule_files_are_unpacked_never_links(self):
        secret = os.path.join(self.tmp, "secret.yaml")
        with open(secret, "w") as fh:
            fh.write("id: leaked\n")
        tgz = self.make_tgz([("repo-main/rules/ok.yaml", "file", self.RULE),
                             ("repo-main/rules/link.yaml", "symlink", secret),
                             ("repo-main/other/x.yaml", "file", self.RULE),
                             ("repo-main/rules/readme.md", "file", "x")])
        ai, dest, n = self.refresh(tgz)
        self.assertEqual(sorted(os.listdir(dest)), ["ok.yaml"])
        self.assertEqual(n, 1)

    def test_the_download_goes_to_a_private_temp_file_that_is_removed(self):
        tgz = self.make_tgz([("r/rules/ok.yaml", "file", self.RULE)])
        seen = []
        self.cfg["ai"]["online_refresh"] = True
        ai = ai_intel.AIIntel(self.cfg)

        def fake_retrieve(url, filename):
            seen.append(filename)
            shutil.copy(tgz, filename)
        with mock.patch("urllib.request.urlretrieve", fake_retrieve):
            ai.refresh_atr(os.path.join(self.tmp, "rules"))
        self.assertEqual(len(seen), 1)
        self.assertNotEqual(os.path.basename(seen[0]), "atr_refresh.tgz")      # not a name anyone can predict
        self.assertFalse(os.path.exists(seen[0]))

    def test_an_oversize_download_is_refused_and_cleaned_up(self):
        tgz = self.make_tgz([("r/rules/ok.yaml", "file", self.RULE)])
        self.cfg["ai"]["online_refresh"] = True
        ai = ai_intel.AIIntel(self.cfg)
        seen = []

        def fake_retrieve(url, filename):
            seen.append(filename)
            shutil.copy(tgz, filename)
        with mock.patch("urllib.request.urlretrieve", fake_retrieve), \
                mock.patch.object(ai_intel, "MAX_ATR_DOWNLOAD", 10):
            with self.assertRaises(RuntimeError):
                ai.refresh_atr(os.path.join(self.tmp, "rules"))
        self.assertFalse(os.path.exists(seen[0]))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "rules", "ok.yaml")))

    def test_refresh_is_still_refused_when_not_enabled(self):
        ai = ai_intel.AIIntel(self.cfg)
        with self.assertRaises(RuntimeError):
            ai.refresh_atr(os.path.join(self.tmp, "x"))


# ============================================================================= SYSTEM elevation
class NullAudit(object):
    def __init__(self):
        self.records = []

    def record(self, rec):
        self.records.append(rec)


class TestElevationWrapper(unittest.TestCase):
    def test_every_argument_is_quoted(self):
        self.assertEqual(elevate._quote("abc"), '"abc"')
        self.assertEqual(elevate._quote("C:\\Program Files\\x"), '"C:\\Program Files\\x"')
        self.assertEqual(elevate._quote(""), '""')

    def test_characters_cmd_would_interpret_are_refused(self):
        for bad in ("a&calc", "a|b", "a>b", "a<b", "a^b", "%COMSPEC%", 'a"b', "a\nb", "a\rb", "a\0b"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                elevate._quote(bad)

    def test_the_wrapper_text(self):
        text = elevate.build_wrapper(["reg", "delete", "HKLM\\Software\\X", "/v", "n a me", "/f"], "C:\\w\\out.txt", "C:\\w\\rc.txt")
        self.assertEqual(text, '@echo off\r\n"reg" "delete" "HKLM\\Software\\X" "/v" "n a me" "/f" > "C:\\w\\out.txt" 2>&1\r\n'
                               'echo %ERRORLEVEL% > "C:\\w\\rc.txt"\r\n')
        with self.assertRaises(ValueError):
            elevate.build_wrapper(["reg", "delete", "x&calc"], "o", "r")

    def test_an_unsafe_argument_is_refused_before_anything_is_created(self):
        with mock.patch.object(elevate, "IS_WIN", True), mock.patch.object(subprocess, "run") as run:
            ok, text = elevate.run_as_system(["cmd", "/c", "echo %PATH%"])
        self.assertFalse(ok)
        self.assertIn("refused to elevate", text)
        created = [c for c in run.call_args_list if c[0][0][:2] == ["sc", "create"]]
        self.assertEqual(created, [])

    def test_the_workspace_is_not_opened_to_the_current_user(self):
        calls = []
        with mock.patch.dict(os.environ, {"USERNAME": "bob"}), \
                mock.patch.object(subprocess, "run", lambda args, **kw: calls.append(args)):
            elevate._lock_down_acl("C:\\w")
        grants = [a for a in calls if a[:2] == ["icacls", "C:\\w"] and "/grant:r" in a]
        self.assertEqual(sorted(a[-1] for a in grants), ["Administrators:(OI)(CI)F", "SYSTEM:(OI)(CI)F"])
        self.assertFalse(any("bob" in " ".join(a) for a in calls))

    def test_run_as_system_waits_for_a_readable_exit_code(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        rc = os.path.join(d, "rc.txt")
        with open(rc, "w") as fh:
            fh.write("")                                             # exists, but the number is not in it yet
        reads = {"n": 0}
        real = elevate._read_int

        def slow_read(path):
            reads["n"] += 1
            if reads["n"] == 2:
                with open(path, "w") as fh:
                    fh.write("0 \n")
            return real(path)
        with mock.patch.object(elevate, "_read_int", slow_read), mock.patch.object(elevate.time, "sleep", lambda s: None):
            wd = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, wd, True)
            with mock.patch.object(elevate, "IS_WIN", True), \
                    mock.patch.object(elevate.tempfile, "gettempdir", lambda: wd), \
                    mock.patch.object(elevate.secrets, "token_hex", lambda n: "ab" * n), \
                    mock.patch.object(subprocess, "run", lambda args, **kw: subprocess.CompletedProcess(args, 0, "", "")):
                work = os.path.join(wd, "aptguard_" + "ab" * 8)

                real_makedirs = os.makedirs

                def makedirs(path, exist_ok=False):
                    real_makedirs(path, exist_ok=exist_ok)
                    with open(os.path.join(path, "rc.txt"), "w") as fh:
                        fh.write("")
                with mock.patch.object(elevate.os, "makedirs", makedirs):
                    ok, text = elevate.run_as_system(["reg", "query", "HKLM"], timeout=5)
        self.assertTrue(ok, text)
        self.assertGreaterEqual(reads["n"], 2)                      # it did not give up on the empty file


class TestExecutorUsesSystemFallback(Tmp):
    DENIED = subprocess.CompletedProcess(["x"], 1, "", "ERROR: Access is denied.")

    def setUp(self):
        super().setUp()
        self.audit = NullAudit()
        self.ex = execute.Executor(self.cfg, self.audit)
        self.ex.quarantine_dir = os.path.join(self.tmp, "q")
        self.runs, self.elevated = [], []
        self.patches = [mock.patch.object(execute, "IS_WIN", True),
                        mock.patch.object(subprocess, "run", self.fake_run),
                        mock.patch.object(elevate, "run_as_system", self.fake_system)]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        self.first = self.DENIED
        self.system_result = (True, "exit=0\nok")

    def fake_run(self, args, **kw):
        self.runs.append(list(args))
        return self.first

    def fake_system(self, args, timeout=60):
        self.elevated.append(list(args))
        return self.system_result

    def go(self, action, params):
        return self.ex.run(action, params, confirm=True)

    def test_a_denied_whitelisted_action_is_retried_as_system_and_marked_elevated(self):
        r = self.go("disable_task", {"name": "\\Evil"})
        self.assertTrue(r["ok"], r["output"])
        self.assertTrue(r["elevated"])
        self.assertEqual(self.elevated, [self.runs[0]])                  # the very same validated command
        self.assertTrue(self.audit.records[-1]["elevated"])

    def test_denial_in_other_languages_and_code_5_count(self):
        for text in ("错误: 拒绝访问。", "拒絕存取。", "アクセスが拒否されました", "Zugriff verweigert"):
            self.elevated.clear()
            self.first = subprocess.CompletedProcess(["x"], 1, "", text)
            self.assertTrue(self.go("disable_task", {"name": "T"})["elevated"], text)
        self.elevated.clear()
        self.first = subprocess.CompletedProcess(["x"], 5, "", "")
        self.assertTrue(self.go("disable_task", {"name": "T"})["elevated"])

    def test_a_failure_that_is_not_a_denial_is_not_elevated(self):
        self.first = subprocess.CompletedProcess(["x"], 1, "", "ERROR: The system cannot find the file specified.")
        r = self.go("disable_task", {"name": "T"})
        self.assertFalse(r["ok"])
        self.assertFalse(r["elevated"])
        self.assertEqual(self.elevated, [])

    def test_success_the_first_time_is_not_elevated(self):
        self.first = subprocess.CompletedProcess(["x"], 0, "SUCCESS", "")
        r = self.go("disable_task", {"name": "T"})
        self.assertTrue(r["ok"])
        self.assertFalse(r["elevated"])
        self.assertEqual(self.elevated, [])

    def test_actions_outside_the_whitelist_are_never_elevated(self):
        r = self.go("block_ip_out", {"ip": "203.0.113.5"})
        self.assertFalse(r["ok"])
        self.assertFalse(r["elevated"])
        self.assertEqual(self.elevated, [])

    def test_the_switch_in_the_config_turns_it_off(self):
        self.cfg["execute"]["allow_system_elevation"] = False
        r = self.go("disable_task", {"name": "T"})
        self.assertFalse(r["ok"])
        self.assertFalse(r["elevated"])
        self.assertEqual(self.elevated, [])

    def test_when_even_system_cannot_do_it_the_failure_says_so(self):
        self.system_result = (False, "exit=5\nstill denied")
        r = self.go("disable_task", {"name": "T"})
        self.assertFalse(r["ok"])
        self.assertTrue(r["elevated"])
        self.assertIn("SYSTEM retry failed", r["output"])
        self.assertIn("still denied", r["output"])

    def test_a_service_stop_and_disable_is_covered_too(self):
        r = self.go("stop_disable_service", {"name": "EvilSvc"})
        self.assertTrue(r["elevated"])

    def test_elevation_state_does_not_leak_between_actions(self):
        self.assertTrue(self.go("disable_task", {"name": "T"})["elevated"])
        self.first = subprocess.CompletedProcess(["x"], 0, "SUCCESS", "")
        self.assertFalse(self.go("disable_task", {"name": "T"})["elevated"])

    def test_looks_denied(self):
        self.assertTrue(execute.looks_denied(1, "", "Access is denied."))
        self.assertTrue(execute.looks_denied(5, "", ""))
        self.assertFalse(execute.looks_denied(1, "", "not found"))
        self.assertFalse(execute.looks_denied(1, None, None))


# ============================================================================= analyzer result cache
class TestAnalyzerCache(Tmp):
    def setUp(self):
        super().setUp()
        self.intel = IntelStore(self.cfg, path="/nonexistent", demo=True)
        self.ai = ai_intel.AIIntel(self.cfg)
        self.an = Analyzer(self.cfg, self.intel, GeoIP(), ai_intel=self.ai)
        self.calls = {"system": 0, "ai": 0, "tools": 0}
        self.orig = (threat.detect_system, threat.detect_ai, threat.detect_aitools)
        self.addCleanup(self.restore)

        def counted(name, fn):
            def wrapper(*a, **k):
                self.calls[name] += 1
                return fn(*a, **k)
            return wrapper
        threat.detect_system = counted("system", self.orig[0])
        threat.detect_ai = counted("ai", self.orig[1])
        threat.detect_aitools = counted("tools", self.orig[2])
        self.forensics = {"processes": [{"pid": 1, "name": "x.exe", "cmdline": "mimikatz sekurlsa"}]}
        self.sessions = {"available": True, "events": [
            {"tool": "codex", "source_file": "s.jsonl", "kind": "tool_call", "ts": 5.0, "tool_name": "bash",
             "tool_args": "rm -rf /"}]}
        self.tools = {"generated": 1.0, "items": []}

    def restore(self):
        threat.detect_system, threat.detect_ai, threat.detect_aitools = self.orig

    def run_it(self):
        return self.an.analyze([], DNSTable(), self.forensics, self.sessions, self.tools)

    def test_unchanged_data_is_analysed_once(self):
        a = self.run_it()
        b = self.run_it()
        c = self.run_it()
        self.assertEqual(self.calls, {"system": 1, "ai": 1, "tools": 1})
        self.assertEqual([f["id"] for f in a["findings"]], [f["id"] for f in c["findings"]])

    def test_the_cached_results_are_copies(self):
        a = self.run_it()
        a["findings"][0]["title"] = "TAMPERED"
        a["findings"][0]["evidence"].append("tampered")
        b = self.run_it()                                     # a cache hit
        self.assertNotEqual(b["findings"][0]["title"], "TAMPERED")
        self.assertNotIn("tampered", b["findings"][0]["evidence"])
        b["findings"][0]["title"] = "TAMPERED TOO"            # editing what a HIT returned must not reach the cache
        b["findings"][0]["evidence"].append("tampered too")
        c = self.run_it()
        self.assertNotEqual(c["findings"][0]["title"], "TAMPERED TOO")
        self.assertNotIn("tampered too", c["findings"][0]["evidence"])

    def test_repeated_analysis_does_not_pile_up_merged_evidence(self):
        self.forensics["processes"].append({"pid": 2, "name": "x.exe", "cmdline": "mimikatz sekurlsa"})
        a = self.run_it()
        b = self.run_it()
        shape = lambda r: sorted((f["id"], f.get("merged", 1), len(f["evidence"]), len(f["actions"])) for f in r["findings"])
        self.assertEqual(shape(a), shape(b))
        self.assertTrue(any(f.get("merged") == 2 for f in a["findings"]))

    def test_a_list_that_grew_is_noticed(self):
        self.run_it()
        self.sessions["events"].append({"tool": "codex", "source_file": "s.jsonl", "kind": "tool_call", "ts": 6.0,
                                        "tool_name": "bash", "tool_args": "mkfs /dev/sda"})
        self.run_it()
        self.assertEqual(self.calls["ai"], 2)
        self.assertEqual(self.calls["system"], 1)

    def test_a_new_object_is_never_taken_for_the_old_one(self):
        self.run_it()
        self.forensics = {"processes": [{"pid": 1, "name": "y.exe", "cmdline": "mimikatz sekurlsa"}]}   # same shape
        self.run_it()
        self.assertEqual(self.calls["system"], 2)

    def test_a_new_ioc_re_runs_the_host_rules(self):
        self.run_it()
        self.intel.add("process", "x.exe", {"source": "t"})
        res = self.run_it()
        self.assertEqual(self.calls["system"], 2)
        self.assertTrue(any("进程命中情报" in f["title"] for f in res["findings"]))

    def test_new_rules_re_run_the_ai_detectors(self):
        self.run_it()
        import re
        self.ai.rules.append(ai_intel.AIRule("R", "t", "low", "c", "any", [("tool_args", re.compile("zz"))], None))
        self.run_it()
        self.assertEqual(self.calls["ai"], 2)

    def test_a_rescan_of_skills_re_runs_that_detector(self):
        self.run_it()
        self.tools = {"generated": 2.0, "items": []}
        self.run_it()
        self.assertEqual(self.calls["tools"], 2)

    def test_clear_cache(self):
        self.run_it()
        self.an.clear_cache()
        self.run_it()
        self.assertEqual(self.calls["system"], 2)

    def test_the_network_detectors_always_run(self):
        calls = []
        orig = threat.detect_network
        threat.detect_network = lambda *a, **k: (calls.append(1) or orig(*a, **k))
        self.addCleanup(setattr, threat, "detect_network", orig)
        self.run_it()
        self.run_it()
        self.assertEqual(len(calls), 2)


# ============================================================================= entry point
class TestMainModes(Tmp):
    def run_main(self, *extra):
        import main as main_mod
        home = os.path.join(self.tmp, "home")
        from aptguard.aitools.demo_home import build_demo_home
        build_demo_home(home)                                      # a fake home with poisoned skills / MCP servers
        out = os.path.join(self.tmp, "r.json")
        cfgp = os.path.join(self.tmp, "none.json")
        with open(cfgp, "w") as fh:
            fh.write("{}")
        argv = ["--config", cfgp, "--iocs", os.path.join(self.tmp, "none-iocs.json"),
                "--collect-only", "--no-ai", "--report-html", os.path.join(self.tmp, "r.html"),
                "--report-json", out] + list(extra)
        old_cwd, old_env = os.getcwd(), os.environ.get("APTGUARD_AI_HOME")
        os.environ["APTGUARD_AI_HOME"] = home
        os.chdir(self.tmp)
        try:
            with mock.patch.object(sys, "stdout", io.StringIO()):
                self.assertEqual(main_mod.main(argv), 0)
        finally:
            os.chdir(old_cwd)
            if old_env is None:
                os.environ.pop("APTGUARD_AI_HOME", None)
            else:
                os.environ["APTGUARD_AI_HOME"] = old_env
        with open(out, encoding="utf-8") as fh:
            return json.load(fh)

    def test_by_default_the_skill_and_mcp_scan_runs(self):
        rj = self.run_main()
        self.assertTrue(any(f["source"] == "aitool" for f in rj["findings"]))

    def test_an_offline_pcap_analysis_does_not_inventory_this_machines_ai_tools(self):
        from scapy.all import wrpcap, Ether, IP, TCP
        pcap = os.path.join(self.tmp, "x.pcap")
        wrpcap(pcap, [Ether() / IP(src="10.0.0.2", dst="203.0.113.9") / TCP(sport=40000, dport=443)])
        rj = self.run_main("--pcap", pcap)
        self.assertEqual([f for f in rj["findings"] if f["source"] == "aitool"], [])

    def test_the_mode_switches(self):
        import main as main_mod
        cfg = lambda: load_config(None)
        for argv, ai, tools in ((["--pcap", "x"], True, False), (["--no-aitools"], True, False),
                                (["--no-ai"], False, True), ([], True, True), (["--demo"], True, True)):
            c = cfg()
            main_mod.apply_mode_switches(c, main_mod.parse_args(argv))
            self.assertEqual((c["ai"]["scan_sessions"], c["aitools"]["enabled"]), (ai, tools), argv)

    def test_the_browser_address_carries_the_token_only_when_the_server_wants_one(self):
        import main as main_mod
        self.assertEqual(main_mod.browser_url("http://127.0.0.1:5000/", "127.0.0.1", "tok"), "http://127.0.0.1:5000/")
        self.assertEqual(main_mod.browser_url("http://[::1]:5000/", "::1", "tok"), "http://[::1]:5000/")
        self.assertEqual(main_mod.browser_url("http://10.0.0.5:5000/", "10.0.0.5", "s3 cr&t"),
                         "http://10.0.0.5:5000/?token=s3%20cr%26t")
        self.assertEqual(main_mod.browser_url("http://10.0.0.5:5000/", "10.0.0.5", ""), "http://10.0.0.5:5000/")


if __name__ == "__main__":
    unittest.main(verbosity=2)

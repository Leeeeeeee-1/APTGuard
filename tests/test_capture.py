# -*- coding: utf-8 -*-
"""capture.py: live start-up honesty, damaged pcaps, netstat failures, local addresses."""
import os
import shutil
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from aptguard import capture as cap_mod  # noqa: E402
from aptguard.config import load_config  # noqa: E402

from scapy.all import wrpcap, Ether, IP, TCP, UDP, DNS, DNSQR  # noqa: E402


def packets(n):
    return [Ether(dst="00:11:22:33:44:55") / IP(src="10.0.0.2", dst="203.0.113.%d" % (i % 200 + 1)) / TCP(sport=40000 + i, dport=443)
            for i in range(n)]


class FakeSniffer(object):
    def __init__(self, alive, exception=None, **kw):
        self.exception = exception
        self.thread = threading.Thread(target=(lambda: __import__("time").sleep(5)) if alive else (lambda: None))
        self.thread.daemon = True
        self.stopped = False

    def start(self):
        self.thread.start()
        self.thread.join(0.05)

    def stop(self):
        self.stopped = True


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="apt_cap_")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cfg = load_config(None)
        self.cap = cap_mod.Capture(self.cfg)


class TestLiveStart(Tmp):
    def test_a_sniffer_that_dies_at_once_is_a_failure_with_the_reason(self):
        fake = lambda **kw: FakeSniffer(False, exception="Permission denied: could not open /dev/bpf0")
        with mock.patch.object(cap_mod, "AsyncSniffer", fake), mock.patch.object(sys, "stderr"):
            self.assertFalse(self.cap.start_live())
        self.assertIn("Permission denied", self.cap.live_error)
        self.assertIsNone(self.cap._sniffer)
        self.assertIn("Permission denied", self.cap.stats()["live_error"])

    def test_a_sniffer_without_a_reason_still_reports_one(self):
        with mock.patch.object(cap_mod, "AsyncSniffer", lambda **kw: FakeSniffer(False)), \
                mock.patch.object(sys, "stderr"):
            self.assertFalse(self.cap.start_live())
        self.assertTrue(self.cap.live_error)

    def test_a_running_sniffer_succeeds_and_learns_the_local_addresses(self):
        with mock.patch.object(cap_mod, "AsyncSniffer", lambda **kw: FakeSniffer(True)), \
                mock.patch.object(cap_mod, "discover_local_ips", return_value={"192.0.2.7"}):
            self.assertTrue(self.cap.start_live())
        self.assertIn("192.0.2.7", self.cap.local_ips)
        self.assertIsNone(self.cap.live_error)
        self.cap.stop_live()

    def test_a_real_sniffer_that_cannot_open_the_interface_is_reported(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("running as root: the interface can be opened")
        if sys.platform == "win32":
            self.skipTest("depends on Npcap")
        with mock.patch.object(sys, "stderr"):
            ok = self.cap.start_live()
        if ok:
            self.cap.stop_live()
            self.skipTest("this account may capture")
        self.assertTrue(self.cap.live_error)


class TestLocalAddresses(unittest.TestCase):
    def test_loopback_and_wildcard_are_not_local_addresses(self):
        with mock.patch("socket.getaddrinfo", return_value=[(0, 0, 0, "", ("127.0.0.1", 0)),
                                                             (0, 0, 0, "", ("192.0.2.9", 0)),
                                                             (0, 0, 0, "", ("fe80::1%en0", 0, 0, 0)),
                                                             (0, 0, 0, "", ("::1", 0, 0, 0))]):
            ips = cap_mod.discover_local_ips()
        self.assertIn("192.0.2.9", ips)
        self.assertIn("fe80::1", ips)
        self.assertNotIn("127.0.0.1", ips)
        self.assertNotIn("::1", ips)

    def test_a_machine_without_a_name_or_route_gives_an_empty_set_not_an_error(self):
        with mock.patch("socket.getaddrinfo", side_effect=OSError), mock.patch("socket.socket", side_effect=OSError):
            self.assertEqual(cap_mod.discover_local_ips(), set())


class TestPcap(Tmp):
    def test_a_cut_off_file_keeps_the_packets_before_the_cut_and_says_so(self):
        p = os.path.join(self.tmp, "a.pcap")
        wrpcap(p, packets(20))
        with open(p, "rb") as fh:
            data = fh.read()
        with open(p, "wb") as f:
            f.write(data[:-30])                       # the last packet is cut in the middle
        with mock.patch.object(sys, "stderr"):
            n = self.cap.load_pcap(p)
        self.assertGreaterEqual(n, 15)
        self.assertLess(n, 20 + 1)
        self.assertGreater(len(self.cap.flows.flows), 10)
        if n < 20:
            self.assertTrue(self.cap.pcap_truncated)
            self.assertTrue(self.cap.stats()["pcap_truncated"])

    def test_a_reader_error_after_some_packets_keeps_them_and_marks_truncation(self):
        good = packets(3)

        class Reader(object):
            def __init__(self, fh):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def __iter__(self):
                for p in good:
                    yield p
                raise ValueError("bad block")
        p = os.path.join(self.tmp, "e.pcap")
        with open(p, "wb") as f:
            f.write(b"x")
        with mock.patch.object(cap_mod, "PcapReader", Reader), mock.patch.object(sys, "stderr"):
            self.assertEqual(self.cap.load_pcap(p), 3)
        self.assertTrue(self.cap.pcap_truncated)

    def test_a_reader_error_before_any_packet_is_raised(self):
        class Reader(object):
            def __init__(self, fh):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def __iter__(self):
                raise ValueError("bad header")
        p = os.path.join(self.tmp, "f.pcap")
        with open(p, "wb") as f:
            f.write(b"x")
        with mock.patch.object(cap_mod, "PcapReader", Reader):
            with self.assertRaises(ValueError):
                self.cap.load_pcap(p)
        self.assertFalse(self.cap.pcap_truncated)

    def test_the_packet_limit_is_reported_in_the_stats(self):
        p = os.path.join(self.tmp, "b.pcap")
        wrpcap(p, packets(10))
        self.cap.cfg["capture"]["max_pcap_packets"] = 4
        with mock.patch.object(sys, "stderr"):
            self.assertEqual(self.cap.load_pcap(p), 4)
        self.assertTrue(self.cap.stats()["pcap_truncated"])

    def test_a_complete_file_is_not_marked_truncated(self):
        p = os.path.join(self.tmp, "c.pcap")
        wrpcap(p, packets(5))
        self.assertEqual(self.cap.load_pcap(p), 5)
        self.assertFalse(self.cap.pcap_truncated)

    def test_a_file_that_is_not_a_capture_raises(self):
        p = os.path.join(self.tmp, "d.pcap")
        with open(p, "wb") as f:
            f.write(b"not a capture at all, just text" * 10)
        with self.assertRaises(Exception):
            self.cap.load_pcap(p)

    def test_a_packet_without_a_time_gets_the_current_time(self):
        pkt = Ether(dst="00:11:22:33:44:55") / IP(src="10.0.0.2", dst="203.0.113.5") / UDP(sport=5000, dport=9999)
        pkt.time = 0
        with mock.patch.object(cap_mod.time, "time", return_value=1700000000.0):
            self.cap._process(pkt)
        f = list(self.cap.flows.flows.values())[0]
        self.assertEqual(f.first_ts, 1700000000.0)

    def test_dns_queries_are_recorded_and_garbage_is_counted_not_raised(self):
        pkt = Ether(bytes(Ether(dst="00:11:22:33:44:55") / IP(src="10.0.0.2", dst="203.0.113.53")
                          / UDP(sport=5353, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.test"))))   # as a sniffer sees it
        self.cap._process(pkt)
        self.assertIn("example.test", self.cap.dns.query_count)
        self.cap._process(object())
        self.assertEqual(self.cap.errors, 1)


class TestNetstat(Tmp):
    def run_with(self, results):
        calls = []

        def fake_run(cmd, **kw):
            calls.append((cmd, kw))
            r = results.pop(0)
            if isinstance(r, Exception):
                raise r
            m = mock.Mock()
            m.stdout = r
            return m
        with mock.patch.object(sys, "platform", "win32"), mock.patch("subprocess.run", side_effect=fake_run):
            return self.cap.sample_netstat(force=True), calls

    NETSTAT = ("  Proto  Local Address          Foreign Address        State           PID\n"
               "  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4\n"
               "  UDP    0.0.0.0:5353           *:*                                    1234\n"
               "  TCP    [::]:135               [::]:0                 LISTENING       888\n")
    TASKS = '"System","4","Services","0","100 K"\n"svc.exe","1234","Console","1","1 K"\n'

    def test_tcp_and_udp_and_ipv6_lines_are_mapped_and_output_is_decoded_safely(self):
        m, calls = self.run_with([self.NETSTAT, self.TASKS])
        self.assertEqual(m[("TCP", 445)], (4, "System"))
        self.assertEqual(m[("UDP", 5353)], (1234, "svc.exe"))
        self.assertEqual(m[("TCP", 135)][0], 888)
        for _, kw in calls:
            self.assertEqual(kw.get("errors"), "replace")

    def test_a_failed_run_keeps_the_last_good_map_and_is_counted(self):
        self.run_with([self.NETSTAT, self.TASKS])
        m, _ = self.run_with([OSError("netstat missing")])
        self.assertIn(("TCP", 445), m)
        self.assertEqual(self.cap.netstat_errors, 1)
        self.assertEqual(self.cap.stats()["netstat_errors"], 1)

    def test_a_failed_run_is_not_retried_until_the_interval_has_passed(self):
        self.run_with([OSError("x")])
        with mock.patch.object(sys, "platform", "win32"), mock.patch("subprocess.run", side_effect=AssertionError):
            self.cap.sample_netstat()                                   # inside the interval: no new run

    def test_other_platforms_do_nothing(self):
        with mock.patch.object(sys, "platform", "darwin"), mock.patch("subprocess.run", side_effect=AssertionError):
            self.assertEqual(self.cap.sample_netstat(force=True), {})


if __name__ == "__main__":
    unittest.main()

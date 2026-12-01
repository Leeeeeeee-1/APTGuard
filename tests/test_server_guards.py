# -*- coding: utf-8 -*-
"""Server start-up and upload-folder guards."""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import aptguard.server as srv  # noqa: E402
from aptguard.config import load_config  # noqa: E402


class FakeState(object):
    def __init__(self, host, token):
        self.cfg = load_config(None)
        self.cfg["server"]["host"] = host
        self.access_token = token
        self.csrf_token = "t"
        self.incident = False


class TestNetworkBindNeedsToken(unittest.TestCase):
    def test_loopback_needs_no_token(self):
        for host in ("127.0.0.1", "::1", "localhost"):
            srv.create_app(FakeState(host, ""))

    def test_other_addresses_are_refused_without_a_token(self):
        for host in ("0.0.0.0", "192.168.1.5", "::"):
            for token in ("", "   ", None):
                with self.assertRaises(ValueError, msg=(host, token)):
                    srv.create_app(FakeState(host, token))

    def test_other_addresses_start_with_a_token_and_then_require_it(self):
        app = srv.create_app(FakeState("192.168.1.5", "s3cret"))
        c = app.test_client()
        h = {"Host": "192.168.1.5:5000"}
        self.assertEqual(c.get("/api/status", headers=h).status_code, 403)
        ok = c.get("/api/status", headers=dict(h, **{"X-Access-Token": "s3cret"}))
        self.assertEqual(ok.status_code, 200)


class TestUploadQuota(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="aptguard_q_")
        self.addCleanup(shutil.rmtree, self.d, True)

    def touch(self, name, age):
        p = os.path.join(self.d, name)
        with open(p, "wb") as fh:
            fh.write(b"x" * 10)
        t = 1_700_000_000 - age
        os.utime(p, (t, t))
        return p

    def test_only_files_this_server_created_are_ever_deleted(self):
        mine = [self.touch("%016x.pcap" % i, 100 - i) for i in range(3)]
        theirs = [self.touch("notes.txt", 1000), self.touch("main_backup.py", 900),
                  self.touch("0123456789abcdef.pcap.bak", 800), self.touch("CAPTURE.pcap", 700)]
        os.mkdir(os.path.join(self.d, "sub"))
        srv._enforce_quota(self.d, {"pcap_dir_max_mb": 1, "pcap_dir_max_files": 2})
        for p in theirs:
            self.assertTrue(os.path.exists(p), p)
        self.assertTrue(os.path.isdir(os.path.join(self.d, "sub")))
        left = [p for p in mine if os.path.exists(p)]
        self.assertEqual(len(left), 1)                       # room for one more upload
        self.assertEqual(left[0], mine[2])                   # the newest one stays

    def test_size_limit_deletes_oldest_uploads_first(self):
        a, b = self.touch("%016x.pcap" % 1, 50), self.touch("%016x.pcap" % 2, 10)
        with open(a, "wb") as fh:
            fh.write(b"x" * (1024 * 1024 + 1))
        os.utime(a, (1_700_000_000 - 50, 1_700_000_000 - 50))     # writing reset its age
        srv._enforce_quota(self.d, {"pcap_dir_max_mb": 1, "pcap_dir_max_files": 100})
        self.assertFalse(os.path.exists(a))
        self.assertTrue(os.path.exists(b))

    def test_a_symlink_named_like_an_upload_is_left_alone(self):
        outside = os.path.join(tempfile.mkdtemp(prefix="aptguard_o_"), "precious.txt")
        self.addCleanup(shutil.rmtree, os.path.dirname(outside), True)
        with open(outside, "w") as fh:
            fh.write("keep")
        link = os.path.join(self.d, "%016x.pcap" % 5)
        os.symlink(outside, link)
        srv._enforce_quota(self.d, {"pcap_dir_max_mb": 1, "pcap_dir_max_files": 1})
        self.assertTrue(os.path.islink(link))                # not ours, so not touched
        self.assertTrue(os.path.exists(outside))


def real_state(host="127.0.0.1", token=""):
    from aptguard.analyzer import Analyzer
    from aptguard.audit import AuditLog
    from aptguard.capture import Capture
    from aptguard.demo import build_demo
    from aptguard.execute import Executor
    from aptguard.geoip import GeoIP
    from aptguard.intel import IntelStore
    tmp = tempfile.mkdtemp(prefix="aptguard_s_")
    cfg = load_config(None)
    cfg["server"].update(host=host, access_token=token)
    cfg["audit"]["path"] = os.path.join(tmp, "a.jsonl")
    cfg["aitools"] = {"enabled": False}
    intel = IntelStore(cfg, path="/nonexistent", demo=True)
    cap = Capture(cfg)
    ft, dns, local, fo = build_demo(cfg)
    cap.flows, cap.dns, cap.local_ips = ft, dns, {local}
    audit = AuditLog(cfg)
    geo = GeoIP()
    an = Analyzer(cfg, intel, geo)
    ex = Executor(cfg, audit)
    ex.quarantine_dir = os.path.join(tmp, "q")
    st = srv.AppState(cfg, cap, an, intel, audit, ex, geo, fo, False)
    return st, tmp


class TestBrowserAccessWithAToken(unittest.TestCase):
    """A browser cannot set a header on the first page load: the token goes in the start
    page's address once, becomes a cookie, and is stripped from the address by a redirect."""

    def setUp(self):
        self.st, self.tmp = real_state("192.168.1.5", "s3cret")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.app = srv.create_app(self.st)
        self.h = {"Host": "192.168.1.5:5000"}

    def test_start_page_with_the_token_sets_a_cookie_and_redirects(self):
        c = self.app.test_client()
        r = c.get("/?token=s3cret", headers=self.h)
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"].split("?")[0].rstrip("/"), "")
        cookie = r.headers["Set-Cookie"]
        self.assertIn("aptguard_token=s3cret", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertNotIn("token", r.headers["Location"])

    def test_with_the_cookie_the_rest_of_the_page_and_api_load(self):
        c = self.app.test_client()
        c.get("/?token=s3cret", headers=self.h)
        for path in ("/", "/app.js", "/api/status"):
            r = c.get(path, headers=self.h)
            r.close()                                   # static files stream from disk
            self.assertEqual(r.status_code, 200, path)

    def test_wrong_or_missing_token_is_refused_everywhere(self):
        c = self.app.test_client()
        self.assertEqual(c.get("/?token=nope", headers=self.h).status_code, 403)
        self.assertEqual(c.get("/", headers=self.h).status_code, 403)
        c.set_cookie("aptguard_token", "nope", domain="192.168.1.5")
        self.assertEqual(c.get("/api/status", headers=self.h).status_code, 403)

    def test_the_token_in_the_address_only_works_for_the_start_page(self):
        c = self.app.test_client()
        self.assertEqual(c.get("/api/status?token=s3cret", headers=self.h).status_code, 403)
        self.assertEqual(c.get("/app.js?token=s3cret", headers=self.h).status_code, 403)

    def test_header_still_works_for_scripts(self):
        c = self.app.test_client()
        r = c.get("/api/status", headers=dict(self.h, **{"X-Access-Token": "s3cret"}))
        self.assertEqual(r.status_code, 200)


class TestRequestHandling(unittest.TestCase):
    def setUp(self):
        self.st, self.tmp = real_state()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.c = srv.create_app(self.st).test_client()
        self.tok = self.c.get("/api/status").get_json()["csrf_token"]
        self.hdr = {"X-CSRF-Token": self.tok}

    def test_ipv6_loopback_host_is_accepted(self):
        r = self.c.get("/api/status", headers={"Host": "[::1]:5000"})
        self.assertEqual(r.status_code, 200)

    def test_other_hosts_are_still_refused(self):
        for h in ("evil.example", "evil.example:5000", "[2001:db8::1]:5000", "127.0.0.1.evil.example"):
            self.assertEqual(self.c.get("/api/status", headers={"Host": h}).status_code, 403, h)

    def test_paging_arguments(self):
        for q in ("page=abc", "size=x", "page=1.5"):
            self.assertEqual(self.c.get("/api/snapshot?" + q).status_code, 400, q)
        d = self.c.get("/api/snapshot?page=0&size=-5").get_json()
        self.assertEqual((d["page"], d["size"]), (1, 1))
        self.assertLessEqual(len(d["flows_page"]), 1)
        cap = self.c.get("/api/snapshot").get_json().get("capture")
        self.assertIsInstance(cap, dict)
        for k in ("flows", "packets", "flows_dropped", "flows_evicted",
                  "dns_names", "dns_dropped", "parse_errors"):
            self.assertIn(k, cap)
        d = self.c.get("/api/snapshot?size=999999").get_json()
        self.assertEqual(d["size"], 1000)

    def test_audit_limit_is_checked_and_capped(self):
        self.assertEqual(self.c.get("/api/audit?limit=abc").status_code, 400)
        self.assertEqual(self.c.get("/api/audit?limit=99999999").status_code, 200)

    def test_a_body_that_is_not_an_object_is_a_400_not_a_crash(self):
        for path in ("/api/execute", "/api/intel/add"):
            for body in ("[1, 2]", '"text"', "7", "null"):
                r = self.c.post(path, data=body, headers=dict(self.hdr, **{"Content-Type": "application/json"}))
                self.assertEqual(r.status_code, 400, (path, body))

    def test_params_that_are_not_an_object_are_refused_by_the_executor(self):
        r = self.st.executor.run("block_ip_out", ["1.2.3.4"], confirm=True)
        self.assertFalse(r["ok"])
        self.assertIn("params", r["output"])

    def test_pages_cannot_be_framed_and_api_is_not_cached(self):
        r = self.c.get("/api/status")
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(r.headers["Cache-Control"], "no-store")

    def test_params_that_are_not_an_object_are_a_400(self):
        r = self.c.post("/api/execute", json={"type": "x", "params": [1]}, headers=self.hdr)
        self.assertEqual(r.status_code, 400)

    def test_a_bad_intel_value_type_is_a_400(self):
        r = self.c.post("/api/intel/add", json={"ioc_type": ["a"], "value": 5, "meta": 3},
                        headers=self.hdr)
        self.assertEqual(r.status_code, 400)

    def test_a_crash_inside_the_executor_is_json_and_still_resets_the_scan(self):
        def boom(*a, **k):
            raise RuntimeError("x")
        self.st.executor.run = boom
        self.st.aitools = {"items": []}
        self.c.application.config["PROPAGATE_EXCEPTIONS"] = False
        r = self.c.post("/api/execute", json={"type": "aitool_quarantine"}, headers=self.hdr)
        self.assertEqual(r.status_code, 500)
        self.assertEqual(r.get_json(), {"error": "internal error"})
        self.assertIsNone(self.st.aitools)

    def test_a_pcap_that_does_not_parse_is_not_kept(self):
        import io
        up = os.path.join(self.tmp, "up")
        self.st.cfg["paths"]["uploads"] = up
        def bad(path):
            raise ValueError("not a pcap")
        self.st.capture.load_pcap = bad
        r = self.c.post("/api/upload", data={"file": (io.BytesIO(b"junk"), "a.pcap")},
                        headers=self.hdr, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 400)
        self.assertEqual([f for f in os.listdir(up) if f.endswith(".pcap")], [])

    def test_backslash_names_are_not_served(self):
        self.assertEqual(self.c.get("/..%5Capp.js").status_code, 404)

    def test_executor_gets_the_rule_set_the_scan_page_uses(self):
        self.assertIs(self.st.executor.ai_intel, self.st.analyzer.ai_intel)


if __name__ == "__main__":
    unittest.main(verbosity=2)

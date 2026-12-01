# -*- coding: utf-8 -*-
"""Shared fixtures for the real-browser UI tests.

`UITestCase` starts, once per test class:
  * an in-process APTGuard server on a free 127.0.0.1 port, filled with the demo data,
  * a throwaway headless Chrome/Edge/Chromium driven over the DevTools protocol.

Safety: the server is given a FakeExecutor, so clicking a response action in the UI
records the request and returns a canned result. A UI test must never change the host
(on Windows the real executor would edit firewall rules). Reports and uploads go to a
temp directory, never into the repository.

Class attributes a subclass may set:
    EXTRA_FLOWS   add this many bulk flows (to exercise pagination)
    HOSTILE       add DNS names / process names that contain HTML (to check escaping)
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tests.ui import cdp as cdp_mod  # noqa: E402

try:
    import websockets.sync.client  # noqa: F401
    HAVE_WS = True
except Exception:  # pragma: no cover
    HAVE_WS = False

# markup that would run script if a table cell forgot to escape it. Each payload sets its
# OWN flag, so a failure points at the tab that leaked instead of at every tab.
HOSTILE_DOMAIN = "<img src=x onerror=window.__xss_dns=1>.evil.example"
HOSTILE_PROC = "<img src=x onerror=window.__xss_flow=1>.exe"


class FakeExecutor(object):
    """Records requested actions and returns canned results. Never touches the host."""

    def __init__(self, audit):
        self.audit = audit
        self.calls = []
        self.results = {}          # action type -> result dict; default is a plain success

    def run(self, action_type, params, confirm=False, actor="user"):
        self.calls.append({"type": action_type, "params": params,
                           "confirm": confirm, "actor": actor})
        res = {"ok": True, "output": "fake ok", "elevated": False,
               "degraded": False, "disabled": False}
        res.update(self.results.get(action_type, {}))
        self.audit.record({"ts": int(time.time()), "actor": actor, "action": action_type,
                           "params": params, "ok": res["ok"], "elevated": res["elevated"],
                           "degraded": res["degraded"], "disabled": res["disabled"],
                           "fallback_action": res.get("fallback_action"),
                           "output": res["output"], "duration": 0.0})
        return res


class UITestCase(unittest.TestCase):
    EXTRA_FLOWS = 0
    HOSTILE = False
    # True: use the REAL Executor, but over a synthetic home directory, so the AI-tool tab
    # can be tested end to end (files really move) without ever touching the user's own home.
    REAL_AITOOLS = False

    # ------------------------------------------------------------- lifecycle
    @classmethod
    def setUpClass(cls):
        if not HAVE_WS:
            raise unittest.SkipTest("needs the 'websockets' package "
                                    "(pip install -r requirements-dev.txt)")
        exe = cdp_mod.find_browser()
        if not exe:
            raise unittest.SkipTest("no Chrome/Edge/Chromium found (set APTGUARD_CHROME)")

        import aptguard.server as srv
        from aptguard.config import load_config
        from aptguard.intel import IntelStore
        from aptguard.audit import AuditLog
        from aptguard.geoip import GeoIP
        from aptguard.capture import Capture
        from aptguard.analyzer import Analyzer
        from aptguard.ai_intel import AIIntel
        from aptguard.demo import build_demo, demo_ai_sessions
        from werkzeug.serving import make_server

        cls.tmp = tempfile.mkdtemp(prefix="aptguard_uitest_")
        web_src = os.environ.get("APTGUARD_UI_WEBDIR") or os.path.join(ROOT, "aptguard", "web")
        cls.web = os.path.join(cls.tmp, "web")
        shutil.copytree(web_src, cls.web)
        if os.environ.get("APTGUARD_ECHARTS"):
            shutil.copy(os.environ["APTGUARD_ECHARTS"], os.path.join(cls.web, "echarts.min.js"))
        cls._old_web = srv.WEB_DIR
        srv.WEB_DIR = cls.web

        cfg = load_config(None)
        cfg["audit"]["path"] = os.path.join(cls.tmp, "audit.jsonl")
        cfg["paths"] = {"reports": os.path.join(cls.tmp, "reports"),
                        "uploads": os.path.join(cls.tmp, "uploads")}
        cls.cfg = cfg
        geo = GeoIP()
        intel = IntelStore(cfg, path="/nonexistent", demo=True)
        cls.audit = AuditLog(cfg)
        cap = Capture(cfg)
        ft, dns, local, forensics = build_demo(cfg)
        cap.flows, cap.dns, cap.local_ips = ft, dns, {local}
        cls.demo_flows = len(ft.flows)
        cls._add_extras(ft, dns, local)
        cls.capture = cap
        analyzer = Analyzer(cfg, intel, geo, ai_intel=AIIntel(cfg))
        if cls.REAL_AITOOLS:
            from aptguard.aitools.demo_home import build_demo_home
            from aptguard.execute import Executor
            cls.fake_home = build_demo_home(os.path.join(cls.tmp, "home"))
            cfg["aitools"] = {"enabled": True, "home": cls.fake_home, "vault": None}
            cls.real_home_before = cls._real_home_fingerprint()
            cls.executor = FakeExecutor(cls.audit)             # still used for non-AI-tool actions
            executor = Executor(cfg, cls.audit)
        else:
            cfg["aitools"] = {"enabled": False, "home": None, "vault": None}   # never scan the real home
            cls.executor = FakeExecutor(cls.audit)
            executor = cls.executor
        state = srv.AppState(cfg, cap, analyzer, intel, cls.audit, executor, geo,
                             forensics, False, ai_sessions=demo_ai_sessions())
        cls.state = state
        cls.server = make_server("127.0.0.1", 0, srv.create_app(state), threaded=True)
        cls.url = "http://127.0.0.1:%d/" % cls.server.server_port
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

        cls.browser = cdp_mod.Browser(
            exe, no_sandbox=os.environ.get("APTGUARD_UI_NO_SANDBOX") == "1")
        try:
            cls.cdp = cdp_mod.CDP(cls.browser.start())
        except Exception as e:
            cls._teardown_all()
            raise unittest.SkipTest(
                "could not start the browser: %s (if its sandbox cannot start here, "
                "set APTGUARD_UI_NO_SANDBOX=1)" % e)
        cls.cdp.call("Page.enable")
        cls.cdp.call("Runtime.enable")
        cls.cdp.call("Emulation.setDeviceMetricsOverride", width=1400, height=2300,
                     deviceScaleFactor=1, mobile=False)

        cls.cdp.navigate(cls.url)
        try:
            cls.cdp.wait_for("!!window.echarts && !!document.getElementById('tl-select')"
                             " && document.getElementById('tl-select').options.length>0",
                             timeout=20, what="page + ECharts")
        except TimeoutError:
            cls._teardown_all()
            raise unittest.SkipTest(
                "ECharts did not load (put echarts.min.js in aptguard/web or set "
                "APTGUARD_ECHARTS=/path/to/echarts.min.js)")

    @staticmethod
    def _real_home_fingerprint():
        """Names + sizes + mtimes of the REAL AI-tool folders, to prove tests never touch them."""
        out = []
        home = os.path.expanduser("~")
        for rel in (".claude/skills", ".claude/commands", ".codex/skills", ".codex/config.toml",
                    ".cursor/mcp.json", ".claude.json", ".gemini/settings.json", ".kiro/settings/mcp.json",
                    ".aptguard"):
            p = os.path.join(home, rel)
            if os.path.isdir(p):
                for cur, dirs, files in os.walk(p):
                    dirs[:] = [d for d in dirs if d != "node_modules"][:200]
                    for f in files[:500]:
                        fp = os.path.join(cur, f)
                        try:
                            st = os.stat(fp)
                            out.append((fp, st.st_size, int(st.st_mtime)))
                        except OSError:
                            pass
            elif os.path.exists(p):
                st = os.stat(p)
                out.append((p, st.st_size, int(st.st_mtime)))
            else:
                out.append((p, None, None))
        return sorted(out, key=lambda t: t[0])

    @classmethod
    def _add_extras(cls, ft, dns, local):
        for i in range(cls.EXTRA_FLOWS):
            # distinct public-looking remotes, one small flow each: nothing here trips a rule
            ft.add("TCP", local, 40000 + i, "93.184.%d.%d" % (i // 250, 1 + i % 250), 443,
                   120, 1000.0 + i, syn=1)
        if cls.HOSTILE:
            dns.add_query(HOSTILE_DOMAIN, 1)
            dns.add_response(HOSTILE_DOMAIN, 0, ["93.184.77.7"])
            f = ft.add("TCP", local, 39999, "93.184.77.7", 443, 100, 1000.0, syn=1)
            f.process = HOSTILE_PROC

    @classmethod
    def _teardown_all(cls):
        import aptguard.server as srv
        for fn in (lambda: cls.cdp.close(), lambda: cls.browser.stop(),
                   lambda: cls.server.shutdown()):
            try:
                fn()
            except Exception:
                pass
        srv.WEB_DIR = cls._old_web
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        check = None
        if getattr(cls, "REAL_AITOOLS", False) and hasattr(cls, "real_home_before"):
            check = (cls.real_home_before, cls._real_home_fingerprint())
        cls._teardown_all()
        if check is not None and check[0] != check[1]:
            raise AssertionError("the UI tests changed files in the REAL home directory!")

    def setUp(self):
        self.cdp.drain_errors()
        self.cdp.dialog_policy = "accept"
        self.cdp.dialogs = []
        self.executor.calls = []
        self.executor.results = {}

    def tearDown(self):
        self.assertEqual(self.cdp.drain_errors(), [], "uncaught JavaScript errors on the page")

    # --------------------------------------------------------------- helpers
    def api(self, path):
        return json.loads(urllib.request.urlopen(self.url + path.lstrip("/")).read())

    def load_page(self):
        """Fresh page load, waiting until the first analysis is on screen."""
        c = self.cdp
        c.navigate(self.url)
        c.wait_for("!!window.echarts && document.getElementById('risk-score').textContent!=='-'"
                   " && document.querySelectorAll('#dns-table tbody tr').length>0",
                   timeout=20, what="first render")
        time.sleep(0.6)

    def open_tab(self, name):
        """Click a tab button with a real mouse click and wait until it is shown."""
        self.click("#tabs button[data-tab=%s]" % name)
        self.cdp.wait_for("document.getElementById('tab-%s').classList.contains('active')"
                          % name, what="tab %s active" % name)
        time.sleep(0.4)

    def rect(self, selector):
        """Viewport rectangle [x, y, w, h] of the first match, after scrolling it in."""
        return self.cdp.js("""(function(){var e=document.querySelector(%s);
          if(!e) return null; e.scrollIntoView({block:'center'});
          var r=e.getBoundingClientRect(); return [r.left,r.top,r.width,r.height];})()"""
                           % json.dumps(selector))

    def click(self, selector):
        r = self.rect(selector)
        self.assertIsNotNone(r, "no element matches %s" % selector)
        self.assertGreater(r[2] * r[3], 0, "%s is not visible" % selector)
        x, y = r[0] + r[2] / 2.0, r[1] + r[3] / 2.0
        self.cdp.move(x, y)
        self.cdp.mouse("mousePressed", x, y, button="left", buttons=1, clickCount=1)
        self.cdp.mouse("mouseReleased", x, y, button="left", buttons=0, clickCount=1)

    def text(self, selector):
        return self.cdp.js("(function(){var e=document.querySelector(%s);"
                           "return e?e.innerText:null;})()" % json.dumps(selector))

    def count(self, selector):
        return self.cdp.js("document.querySelectorAll(%s).length" % json.dumps(selector))

    def toast_text(self, timeout=6):
        self.cdp.wait_for("document.getElementById('toast').style.display==='block'"
                          " && document.getElementById('toast').textContent!==''",
                          timeout=timeout, what="a toast message")
        return self.cdp.js("document.getElementById('toast').textContent")

    def mock_fetch(self, url_part, status, body):
        """Make the page's fetch() answer calls whose URL contains `url_part` with a
        canned JSON reply (to test error handling without breaking the real server)."""
        self.cdp.js("""(function(){
          var orig = window.__origFetch || window.fetch; window.__origFetch = orig;
          window.fetch = function(u, o){
            if (String(u).indexOf(%s) >= 0)
              return Promise.resolve(new Response(%s, {status: %d,
                headers: {'Content-Type': 'application/json'}}));
            return orig.call(window, u, o);
          };})()""" % (json.dumps(url_part), json.dumps(json.dumps(body)), status))

    def unmock_fetch(self):
        self.cdp.js("if(window.__origFetch){window.fetch=window.__origFetch;}")

    def shot(self, name, selector=None):
        d = os.environ.get("APTGUARD_UI_SHOTS")
        if not d:
            return
        os.makedirs(d, exist_ok=True)
        clip = None
        if selector:
            r = self.cdp.js("""(function(){var e=document.querySelector(%s); if(!e) return null;
              var r=e.getBoundingClientRect(); return [r.left,r.top+scrollY,r.width,r.height];})()"""
                            % json.dumps(selector))
            if r:
                clip = {"x": max(r[0] - 10, 0), "y": max(r[1] - 10, 0),
                        "width": r[2] + 20, "height": min(r[3] + 20, 1400)}
        self.cdp.screenshot(os.path.join(d, name), clip)

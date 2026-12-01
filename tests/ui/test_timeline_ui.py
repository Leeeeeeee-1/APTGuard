# -*- coding: utf-8 -*-
"""Real-browser interaction tests for the attack-chain timeline (overview page).

Drives headless Chrome/Edge/Chromium over the DevTools protocol with real mouse and
wheel events against an in-process demo server. Covers: tooltips, wheel zoom, drag pan,
that auto-refresh keeps your zoom, the chain picker, and the "no timestamps" message.

Run (from the project root):
    pip install -r requirements-dev.txt
    python -m unittest tests.ui.test_timeline_ui -v

Environment variables (all optional):
    APTGUARD_CHROME           path to a Chrome/Edge/Chromium binary
    APTGUARD_UI_NO_SANDBOX=1  add --no-sandbox (needed where the browser sandbox cannot
                              start, e.g. nested sandboxes / some CI containers)
    APTGUARD_ECHARTS          path to echarts.min.js when aptguard/web has none
                              (otherwise the page falls back to the CDN, needs network)
    APTGUARD_UI_WEBDIR        serve this web directory instead of aptguard/web
                              (e.g. to check that a deliberately broken copy fails)
    APTGUARD_UI_SHOTS         directory to save screenshots into
    APTGUARD_UI_SLOW=1        also run the slow test that waits for the real 15 s timer

Tests SKIP (with the reason) when no browser / websockets / ECharts is available, so
the default unit-test run is unaffected. They never touch your own browser profile.
"""
import os
import re
import time
import unittest

from tests.ui.base import UITestCase

CHART = "document.getElementById('chart-chain-timeline')"

# Everything the tests need to know about the chart, read straight from ECharts.
PROBE = """(function(){
  var el=%s, ch=window.echarts&&echarts.getInstanceByDom(el);
  if(!ch) return null;
  var o=ch.getOption(), r=el.getBoundingClientRect();
  return {rect:[r.left, r.top+window.scrollY, r.width, r.height],
          dz:(o.dataZoom||[]).map(function(d){return [d.start,d.end];}),
          nSeries:(o.series||[]).length,
          title:(o.title&&o.title[0]&&o.title[0].text)||''};
})()""" % CHART

# Page position (px) and metadata of every drawn event.
POINTS = """(function(){
  var el=%s, ch=echarts.getInstanceByDom(el), o=ch.getOption(), r=el.getBoundingClientRect();
  var out=[];
  (o.series||[]).forEach(function(s,si){ (s.data||[]).forEach(function(d){
    if(d && d.ev){ var px=ch.convertToPixel({seriesIndex:si}, d.value);
      out.push({title:d.ev.title, source:d.ev.source, estimated:!!d.ev.estimated,
                x:r.left+px[0], y:r.top+px[1]}); } }); });
  return out;
})()""" % CHART

# Text of the tooltip that is currently visible ('' if none).
TOOLTIP = """(function(){
  var best='';
  %s.querySelectorAll('div').forEach(function(d){
    var cs=getComputedStyle(d);
    if(cs.position==='absolute' && cs.display!=='none' && cs.visibility!=='hidden'
       && d.style.opacity!=='0' && /<b>/.test(d.innerHTML)
       && d.innerText.length>best.length) best=d.innerText;
  });
  return best;
})()""" % CHART

SNAPSHOT_COUNT = ("performance.getEntriesByType('resource').filter(function(r){"
                  "return r.name.indexOf('/api/snapshot')>=0;}).length")

SRC_LABEL = {"network": "网络", "dns": "DNS", "system": "系统", "sysmon": "Sysmon",
             "ai": "AI 会话", "correlation": "联动"}
TIME_RE = re.compile(r"\d{1,2}:\d{2}:\d{2}")   # locale-independent "has a clock time"


def cls_snapshot(cls):
    import json
    import urllib.request
    return json.loads(urllib.request.urlopen(cls.url + "api/snapshot?size=1").read())


def _timed(chain):
    return [e for e in chain["events"] if e.get("time") is not None]


class TestTimelineUI(UITestCase):

    @classmethod
    def setUpClass(cls):
        super(TestTimelineUI, cls).setUpClass()
        # ground truth from the API, used to pick chains and to compare with the screen
        cls.chains = cls_snapshot(cls)["viz"]["chain_timelines"]

    # -------------------------------------------------------------- helpers
    def open_chain(self, idx=None):
        """Load the page fresh; optionally pick chain #idx in the dropdown."""
        c = self.cdp
        c.navigate(self.url)
        c.wait_for("!!window.echarts && !!echarts.getInstanceByDom(%s)"
                   " && document.getElementById('tl-select').options.length>0" % CHART,
                   timeout=20, what="timeline chart")
        if idx is not None:
            c.js("(function(){var s=document.getElementById('tl-select');"
                 "s.value='%d';s.dispatchEvent(new Event('change'));})()" % idx)
        c.wait_for("(function(){var p=%s; return p && (p.nSeries>0 || p.title);})()"
                   % PROBE.replace("\n", " "), what="chart drawn")
        time.sleep(1.1)  # let ECharts finish its entry animation before aiming the mouse

    def probe(self):
        return self.cdp.js(PROBE)

    def points(self):
        return self.cdp.js(POINTS)

    def hover(self, x, y):
        self.cdp.move(5, 5)
        time.sleep(0.15)
        self.cdp.move(x, y)

    def tooltip(self):
        return self.cdp.js(TOOLTIP)

    def tooltip_for(self, x, y, expect):
        """Hover (x, y) and wait until a tooltip containing `expect` is visible."""
        self.hover(x, y)
        try:
            self.cdp.wait_for("(function(){return %s.indexOf(%s)>=0;})()"
                              % (TOOLTIP.replace("\n", " "), repr(expect)),
                              timeout=5, what="tooltip containing %r" % expect[:30])
        except TimeoutError:
            self.fail("no tooltip containing %r at (%d,%d); saw %r"
                      % (expect, x, y, self.tooltip()))
        return self.tooltip()

    def shot(self, name):
        r = self.probe()["rect"]
        d = os.environ.get("APTGUARD_UI_SHOTS")
        if d:
            os.makedirs(d, exist_ok=True)
            self.cdp.screenshot(os.path.join(d, name), {"x": 0, "y": max(r[1] - 50, 0),
                                                         "width": 1400, "height": r[3] + 70})

    def centre(self):
        r = self.probe()["rect"]
        return r[0] + r[2] * 0.5, r[1] + r[3] * 0.45

    def chain_index(self, pred):
        for i, c in enumerate(self.chains):
            if pred(c):
                return i
        self.skipTest("demo data has no chain matching this case")

    # ---------------------------------------------------------------- tests
    def test_default_pick_is_first_chain_with_ai_risk(self):
        self.open_chain()
        want = self.chain_index(lambda c: c["ai_count"] > 0)
        got = int(self.cdp.js("document.getElementById('tl-select').value"))
        self.assertEqual(got, want)
        self.assertEqual(self.cdp.js("document.getElementById('tl-select').options.length"),
                         len(self.chains))

    def test_every_chain_draws_what_the_api_says(self):
        for i, chain in enumerate(self.chains):
            with self.subTest(chain=i):
                self.open_chain(i)
                timed = _timed(chain)
                if not timed:
                    continue
                drawn = sorted(p["title"] for p in self.points())
                self.assertEqual(drawn, sorted(e["title"] for e in timed))

    def test_hover_shows_the_right_tooltip_on_every_point(self):
        idx = self.chain_index(lambda c: c["ai_count"] > 0 and
                               any(not e["estimated"] for e in _timed(c)))
        self.open_chain(idx)
        pts = [p for p in self.points() if not p["estimated"]]
        self.assertTrue(pts)
        for p in pts:
            with self.subTest(point=p["title"]):
                tip = self.tooltip_for(p["x"], p["y"], p["title"])
                self.assertIn(SRC_LABEL[p["source"]], tip)
                self.assertRegex(tip, TIME_RE)  # real events show their time
        self.shot("hover_ai_chain.png")

    def test_ai_events_are_diamonds_and_others_circles(self):
        idx = self.chain_index(lambda c: c["ai_count"] > 0 and len(c["sources"]) > 1)
        self.open_chain(idx)
        symbols = self.cdp.js("""(function(){var ch=echarts.getInstanceByDom(%s);
          var o={}; ch.getOption().series.forEach(function(s){ if(s.type==='scatter') o[s.name]=s.symbol;});
          return o;})()""" % CHART)
        self.assertEqual(symbols.get("AI 会话"), "diamond")
        others = {k: v for k, v in symbols.items() if k != "AI 会话"}
        self.assertTrue(others and all(v == "circle" for v in others.values()), symbols)

    def test_estimated_points_say_they_have_no_time(self):
        idx = self.chain_index(lambda c: any(e["estimated"] for e in _timed(c)))
        self.open_chain(idx)
        est = [p for p in self.points() if p["estimated"]]
        self.assertTrue(est)
        for p in est[:3]:
            with self.subTest(point=p["title"]):
                tip = self.tooltip_for(p["x"], p["y"], p["title"])
                self.assertIn("无自带时间戳", tip)
                self.assertNotRegex(tip, TIME_RE)  # never shows an invented time
        self.shot("hover_estimated.png")

    def test_hover_on_empty_space_shows_nothing(self):
        idx = self.chain_index(lambda c: c["ai_count"] > 0)
        self.open_chain(idx)
        pts = self.points()
        r = self.probe()["rect"]
        spot = None
        for fx in (0.6, 0.45, 0.75, 0.3):
            for fy in (0.2, 0.1, 0.3):
                x, y = r[0] + r[2] * fx, r[1] + r[3] * fy
                if all((x - p["x"]) ** 2 + (y - p["y"]) ** 2 > 60 ** 2 for p in pts):
                    spot = (x, y)
                    break
            if spot:
                break
        self.assertIsNotNone(spot, "could not find an empty spot to hover")
        self.hover(*spot)
        time.sleep(0.7)
        self.assertEqual(self.tooltip(), "")

    def test_wheel_zoom_in_and_out(self):
        self.open_chain(self.chain_index(lambda c: c["ai_count"] > 0))
        self.assertEqual(self.probe()["dz"][0], [0, 100])
        cx, cy = self.centre()
        self.cdp.move(cx, cy)
        for _ in range(4):
            self.cdp.wheel(cx, cy, -120)
            time.sleep(0.2)
        time.sleep(0.5)
        start, end = self.probe()["dz"][0]
        self.assertLess(end - start, 95, "zoom-in did not narrow the window")
        self.shot("zoomed.png")
        for _ in range(10):
            self.cdp.wheel(cx, cy, 120)
            time.sleep(0.12)
        time.sleep(0.5)
        start, end = self.probe()["dz"][0]
        self.assertAlmostEqual(start, 0, delta=0.5)
        self.assertAlmostEqual(end, 100, delta=0.5)

    def test_drag_pans_without_changing_zoom_width(self):
        self.open_chain(self.chain_index(lambda c: c["ai_count"] > 0))
        cx, cy = self.centre()
        self.cdp.move(cx, cy)
        for _ in range(4):
            self.cdp.wheel(cx, cy, -120)
            time.sleep(0.2)
        time.sleep(0.5)
        s0, e0 = self.probe()["dz"][0]
        self.cdp.drag(cx, cy, cx - 250, cy)
        time.sleep(0.5)
        s1, e1 = self.probe()["dz"][0]
        self.assertGreater(s1, s0, "dragging left should move the window right")
        self.assertAlmostEqual(e1 - s1, e0 - s0, delta=0.6)
        self.shot("panned.png")

    def test_refresh_keeps_zoom_and_chain_choice(self):
        """Clicking 'refresh' runs the same redraw path as the 15 s timer."""
        self.open_chain(self.chain_index(lambda c: c["ai_count"] > 0))
        picked = self.cdp.js("document.getElementById('tl-select').value")
        cx, cy = self.centre()
        self.cdp.move(cx, cy)
        for _ in range(4):
            self.cdp.wheel(cx, cy, -120)
            time.sleep(0.2)
        self.cdp.drag(cx, cy, cx - 200, cy)
        time.sleep(0.5)
        zoom = self.probe()["dz"]
        self.assertLess(zoom[0][1] - zoom[0][0], 95)

        n0 = self.cdp.js(SNAPSHOT_COUNT)
        self.cdp.js("document.getElementById('refresh').click()")
        # a refresh that never happened would make this test pass for the wrong reason
        self.cdp.wait_for("%s > %d" % (SNAPSHOT_COUNT, n0), timeout=10,
                          what="a new /api/snapshot request")
        time.sleep(1.5)  # let the page re-render
        self.assertEqual(self.probe()["dz"], zoom, "refresh reset the user's zoom")
        self.assertEqual(self.cdp.js("document.getElementById('tl-select').value"), picked)

    @unittest.skipUnless(os.environ.get("APTGUARD_UI_SLOW") == "1",
                         "set APTGUARD_UI_SLOW=1 to wait for the real 15 s timer")
    def test_real_15s_timer_keeps_zoom(self):
        self.open_chain(self.chain_index(lambda c: c["ai_count"] > 0))
        cx, cy = self.centre()
        self.cdp.move(cx, cy)
        for _ in range(4):
            self.cdp.wheel(cx, cy, -120)
            time.sleep(0.2)
        time.sleep(0.5)
        zoom = self.probe()["dz"]
        n0 = self.cdp.js(SNAPSHOT_COUNT)
        self.cdp.wait_for("%s > %d" % (SNAPSHOT_COUNT, n0), timeout=25,
                          what="the timer-driven refresh")
        time.sleep(1.5)
        self.assertEqual(self.probe()["dz"], zoom)

    def test_chain_without_any_timestamp_shows_a_message(self):
        idx = self.chain_index(lambda c: not _timed(c))
        self.open_chain(idx)
        self.assertIn("无法绘制", self.probe()["title"])
        self.assertEqual(self.points(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)

# -*- coding: utf-8 -*-
"""Real-browser tests for every tab and the header of the APTGuard web UI.

Same setup as test_timeline_ui (see tests/ui/base.py and that file's docstring for the
environment variables and how to run):

    python -m unittest tests.ui.test_tabs_ui -v

What is checked, per area:
  header     risk chip / mode chip, refresh button, report button (real file written to a
             temp dir), backend error text shown in a toast
  overview   the four number cards match the API, all six charts are drawn and sized
  tabs       one tab active at a time, each section really visible
  alerts     every finding is listed, escaping, response-action button -> confirm dialog
             -> POST with CSRF -> result toast (success, degraded, failure, cancelled)
  topology   graph drawn at real size even though it was built while hidden
  dns        rows match the API, query/response counts, hostile names stay text
  flows      pagination (200 rows per page), prev/next, never renders thousands of rows
  forensics  host info, explained persistence items, backend error shown
  ai         counts, findings, "unavailable" message
  audit      an action shows up with its result flags; HTML in the log stays text
  upload     bad file -> backend error shown; good pcap -> flows grow (own class)

Response actions go to a FakeExecutor, so nothing here ever changes the host.
"""
import json
import os
import re
import time
import unittest

from tests.ui.base import UITestCase, HOSTILE_DOMAIN, HOSTILE_PROC

TABS = ["overview", "alerts", "topology", "dns", "flows", "forensics", "ai", "audit"]
CHARTS = ["chart-timeline", "chart-proto", "chart-ports", "chart-severity",
          "chart-heat", "chart-gauge", "chart-chain-timeline"]


class TestTabsUI(UITestCase):
    EXTRA_FLOWS = 450      # 3 pages of flows
    HOSTILE = True

    @classmethod
    def setUpClass(cls):
        super(TestTabsUI, cls).setUpClass()
        cls.snap = json.loads(__import__("urllib.request", fromlist=["x"]).urlopen(
            cls.url + "api/snapshot?size=1000").read())

    def setUp(self):
        super(TestTabsUI, self).setUp()
        self.load_page()

    # ============================================================== header
    def test_header_chips_match_the_analysis(self):
        risk = self.snap["risk"]
        chip = self.text("#risk-chip")
        self.assertIn(risk["level"], chip)
        self.assertIn(str(int(risk["score"])), chip)
        cls = self.cdp.js("document.getElementById('risk-chip').className")
        self.assertIn("crit" if risk["level"] == "critical" else risk["level"], cls)
        self.assertEqual(self.text("#mode-chip"), "在线查询: 关")  # online lookup off by default

    def test_refresh_button_refetches(self):
        n = "performance.getEntriesByType('resource').filter(function(r){" \
            "return r.name.indexOf('/api/snapshot')>=0;}).length"
        before = self.cdp.js(n)
        self.click("#refresh")
        self.cdp.wait_for("%s > %d" % (n, before), what="a new /api/snapshot request")

    def test_report_button_writes_a_real_report_into_the_reports_dir(self):
        self.click("#report")
        msg = self.toast_text()
        self.assertIn("报告已生成", msg)
        m = re.search(r"报告已生成: (.+\.html)", msg)
        self.assertTrue(m, msg)
        path = m.group(1).strip()
        self.assertTrue(os.path.realpath(path).startswith(
            os.path.realpath(self.cfg["paths"]["reports"])), "report left the reports dir")
        html = open(path, encoding="utf-8").read()
        self.assertIn("APTGuard", html)
        self.assertIn("攻击链时间线", html)
        self.assertTrue(os.path.isfile(path[:-5] + ".json"))

    def test_report_failure_shows_the_backend_message(self):
        self.mock_fetch("/api/report", 500, {"error": "disk full"})
        self.click("#report")
        msg = self.toast_text()
        self.assertIn("报告生成失败", msg)
        self.assertIn("disk full", msg)   # the reason, not just "HTTP 500"

    # ============================================================ overview
    def test_overview_cards_match_the_api(self):
        self.assertEqual(self.text("#alert-count"), str(len(self.snap["findings"])))
        self.assertEqual(self.text("#flow-count"), str(self.snap["flows_total"]))
        self.assertEqual(self.text("#chain-score"), str(self.snap["viz"]["top_chain_score"]))
        self.assertTrue(self.text("#risk-score").startswith(str(int(self.snap["risk"]["score"]))))
        self.assertEqual(self.count("#chains .chain"), len(self.snap["chains"]))

    def test_overview_charts_are_drawn_and_sized(self):
        for cid in CHARTS:
            with self.subTest(chart=cid):
                info = self.cdp.js("""(function(){var el=document.getElementById(%s);
                  var ch=echarts.getInstanceByDom(el); if(!ch) return null;
                  var r=el.getBoundingClientRect(), o=ch.getOption();
                  return {w:Math.round(r.width), h:Math.round(r.height),
                          n:(o.series||[]).reduce(function(a,s){return a+((s.data||[]).length);},0)};})()"""
                                   % json.dumps(cid))
                self.assertIsNotNone(info, "no chart instance")
                self.assertGreater(info["w"], 100)
                self.assertGreater(info["h"], 100)
                self.assertGreater(info["n"], 0, "chart has no data")

    def test_overview_chart_data_matches_the_api(self):
        viz = self.snap["viz"]
        n = self.cdp.js("""(function(){var g=function(id){return echarts.getInstanceByDom(
            document.getElementById(id)).getOption();};
          return {proto:g('chart-proto').series[0].data.length,
                  ports:g('chart-ports').series[0].data.length,
                  gauge:g('chart-gauge').series[0].data[0].value,
                  sev:g('chart-severity').series[0].data.length};})()""")
        self.assertEqual(n["proto"], len(viz["proto"]))
        self.assertEqual(n["ports"], len(viz["top_ports"]))
        self.assertEqual(n["sev"], len(viz["severity"]))
        self.assertEqual(n["gauge"], viz["top_chain_score"])

    # ================================================================ tabs
    def test_each_tab_shows_exactly_one_section(self):
        for name in TABS:
            with self.subTest(tab=name):
                self.open_tab(name)
                active = self.cdp.js("Array.prototype.map.call(document.querySelectorAll"
                                     "('.tab.active'), function(e){return e.id;})")
                self.assertEqual(active, ["tab-%s" % name])
                btns = self.cdp.js("Array.prototype.map.call(document.querySelectorAll"
                                   "('#tabs button.active'), function(e){return e.dataset.tab;})")
                self.assertEqual(btns, [name])
                visible = self.cdp.js("document.getElementById('tab-%s').offsetParent !== null"
                                      % name)
                self.assertTrue(visible)

    # ============================================================== alerts
    def test_alerts_lists_every_finding_with_attack_info(self):
        self.open_tab("alerts")
        self.assertEqual(self.count("#alerts .finding"), len(self.snap["findings"]))
        first = self.snap["findings"][0]
        self.assertIn(first["title"], self.text("#alerts"))
        self.assertIn(first["attack"]["id"], self.text("#alerts"))

    def _first_action(self):
        for f in self.snap["findings"]:
            if f.get("actions"):
                return f, f["actions"][0]
        self.skipTest("demo data has no finding with a response action")

    def _click_action(self, finding, idx=0):
        self.open_tab("alerts")
        self.click("#alerts button[data-fid='%s'][data-ai='%d']" % (finding["id"], idx))

    def test_action_button_asks_first_and_shows_what_it_will_do(self):
        f, act = self._first_action()
        self.cdp.dialog_policy = "dismiss"
        self._click_action(f)
        self.cdp.wait_for("true", timeout=1)
        time.sleep(0.8)
        self.assertEqual(len(self.cdp.dialogs), 1)
        asked = self.cdp.dialogs[0]
        self.assertIn(act["type"], asked)                 # names the action
        self.assertIn(json.dumps(act["params"]).replace(" ", ""), asked.replace(" ", ""))
        self.assertEqual(self.executor.calls, [], "cancelled prompt must send nothing")

    def test_confirmed_action_posts_once_with_confirm_and_shows_success(self):
        f, act = self._first_action()
        self.cdp.dialog_policy = "accept"
        self._click_action(f)
        msg = self.toast_text()
        self.assertIn("处置成功", msg)
        self.assertEqual(len(self.executor.calls), 1)
        call = self.executor.calls[0]
        self.assertEqual(call["type"], act["type"])
        self.assertEqual(call["params"], act["params"])
        self.assertTrue(call["confirm"])
        self.assertEqual(call["actor"], "web")

    def test_degraded_and_failed_results_are_not_shown_as_plain_success(self):
        f, act = self._first_action()
        self.executor.results[act["type"]] = {
            "ok": True, "degraded": True, "fallback_action": "disable_service",
            "output": "delete failed; disabled instead"}
        self._click_action(f)
        msg = self.toast_text()
        self.assertIn("已降级", msg)
        self.assertIn("disable_service", msg)

        self.cdp.js("document.getElementById('toast').style.display='none';"
                    "document.getElementById('toast').textContent='';")
        self.executor.results[act["type"]] = {"ok": False, "output": "access denied"}
        self._click_action(f)
        msg = self.toast_text()
        self.assertIn("处置失败", msg)
        self.assertIn("access denied", msg)
        red = self.cdp.js("document.getElementById('toast').style.borderColor")
        self.assertTrue(red, "failure toast should be highlighted")

    def test_action_request_without_csrf_token_is_refused_by_the_server(self):
        # what the page sends must carry the token; prove the server rejects it without
        self.mock_fetch("/api/__none__", 200, {})
        out = self.cdp.js("""fetch('/api/execute', {method:'POST',
            headers:{'Content-Type':'application/json'},
            body: JSON.stringify({type:'block_ip_out', params:{ip:'203.0.113.1'}, confirm:true})
          }).then(function(r){return r.status;})""")
        self.assertEqual(out, 403)
        self.assertEqual(self.executor.calls, [])

    # ============================================================ topology
    def test_topology_graph_is_drawn_at_real_size(self):
        self.open_tab("topology")
        topo = self.snap["viz"]["topology"]
        info = self.cdp.js("""(function(){var el=document.getElementById('chart-topo');
          var ch=echarts.getInstanceByDom(el), r=el.getBoundingClientRect();
          var s=ch.getOption().series[0];
          return {w:Math.round(r.width), h:Math.round(r.height),
                  cw:ch.getWidth(), ch:ch.getHeight(), nodes:s.data.length,
                  links:s.links.length, type:s.type};})()""")
        self.assertEqual(info["type"], "graph")
        # built while the tab was hidden; must still end up full size once shown
        self.assertGreater(info["cw"], 300)
        self.assertGreater(info["ch"], 300)
        self.assertEqual(info["nodes"], len(topo["nodes"]))
        self.assertEqual(info["links"], len(topo["links"]))
        self.shot("topology.png", "#chart-topo")

    def test_topology_layout_not_reset_by_refresh(self):
        self.open_tab("topology")
        sig = lambda: self.cdp.js("""(function(){var ch=echarts.getInstanceByDom(
          document.getElementById('chart-topo')); return ch.getOption().series[0].data.length;})()""")
        before = sig()
        self.click("#refresh")
        time.sleep(1.5)
        self.assertEqual(sig(), before)

    # ================================================================== dns
    def test_dns_rows_match_the_api(self):
        self.open_tab("dns")
        rows = self.snap["dns"]
        self.assertEqual(self.count("#dns-table tbody tr"), len(rows))
        evil = next(r for r in rows if r["domain"] == "evil-c2.example")
        cells = self.cdp.js("""(function(){var out=null;
          document.querySelectorAll('#dns-table tbody tr').forEach(function(tr){
            var t=tr.children; if(t[0].textContent==='evil-c2.example')
              out=Array.prototype.map.call(t,function(c){return c.textContent;});});
          return out;})()""")
        self.assertIsNotNone(cells)
        self.assertEqual(int(cells[1]), evil["queries"])
        self.assertEqual(int(cells[2]), evil["responses"])
        self.assertIn("203.0.113.66", cells[4])

    def test_dns_queries_and_responses_are_counted_separately(self):
        self.open_tab("dns")
        cells = self.cdp.js("""(function(){var out=null;
          document.querySelectorAll('#dns-table tbody tr').forEach(function(tr){
            var t=tr.children; if(t[0].textContent==='www.example.com')
              out=[t[1].textContent,t[2].textContent];});return out;})()""")
        self.assertEqual(cells, ["1", "1"])  # one query, one response: not 2/0, not 2/2

    # ================================================================ flows
    def test_flows_are_paged_and_never_dump_everything(self):
        self.open_tab("flows")
        total = self.snap["flows_total"]
        self.assertGreater(total, 400)
        rows = self.count("#flow-table tbody tr")
        self.assertEqual(rows, 200)                       # page size, not `total`
        self.assertLess(rows, total)
        pager = self.text("#flow-pager")
        pages = -(-total // 200)
        self.assertIn("第 1 / %d 页" % pages, pager)
        self.assertIn("共 %d 条" % total, pager)

    def test_flows_next_and_previous_page(self):
        self.open_tab("flows")
        first_before = self.cdp.js("document.querySelector('#flow-table tbody tr').innerText")
        self.click("#next")
        self.cdp.wait_for("document.getElementById('flow-pager').innerText.indexOf('第 2 /')>=0",
                          what="page 2")
        time.sleep(0.5)
        first_p2 = self.cdp.js("document.querySelector('#flow-table tbody tr').innerText")
        self.assertNotEqual(first_before, first_p2)
        self.click("#prev")
        self.cdp.wait_for("document.getElementById('flow-pager').innerText.indexOf('第 1 /')>=0",
                          what="page 1")
        time.sleep(0.5)
        self.assertEqual(self.cdp.js("document.querySelector('#flow-table tbody tr').innerText"),
                         first_before)

    def test_flows_last_page_has_the_remainder_and_next_does_not_overrun(self):
        self.open_tab("flows")
        total = self.snap["flows_total"]
        pages = -(-total // 200)
        for _ in range(pages + 2):                        # press next more than needed
            self.click("#next")
            time.sleep(0.45)
        self.assertIn("第 %d / %d 页" % (pages, pages), self.text("#flow-pager"))
        self.assertEqual(self.count("#flow-table tbody tr"), total - 200 * (pages - 1))

    # ============================================================== escaping
    def test_hostile_names_are_shown_as_text_not_run(self):
        self.open_tab("dns")
        self.assertIsNone(self.cdp.js("window.__xss_dns"), "script ran from a DNS name")
        self.assertEqual(self.count("#dns-table img"), 0)
        self.assertIn(HOSTILE_DOMAIN, self.text("#dns-table"))   # visible as plain text
        self.open_tab("flows")
        # the hostile-process flow may not be on page 1; walk the pages
        found = False
        for _ in range(4):
            if HOSTILE_PROC in (self.text("#flow-table") or ""):
                found = True
                break
            self.click("#next")
            time.sleep(0.5)
        self.assertTrue(found, "hostile process name never rendered as text")
        self.assertEqual(self.count("#flow-table img"), 0)
        self.assertIsNone(self.cdp.js("window.__xss_flow"), "script ran from a process name")

    # ============================================================ forensics
    def test_forensics_shows_host_and_explained_persistence_items(self):
        self.open_tab("forensics")
        self.cdp.wait_for("document.getElementById('forensics').innerText.length>50",
                          what="forensics content")
        body = self.text("#forensics")
        self.assertNotIn("本机无 Windows 取证数据", body)     # demo data IS available
        self.assertIn("WIN-DEMO", body)
        for label in ("这是什么", "为什么可疑", "不处理会怎样", "删错会怎样", "如何自查"):
            self.assertIn(label, body)
        self.assertGreaterEqual(self.count("#forensics .finding"), 1)
        self.assertGreaterEqual(self.count("#forensics details"), 1)

    def test_forensics_backend_error_is_shown_with_its_reason(self):
        self.mock_fetch("/api/forensics", 500, {"error": "wevtutil timed out"})
        self.click("#tabs button[data-tab=forensics]")
        msg = self.toast_text()
        self.assertIn("取证加载失败", msg)
        self.assertIn("wevtutil timed out", msg)

    # ==================================================================== ai
    def test_ai_tab_counts_and_findings_match_the_api(self):
        self.open_tab("ai")
        api = self.api("/api/ai")
        self.cdp.wait_for("document.getElementById('ai-findings').innerText.length>20",
                          what="ai findings")
        summary = self.text("#ai-summary")
        self.assertIn("已扫描 AI 会话事件 %d 条" % api["event_count"], summary)
        self.assertIn("内置 %d" % api["rule_stats"]["builtin"], summary)
        self.assertIn("不外传", summary)
        self.assertEqual(self.count("#ai-findings .finding"), len(api["findings"]))
        self.assertIn("ATLAS", self.text("#ai-findings"))

    def test_ai_tab_says_so_when_scanning_is_unavailable(self):
        self.mock_fetch("/api/ai", 200, {"available": False, "reason": "disabled by config",
                                         "stats": {}, "event_count": 0, "rule_stats": {},
                                         "findings": []})
        self.open_tab("ai")
        self.cdp.wait_for("document.getElementById('ai-summary').innerText.length>3")
        self.assertIn("不可用", self.text("#ai-summary"))
        self.assertIn("disabled by config", self.text("#ai-summary"))
        self.assertIn("未发现 AI 会话风险", self.text("#ai-findings"))

    # ================================================================ audit
    def test_audit_lists_an_action_with_its_result_flags(self):
        f, act = self._first_action()
        self.executor.results[act["type"]] = {"ok": True, "degraded": True, "elevated": True,
                                              "output": "blanked instead of deleted"}
        self._click_action(f)
        self.toast_text()
        self.open_tab("audit")
        self.cdp.wait_for("document.querySelectorAll('#audit-table tbody tr').length>0",
                          what="audit rows")
        row = self.cdp.js("""(function(){var tr=document.querySelector('#audit-table tbody tr');
          return Array.prototype.map.call(tr.children,function(c){return c.textContent;});})()""")
        self.assertEqual(row[1], act["type"])
        self.assertEqual(row[3], "成功")
        self.assertEqual(row[4], "是")        # elevated
        self.assertEqual(row[5], "是")        # degraded
        self.assertIn("blanked instead of deleted", row[6])

    def test_every_field_from_the_backend_is_shown_as_text(self):
        """Chains, DNS rows, flows and alerts: markup in any field must not become elements."""
        X = "<img src=x id=pwn onerror=window.__pwn=1>"
        body = json.loads(json.dumps(self.snap))
        body["chains"] = [{"score": 9, "confidence": "high", "stages": [X], "processes": [X],
                           "entities": [X], "titles": [X]}]
        body["dns"] = [{"domain": X, "queries": 1, "responses": 1, "qtypes": [X], "ips": [X],
                        "scope": X, "nxdomain": 0}]
        body["flows_page"] = [{"local_ip": X, "remote_ip": X, "proto": X, "remote_port": 1, "packets": 1,
                               "bytes": 1, "bytes_out": 1, "process": X, "ioc": False, "tags": [X]}]
        body["flows_total"] = 1
        f = dict(body["findings"][0]) if body["findings"] else {}
        f.update({"id": "1'>" + X, "severity": X, "title": X, "description": X, "evidence": [X],
                  "recommendation": X, "source": X, "attack": {"id": X, "name": X, "tactic": X},
                  "actions": [{"type": "t", "desc": X, "params": {}}]})
        body["findings"] = [f]
        self.mock_fetch("/api/snapshot", 200, body)
        self.cdp.js("document.getElementById('refresh').click()")
        self.cdp.wait_for("document.querySelectorAll('#flow-table tbody tr').length==1", what="mocked flows")
        time.sleep(0.4)
        self.assertEqual(self.count("img#pwn"), 0)
        self.assertFalse(self.cdp.js("!!window.__pwn"))
        self.unmock_fetch()

    def test_a_live_capture_that_did_not_start_is_explained(self):
        body = json.loads(json.dumps(self.snap))
        body["capture"] = dict(body.get("capture") or {}, live_error="Permission denied: bpf")
        self.mock_fetch("/api/snapshot", 200, body)
        self.cdp.js("document.getElementById('refresh').click()")
        self.assertIn("Permission denied", self.toast_text())
        self.unmock_fetch()

    def test_a_non_json_error_page_is_reported_not_swallowed(self):
        self.cdp.js("""window.__origFetch = window.__origFetch || window.fetch;
          window.fetch = function(u,o){ return String(u).indexOf('/api/forensics')>=0 ?
            Promise.resolve(new Response('<html>502</html>', {status: 502})) : window.__origFetch(u,o); }""")
        self.open_tab("forensics")
        self.assertIn("HTTP 502", self.toast_text())
        self.unmock_fetch()

    def test_audit_html_in_the_log_stays_text(self):
        self.audit.record({"ts": int(time.time()), "actor": "t", "action": "<i>act</i>",
                           "params": {"x": "<img src=x onerror=window.__xss_audit=1>"},
                           "ok": False, "elevated": False, "degraded": False,
                           "output": "<script>window.__xss_audit=1</script>"})
        self.open_tab("audit")
        self.cdp.wait_for("document.querySelectorAll('#audit-table tbody tr').length>0")
        self.assertIsNone(self.cdp.js("window.__xss_audit"), "script ran from the audit log")
        self.assertEqual(self.count("#audit-table img, #audit-table script, #audit-table i"), 0)
        self.assertIn("<script>window.__xss_audit=1</script>", self.text("#audit-table"))

    # ============================================================== upload
    def test_upload_of_a_bad_file_shows_the_backend_reason_and_changes_nothing(self):
        bad = os.path.join(self.tmp, "not_a_pcap.pcap")
        with open(bad, "wb") as fh:
            fh.write(b"this is definitely not a pcap file\n" * 20)
        before = self.api("/api/snapshot?size=1")["flows_total"]
        doc = self.cdp.call("DOM.getDocument")["root"]["nodeId"]
        node = self.cdp.call("DOM.querySelector", nodeId=doc, selector="#pcapfile")["nodeId"]
        self.cdp.call("DOM.setFileInputFiles", files=[bad], nodeId=node)
        msg = self.toast_text(timeout=10)
        self.assertIn("导入失败", msg)
        self.assertGreater(len(msg), len("导入失败: ") + 3)   # carries a reason, not just a code
        self.assertEqual(self.api("/api/snapshot?size=1")["flows_total"], before)


class TestUploadUI(UITestCase):
    """Own server: a good upload adds flows, which would disturb the other tests."""

    def test_good_pcap_adds_flows_and_updates_the_page(self):
        try:
            from scapy.all import wrpcap, Ether, IP, TCP
        except Exception:
            self.skipTest("scapy not installed")
        pkts = [Ether() / IP(src="10.9.9.9", dst="1.2.3.4") / TCP(sport=50000 + i, dport=443)
                for i in range(5)]
        good = os.path.join(self.tmp, "ok.pcap")
        wrpcap(good, pkts)
        self.load_page()
        before = self.api("/api/snapshot?size=1")["flows_total"]
        doc = self.cdp.call("DOM.getDocument")["root"]["nodeId"]
        node = self.cdp.call("DOM.querySelector", nodeId=doc, selector="#pcapfile")["nodeId"]
        self.cdp.call("DOM.setFileInputFiles", files=[good], nodeId=node)
        msg = self.toast_text(timeout=10)
        self.assertIn("已导入 5 个报文", msg)
        self.cdp.wait_for("document.getElementById('flow-count').textContent==%s"
                          % json.dumps(str(before + 5)), what="flow count to grow by 5")
        self.assertEqual(self.api("/api/snapshot?size=1")["flows_total"], before + 5)
        # the uploaded file went to the configured uploads dir, not the repository
        saved = os.listdir(self.cfg["paths"]["uploads"])
        self.assertEqual(len(saved), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)

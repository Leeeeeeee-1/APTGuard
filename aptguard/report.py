# -*- coding: utf-8 -*-
"""Single-file, self-contained HTML + JSON incident report."""
import json
import os
import time

from . import correlation, util


def build_json(result, flows, dns_rows, forensics, lineage_rows):
    # the per-packet timestamp samples are for the detectors, not for a reader: leave them out
    top_flows = [{k: v for k, v in f.items() if k != "ts_samples"}
                 for f in sorted(flows, key=lambda f: f["bytes"], reverse=True)[:50]]
    return {
        "generated_at": int(time.time()),
        "generated_at_str": time.strftime("%Y-%m-%d %H:%M:%S"),
        "stats": result["stats"],
        "risk": result["risk"],
        "findings": result["findings"],
        "chains": result["chains"],
        "chain_timelines": correlation.chain_timelines(result["findings"], result["chains"]),
        "top_flows": top_flows,
        "dns": dns_rows,
        "lineage": lineage_rows,
        "system": _system_summary(forensics),
    }


def _system_summary(f):
    if not f:
        return {"available": False}
    return {
        "available": f.get("available", False),
        "host": f.get("host"),
        "events_summary": f.get("events_summary"),
        "run_keys": len(f.get("run_keys", [])),
        "scheduled_tasks": len(f.get("scheduled_tasks", [])),
        "services": len(f.get("services", [])),
        "errors": {k: v for k, v in f.items() if k.startswith("system_error")},
    }


SEV_COLOR = {"critical": "#b00020", "high": "#d84315", "medium": "#f9a825",
             "low": "#2e7d32", "info": "#616161"}



SRC_LABEL = {"network": "网络", "dns": "DNS", "system": "系统", "sysmon": "Sysmon",
             "ai": "AI 会话", "correlation": "联动", "aitool": "AI 工具", "internal": "内部"}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _fmt_t(t, with_date):
    return time.strftime("%m-%d %H:%M:%S" if with_date else "%H:%M:%S", time.localtime(t))


def timeline_html(tl, index, max_events=40):
    """One attack chain as a self-contained SVG plus a numbered legend table.

    AI-session findings are diamonds, everything else circles; a hollow dashed marker
    means the finding had no timestamp of its own and was pinned to the chain start.
    Every external string goes through html_escape.
    """
    esc = util.html_escape
    head = ("<h3>攻击链 #%d · 评分 %s · 来源 %s%s</h3>" % (
        index, esc(tl["score"]), esc("/".join(SRC_LABEL.get(x, x) for x in tl["sources"])),
        (" · 含 AI 风险 %d 条" % tl["ai_count"]) if tl["ai_count"] else ""))
    timed = [e for e in tl["events"] if e.get("time") is not None]
    if not timed:
        return head + "<p>该攻击链没有带时间戳的告警，无法绘制时间线。</p>"
    shown = sorted(timed, key=lambda e: (_SEV_RANK.get(e["severity"], 5), e["title"]))[:max_events]
    shown.sort(key=lambda e: (e["time"], e["title"]))
    lanes = [l for l in tl["lanes"] if any(e["tactic"] == l for e in shown)]
    t0, t1 = shown[0]["time"], shown[-1]["time"]
    with_date = (t1 - t0) > 86400
    W, left, right, top, lane_h = 960, 96, 28, 30, 34
    H = top + lane_h * len(lanes) + 34
    span = (t1 - t0) or 1.0

    def X(t):
        if t1 == t0:
            return left + (W - left - right) / 2.0
        return left + 14 + (t - t0) / span * (W - left - right - 28)

    def Y(lane):
        return top + lane_h * lanes.index(lane) + lane_h / 2.0

    o = ["<svg class='tl' viewBox='0 0 %d %d' xmlns='http://www.w3.org/2000/svg' "
         "role='img' aria-label='attack chain timeline'>" % (W, H)]
    for i, lane in enumerate(lanes):
        y = top + lane_h * i
        o.append("<rect x='%d' y='%d' width='%d' height='%d' fill='%s'/>"
                 % (left, y, W - left - right, lane_h, "#f7f7f7" if i % 2 == 0 else "#ffffff"))
        o.append("<text x='%d' y='%.1f' font-size='12' text-anchor='end' fill='#444'>%s</text>"
                 % (left - 8, y + lane_h / 2.0 + 4, esc(lane)))
    for k in range(5):
        t = t0 + span * k / 4.0
        x = X(t) if t1 != t0 else left + (W - left - right) * k / 4.0
        o.append("<line x1='%.1f' y1='%d' x2='%.1f' y2='%d' stroke='#ddd'/>"
                 % (x, top, x, H - 30))
        o.append("<text x='%.1f' y='%d' font-size='10' text-anchor='middle' fill='#666'>%s</text>"
                 % (x, H - 14, esc(_fmt_t(t, with_date))))
    pts = " ".join("%.1f,%.1f" % (X(e["time"]), Y(e["tactic"])) for e in shown)
    o.append("<polyline points='%s' fill='none' stroke='#4f9dff' stroke-width='1' "
             "stroke-dasharray='4,3' opacity='.55'/>" % pts)
    for n, e in enumerate(shown, 1):
        x, y = X(e["time"]), Y(e["tactic"])
        col = SEV_COLOR.get(e["severity"], "#616161")
        est = bool(e.get("estimated"))
        fill = "#ffffff" if est else col
        stroke = "#7b1fa2" if e.get("ai") else (col if est else "#222")
        dash = " stroke-dasharray='3,2'" if est else ""
        r = 9
        if e.get("ai"):
            o.append("<polygon points='%.1f,%.1f %.1f,%.1f %.1f,%.1f %.1f,%.1f' fill='%s' "
                     "stroke='%s' stroke-width='2'%s><title>%s</title></polygon>"
                     % (x, y - r - 2, x + r + 2, y, x, y + r + 2, x - r - 2, y,
                        fill, stroke, dash, esc(e["title"])))
        else:
            o.append("<circle cx='%.1f' cy='%.1f' r='%d' fill='%s' stroke='%s' "
                     "stroke-width='1.5'%s><title>%s</title></circle>"
                     % (x, y, r, fill, stroke, dash, esc(e["title"])))
        o.append("<text x='%.1f' y='%.1f' font-size='9' text-anchor='middle' fill='%s'>%d</text>"
                 % (x, y + 3, col if est else "#fff", n))
    o.append("</svg>")
    rows = []
    for n, e in enumerate(shown, 1):
        rows.append("<tr><td>%d</td><td>%s</td><td>%s%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                    % (n, esc(_fmt_t(e["time"], True)) + (" (推定)" if e.get("estimated") else ""),
                       "&#9670; " if e.get("ai") else "",
                       esc(SRC_LABEL.get(e["source"], e["source"])), esc(e["tactic"]),
                       esc(e["severity"]), esc(e["title"])))
    legend = ("<p class='tl-key'>&#9670; 菱形 = AI 会话风险 &nbsp; &#9679; 圆点 = 其他来源 "
              "&nbsp; 虚线空心 = 无自带时间戳，按链起点推定</p>")
    more = ""
    if len(timed) > len(shown):
        more = "<p class='tl-key'>仅显示最严重的 %d 条，共 %d 条带时间告警。</p>" % (len(shown), len(timed))
    return (head + "<div class='tlwrap'>" + "".join(o) + "</div>" + legend + more +
            "<table class='tltab'><tr><th>#</th><th>时间</th><th>来源</th><th>阶段</th>"
            "<th>严重度</th><th>告警</th></tr>" + "".join(rows) + "</table>")


def build_html(report_json):
    r = report_json
    esc = util.html_escape
    risk = r["risk"]
    parts = []
    parts.append("<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>")
    parts.append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    parts.append("<title>APTGuard 应急报告</title>")
    parts.append("<style>%s</style></head><body>" % _CSS)
    parts.append("<h1>APTGuard 终端 APT 应急报告</h1>")
    parts.append("<p class='meta'>生成时间: %s</p>" % esc(r["generated_at_str"]))

    # 1. risk overview
    parts.append("<section><h2>1. 风险概览</h2>")
    parts.append("<div class='risk risk-%s'>风险等级: %s &nbsp; 评分: %s</div>"
                 % (esc(risk["level"]), esc(risk["level"]), esc(risk["score"])))
    sc = risk["severity_counts"]
    parts.append("<p>告警统计: " + " ".join(
        "%s=%d" % (esc(k), sc.get(k, 0)) for k in ("critical", "high", "medium", "low")) + "</p>")
    st = r["stats"]
    parts.append("<p>会话数: %d &nbsp; 总字节: %d &nbsp; DNS 域名: %d</p></section>"
                 % (st["flow_count"], st["total_bytes"], st["dns_domains"]))

    # 4. findings
    parts.append("<section><h2>2. 告警证据与建议</h2>")
    for f in r["findings"]:
        color = SEV_COLOR.get(f["severity"], "#616161")
        atk = f.get("attack") or {}
        parts.append("<div class='finding'>")
        parts.append("<div class='ftitle' style='border-color:%s'>"
                     "<span class='badge' style='background:%s'>%s</span> %s</div>"
                     % (color, color, esc(f["severity"]), esc(f["title"])))
        parts.append("<div class='desc'>%s</div>" % esc(f["description"]))
        parts.append("<div class='atk'>ATT&CK: %s %s / %s</div>"
                     % (esc(atk.get("id")), esc(atk.get("name")), esc(atk.get("tactic"))))
        parts.append("<ul>" + "".join("<li>%s</li>" % esc(e) for e in f["evidence"]) + "</ul>")
        parts.append("<div class='rec'>处置建议: %s</div>" % esc(f["recommendation"]))
        if f.get("actions"):
            cmds = "; ".join("%s(%s)" % (esc(a["type"]), esc(json.dumps(a["params"], ensure_ascii=False)))
                             for a in f["actions"])
            parts.append("<div class='cmd'>处置命令预览: %s</div>" % cmds)
        parts.append("</div>")
    parts.append("</section>")

    # attack chains
    parts.append("<section><h2>3. 多阶段攻击链</h2>")
    if not r["chains"]:
        parts.append("<p>未关联出两阶段以上的攻击链。</p>")
    for n, c in enumerate(r["chains"], 1):
        procs = c.get("processes") or []
        badge = ""
        if c.get("ai_count"):
            badge = " &nbsp; <span class='aibadge'>含 AI 风险 %d 条</span>" % int(c["ai_count"])
        body = ("<br>阶段: %s<br>关联进程: %s<br>相关实体: %s<br>告警: %s</div>"
                % (esc(" -> ".join(c["stages"])), esc(", ".join(procs[:10]) or "-"),
                   esc(", ".join(c["entities"][:8])), esc("; ".join(c["titles"]))))
        parts.append("<div class='chain'><b>#%d 评分 %s / 置信度 %s</b>%s%s"
                     % (n, esc(c["score"]), esc(c["confidence"]), badge, body))
    tls = r.get("chain_timelines") or []
    if tls:
        parts.append("<h3 style='margin-top:18px'>攻击链时间线</h3>")
        order = [(i, t) for i, t in enumerate(tls, 1) if t["ai_count"]] + \
                [(i, t) for i, t in enumerate(tls, 1) if not t["ai_count"]]
        for i, t in order[:3]:
            parts.append(timeline_html(t, i))
    parts.append("</section>")

    # top flows
    parts.append("<section><h2>4. Top 会话</h2><table><tr><th>本地</th><th>远端</th>"
                 "<th>协议/端口</th><th>字节</th><th>出站</th><th>进程</th></tr>")
    for f in r["top_flows"][:30]:
        parts.append("<tr><td>%s</td><td>%s</td><td>%s/%s</td><td>%d</td><td>%d</td><td>%s</td></tr>"
                     % (esc(f["local_ip"]), esc(f["remote_ip"]), esc(f["proto"]),
                        esc(f["remote_port"]), f["bytes"], f["bytes_out"], esc(f.get("process"))))
    parts.append("</table></section>")

    # dns
    parts.append("<section><h2>5. DNS 分析</h2><table><tr><th>域名</th><th>查询</th>"
                 "<th>响应</th><th>IP</th><th>归属</th></tr>")
    for d in r["dns"][:60]:
        parts.append("<tr><td>%s</td><td>%d</td><td>%d</td><td>%s</td><td>%s</td></tr>"
                     % (esc(d["domain"]), d["queries"], d["responses"],
                        esc(", ".join(d["ips"][:4])), esc(d["scope"])))
    parts.append("</table></section>")

    # lineage
    parts.append("<section><h2>6. 持久化项溯源</h2>")
    for row in r["lineage"]:
        ex = row["explain"]
        parts.append("<div class='finding'><b>%s</b> [%s]<ul>%s</ul>"
                     "<div class='explain'>这是什么: %s<br>为什么可疑: %s<br>不处理会怎样: %s<br>"
                     "删错会怎样: %s<br>如何自查: %s</div></div>"
                     % (esc(row["title"]), esc(row["severity"]),
                        "".join("<li>%s</li>" % esc(e) for e in row["evidence"]),
                        esc(ex["what"]), esc(ex["why"]), esc(ex["ignore"]),
                        esc(ex["wrong_delete"]), esc(ex["self_check"])))
    parts.append("</section>")

    # system summary
    sys_s = r["system"]
    parts.append("<section><h2>7. 系统取证摘要</h2>")
    if sys_s.get("available"):
        host = sys_s.get("host") or {}
        parts.append("<p>主机: %s / %s / 管理员: %s</p>"
                     % (esc(host.get("hostname")), esc(host.get("os")), esc(host.get("admin"))))
        ev = sys_s.get("events_summary") or {}
        parts.append("<p>事件: 失败登录 %s, 新建账户 %s, 日志清除 %s</p>"
                     % (esc(ev.get("failed_logons")), esc(ev.get("new_accounts")),
                        esc(ev.get("audit_cleared"))))
    else:
        parts.append("<p>本机未提供 Windows 取证数据(可能在非 Windows 平台运行)。</p>")
    if sys_s.get("errors"):
        parts.append("<p class='err'>采集错误: %s</p>" % esc(json.dumps(sys_s["errors"], ensure_ascii=False)))
    parts.append("</section>")

    # embedded JSON (safe)
    parts.append("<section><h2>附: 结构化 JSON</h2>")
    parts.append("<script type='application/json' id='report-data'>%s</script>"
                 % util.json_for_script(r))
    # the data is embedded once (above); the readable copy is built from it on demand instead of being
    # written a second time, which doubled the size of every report
    parts.append("<details id='rawbox'><summary>展开原始 JSON</summary><pre id='raw'></pre></details></section>")
    parts.append("<script>document.getElementById('rawbox').addEventListener('toggle',function(){"
                 "var p=document.getElementById('raw');if(!p.textContent){p.textContent=JSON.stringify("
                 "JSON.parse(document.getElementById('report-data').textContent),null,2);}});</script>")

    parts.append("<footer>APTGuard 本地生成 · 风险信号非恶意定论 · 请结合人工研判</footer>")
    parts.append("</body></html>")
    return "".join(parts)


_CSS = """
body{font-family:Segoe UI,Microsoft YaHei,Arial,sans-serif;max-width:1000px;margin:20px auto;
padding:0 16px;color:#1b1b1b;background:#fafafa;line-height:1.5}
h1{font-size:22px}h2{font-size:17px;border-bottom:2px solid #ddd;padding-bottom:4px}
.meta{color:#666}
.risk{display:inline-block;padding:8px 14px;border-radius:6px;color:#fff;font-weight:bold}
.risk-critical{background:#b00020}.risk-high{background:#d84315}.risk-medium{background:#f9a825;color:#111}
.risk-low{background:#2e7d32}.risk-info{background:#616161}
.finding{border:1px solid #e0e0e0;border-radius:6px;padding:10px;margin:8px 0;background:#fff}
.ftitle{font-weight:bold;border-left:5px solid #999;padding-left:8px}
.badge{color:#fff;padding:1px 6px;border-radius:4px;font-size:12px;margin-right:6px}
.atk{color:#555;font-size:13px}.rec{color:#00695c;margin-top:4px}
.cmd{font-family:Consolas,monospace;font-size:12px;background:#f3f3f3;padding:4px;margin-top:4px;
border-radius:4px;word-break:break-all}
.explain{background:#f1f8e9;border-radius:4px;padding:8px;margin-top:6px;font-size:13px;color:#33691e}
.chain{border:1px dashed #b00020;border-radius:6px;padding:8px;margin:6px 0;background:#fff3f3}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{border:1px solid #ddd;padding:4px 6px;text-align:left}
th{background:#eee}.err{color:#b00020}pre{background:#111;color:#0f0;padding:10px;overflow:auto;font-size:11px}
svg.tl{width:100%;height:auto;background:#fff;border:1px solid #e0e0e0;border-radius:6px}
.tlwrap{margin:6px 0}.tl-key{color:#555;font-size:12px;margin:4px 0}
.tltab td:first-child{text-align:right}.aibadge{background:#7b1fa2;color:#fff;padding:1px 6px;border-radius:4px;font-size:12px}
h3{font-size:15px;margin:14px 0 4px}
footer{margin-top:30px;color:#888;font-size:12px;border-top:1px solid #ddd;padding-top:8px}
"""


def write_report(result, flows, dns_rows, forensics, lineage_rows, html_path, json_path):
    rj = build_json(result, flows, dns_rows, forensics, lineage_rows)
    html = build_html(rj)
    _write_atomic(html_path, html)
    _write_atomic(json_path, json.dumps(rj, ensure_ascii=False, indent=2, default=str))
    return html_path, json_path


def _write_atomic(path, text):
    """Write to a temporary file in the same folder and move it into place, so a report that is being
    read (or a crash half way) never sees a half-written file."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)

/* APTGuard frontend. Shows backend errors (not just status codes), paginates
   flows, slows polling in background tabs, keeps topology layout stable. */
(function () {
  "use strict";
  var lastLiveError = null, CSRF = null, charts = {}, lastTopoSig = null, flowPage = 1, polling = null;

  function hasEcharts() { return !!window.echarts && !window.__noEchartsFinal; }

  var toastTimer = null;
  function toast(msg, isErr) {
    var t = document.getElementById("toast");
    if (toastTimer) { clearTimeout(toastTimer); }
    t.textContent = msg;
    t.style.borderColor = isErr ? "var(--crit)" : "var(--line)";
    t.style.display = "block";
    toastTimer = setTimeout(function () { t.style.display = "none"; }, 4000);
  }

  function api(path, opts) {
    opts = opts || {};
    opts.headers = opts.headers || {};
    if (opts.method === "POST") {
      opts.headers["Content-Type"] = "application/json";
      opts.headers["X-CSRF-Token"] = CSRF;
    }
    var ctrl = new AbortController();
    var timer = setTimeout(function () { ctrl.abort(); }, 30000);
    opts.signal = ctrl.signal;
    return fetch(path, opts).then(function (r) {
      clearTimeout(timer);
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) { throw new Error(j.error || ("HTTP " + r.status)); }
        return j;
      });
    }, function (e) {
      clearTimeout(timer);
      throw new Error(e && e.name === "AbortError" ? "请求超时(30 秒)" : (e && e.message) || "网络错误");
    });
  }

  function sev(s) {
    return s === "critical" ? "crit" : s;
  }

  // ---- rendering ----
  function renderOverview(d) {
    document.getElementById("risk-score").textContent = d.risk.score + " (" + d.risk.level + ")";
    document.getElementById("alert-count").textContent = d.findings.length;
    document.getElementById("flow-count").textContent = d.flows_total;
    document.getElementById("chain-score").textContent = d.viz.top_chain_score;
    var chip = document.getElementById("risk-chip");
    chip.textContent = "风险: " + d.risk.level + " " + d.risk.score;
    chip.className = "chip " + sev(d.risk.level);
    renderChains(d.chains);
    var cp = d.capture || {};
    if (cp.live_error && cp.live_error !== lastLiveError) {       // say once why no live traffic appears
      lastLiveError = cp.live_error;
      toast("实时抓包没有启动: " + cp.live_error + "(Windows 需要 Npcap 和管理员权限)", true);
    }
    if (hasEcharts()) { renderCharts(d.viz); }
  }

  function renderChains(chains) {
    var el = document.getElementById("chains");
    if (!chains.length) { el.innerHTML = "<p class='hint'>未关联出两阶段以上攻击链。</p>"; return; }
    el.innerHTML = chains.map(function (c) {
      var procs = (c.processes || []).slice(0, 10).join(", ") || "-";
      return "<div class='chain'><b>评分 " + c.score + " · 置信度 " + c.confidence +
        "</b><br>阶段: " + escapeHtml(c.stages.join(" → ")) +
        "<br>关联进程: " + escapeHtml(procs) +
        "<br>实体: " + escapeHtml(c.entities.slice(0, 8).join(", ")) +
        "<br>告警: " + escapeHtml(c.titles.join("; ")) + "</div>";
    }).join("");
  }

  function renderAlerts(findings) {
    var el = document.getElementById("alerts");
    if (!findings.length) { el.innerHTML = "<p class='hint'>未发现告警。</p>"; return; }
    el.innerHTML = findings.map(function (f) {
      var acts = (f.actions || []).map(function (a, i) {
        return "<button data-fid='" + escapeHtml(f.id) + "' data-ai='" + i + "'>" +
          escapeHtml(a.desc || a.type) + "</button>";
      }).join("");
      var atk = f.attack || {};
      return "<div class='finding " + escapeHtml(sev(f.severity)) + "'>" +
        "<div class='ft'><span class='badge " + escapeHtml(sev(f.severity)) + "'>" + escapeHtml(f.severity) + "</span>" +
        escapeHtml(f.title) + "</div>" +
        "<div class='atk'>ATT&CK: " + escapeHtml(atk.id) + " " + escapeHtml(atk.name) +
        " / " + escapeHtml(atk.tactic) + " · 来源: " + escapeHtml(f.source) + "</div>" +
        "<div>" + escapeHtml(f.description) + "</div>" +
        "<ul>" + f.evidence.map(function (e) { return "<li>" + escapeHtml(e) + "</li>"; }).join("") + "</ul>" +
        "<div class='rec'>建议: " + escapeHtml(f.recommendation) + "</div>" +
        (acts ? "<div class='act' data-actions='" + encodeURIComponent(JSON.stringify(f.actions)) + "'>" + acts + "</div>" : "") +
        "</div>";
    }).join("");
    el.querySelectorAll(".act button").forEach(function (b) {
      b.addEventListener("click", function () {
        var acts = JSON.parse(decodeURIComponent(b.parentNode.getAttribute("data-actions")));
        var a = acts[parseInt(b.getAttribute("data-ai"), 10)];
        doAction(a);
      });
    });
  }

  function doAction(a) {
    var msg = "确认执行处置?\n\n动作: " + a.type + "\n参数: " + JSON.stringify(a.params) +
      "\n\n此操作会改动系统，且记录到审计日志。";
    if (!window.confirm(msg)) { return; }
    api("/api/execute", { method: "POST", body: JSON.stringify({ type: a.type, params: a.params, confirm: true }) })
      .then(function (r) {
        var s = r.ok ? "成功" : "失败";
        if (r.degraded) { s += "(已降级: " + (r.fallback_action || "") + ")"; }
        toast("处置" + s + ": " + (r.output || ""), !r.ok);
        load();
      })
      .catch(function (e) { toast("处置请求失败: " + e.message, true); });
  }

  function renderDns(rows) {
    var tb = document.querySelector("#dns-table tbody");
    tb.innerHTML = rows.map(function (d) {
      return "<tr><td>" + escapeHtml(d.domain) + "</td><td>" + d.queries + "</td><td>" + d.responses +
        "</td><td>" + escapeHtml(d.qtypes.join(",")) + "</td><td>" + escapeHtml(d.ips.slice(0, 4).join(", ")) +
        "</td><td>" + escapeHtml(d.scope) + "</td><td>" + d.nxdomain + "</td></tr>";
    }).join("");
  }

  function renderFlows(d) {
    var tb = document.querySelector("#flow-table tbody");
    tb.innerHTML = d.flows_page.map(function (f) {
      return "<tr><td>" + escapeHtml(f.local_ip) + "</td><td>" + escapeHtml(f.remote_ip) + "</td><td>" + escapeHtml(f.proto) +
        "</td><td>" + f.remote_port + "</td><td>" + f.packets + "</td><td>" + f.bytes +
        "</td><td>" + f.bytes_out + "</td><td>" + escapeHtml(f.process || "") +
        "</td><td>" + (f.ioc ? "<span class='tag'>IOC</span>" : escapeHtml((f.tags || []).join(","))) + "</td></tr>";
    }).join("");
    var pages = Math.ceil(d.flows_total / d.size) || 1;
    document.getElementById("flow-pager").innerHTML =
      "<button id='prev'>上一页</button> 第 " + d.page + " / " + pages + " 页 (共 " +
      d.flows_total + " 条) <button id='next'>下一页</button>";
    document.getElementById("prev").onclick = function () { if (flowPage > 1) { flowPage--; load(); } };
    document.getElementById("next").onclick = function () { if (flowPage < pages) { flowPage++; load(); } };
  }

  function renderForensics() {
    api("/api/forensics").then(function (r) {
      var f = r.forensics || {}, el = document.getElementById("forensics");
      var html = "";
      if (!f.available) {
        html += "<p class='err'>" + escapeHtml(f.system_error || "本机无 Windows 取证数据") + "</p>";
      }
      Object.keys(f).filter(function (k) { return k.indexOf("system_error") === 0; })
        .forEach(function (k) { html += "<p class='err'>采集错误 " + escapeHtml(k) + ": " + escapeHtml(f[k]) + "</p>"; });
      if (f.host) {
        html += section("主机信息", "<pre>" + escapeHtml(JSON.stringify(f.host, null, 2)) + "</pre>");
      }
      (r.lineage || []).forEach(function (row) {
        var ex = row.explain || {};
        html += "<div class='finding " + escapeHtml(sev(row.severity)) + "'><div class='ft'>" +
          escapeHtml(row.title) + "</div><ul>" +
          row.evidence.map(function (e) { return "<li>" + escapeHtml(e) + "</li>"; }).join("") +
          "</ul><div class='explain'>这是什么: " + escapeHtml(ex.what) + "<br>为什么可疑: " +
          escapeHtml(ex.why) + "<br>不处理会怎样: " + escapeHtml(ex.ignore) +
          "<br>删错会怎样: " + escapeHtml(ex.wrong_delete) + "<br>如何自查: " +
          escapeHtml(ex.self_check) + "</div></div>";
      });
      ["run_keys", "scheduled_tasks", "services", "wmi", "ifeo", "hosts_entries"].forEach(function (k) {
        if (f[k] && f[k].length) {
          html += section(k + " (" + f[k].length + ")",
            "<details><summary>展开</summary><pre>" + escapeHtml(JSON.stringify(f[k], null, 2)) + "</pre></details>");
        }
      });
      el.innerHTML = html || "<p class='hint'>暂无取证数据。</p>";
    }).catch(function (e) { toast("取证加载失败: " + e.message, true); });
  }

  function section(title, body) { return "<h2>" + escapeHtml(title) + "</h2>" + body; }

  function renderAI() {
    api("/api/ai").then(function (r) {
      var s = document.getElementById("ai-summary");
      if (!r.available) {
        s.innerHTML = "AI 会话扫描不可用: " + escapeHtml(r.reason || "无数据");
      } else {
        var st = r.stats || {};
        var rs = r.rule_stats || {};
        s.innerHTML = "已扫描 AI 会话事件 " + r.event_count + " 条 · 规则: 内置 " +
          (rs.builtin || 0) + " + ATR " + (rs.atr || 0) +
          " · 来源: Codex " + (st.codex || 0) + " / Claude " + (st.claude || 0) +
          " / Gemini " + (st.gemini || 0) + " / Cursor " + (st.cursor || 0) +
          " / MCP配置 " + (st.mcp || 0) + " 文件。数据全部本地处理,不外传。";
      }
      var el = document.getElementById("ai-findings");
      if (!r.findings.length) { el.innerHTML = "<p class='hint'>未发现 AI 会话风险。</p>"; return; }
      el.innerHTML = r.findings.map(function (f) {
        var atk = f.attack || {};
        var atlas = atk.atlas ? (" · ATLAS: " + escapeHtml(atk.atlas)) : "";
        return "<div class='finding " + escapeHtml(sev(f.severity)) + "'>" +
          "<div class='ft'><span class='badge " + escapeHtml(sev(f.severity)) + "'>" + escapeHtml(f.severity) +
          "</span>" + escapeHtml(f.title) + "</div>" +
          "<div class='atk'>ATT&CK: " + escapeHtml(atk.id) + " " + escapeHtml(atk.name) +
          " / " + escapeHtml(atk.tactic) + atlas + "</div>" +
          "<ul>" + f.evidence.map(function (e) { return "<li>" + escapeHtml(e) + "</li>"; }).join("") +
          "</ul><div class='rec'>建议: " + escapeHtml(f.recommendation) + "</div></div>";
      }).join("");
    }).catch(function (e) { toast("AI 会话加载失败: " + e.message, true); });
  }

  // ---- AI tools: installed skills / MCP servers, static scan, reversible quarantine ----
  var VERDICT_ZH = { "likely-malicious": "很可能是恶意", suspicious: "可疑", review: "需要看一眼",
    clean: "未发现问题", trusted: "已确认可信" };
  var KIND_ZH = { skill: "技能", mcp_server: "MCP 服务" };
  var atData = null;

  function showPlan(text, isErr) {
    var el = document.getElementById("at-plan");
    el.style.display = "block";
    el.style.borderColor = isErr ? "var(--crit)" : "var(--line)";
    el.textContent = text;
  }

  function runAitoolAction(type, params, label) {
    return api("/api/execute", { method: "POST",
      body: JSON.stringify({ type: type, params: params, confirm: true }) })
      .catch(function (e) { return { ok: false, output: label + "请求失败: " + e.message }; });
  }

  function renderAitools(force) {
    api("/api/aitools" + (force ? "?refresh=1" : "")).then(function (d) {
      atData = d;
      var sum = document.getElementById("at-summary");
      if (!d.enabled) { sum.textContent = "AI 工具扫描已关闭(--no-aitools 或 aitools.enabled=false)"; return; }
      var c = d.counts || {};
      sum.textContent = "共 " + c.items + " 项 · 需要关注 " + c.flagged + " 项 · 已隔离 " + c.quarantined +
        " 项 · 扫描的主目录: " + d.home;
      renderAitoolProblems(d);
      var tb = document.querySelector("#at-table tbody");
      if (!d.items.length) {
        tb.innerHTML = "<tr><td colspan='7' class='hint'>没有找到任何技能或 MCP 服务。</td></tr>";
      } else {
        tb.innerHTML = d.items.map(function (r) {
          var flagged = r.verdict === "likely-malicious" || r.verdict === "suspicious";
          return "<tr data-id='" + escapeHtml(r.id) + "'><td><span class='v " + escapeHtml(r.verdict) + "'>" +
            escapeHtml(VERDICT_ZH[r.verdict] || r.verdict) + "</span></td><td>" + escapeHtml(KIND_ZH[r.kind] || r.kind) +
            "</td><td>" + escapeHtml(r.tool) + "</td><td>" + escapeHtml(r.name) + "</td><td>" + r.n_hits +
            "</td><td class='loc' title='" + escapeHtml(r.location) + "'>" + escapeHtml(r.location) + "</td><td>" +
            "<button data-act='detail'>详情</button><button data-act='preview'>预览隔离</button>" +
            "<button data-act='quarantine' class='" + (flagged ? "danger" : "") + "'>隔离</button>" +
            "<button data-act='pspreview'>查运行中的进程</button>" +
            "<button data-act='checklist'>处置清单</button></td></tr>";
        }).join("");
      }
      var vb = document.querySelector("#at-vault tbody");
      vb.innerHTML = (d.vault || []).length ? d.vault.map(function (m) {
        return "<tr data-vid='" + escapeHtml(m.vault_id) + "'><td>" + new Date(m.time * 1000).toLocaleString() +
          "</td><td>" + escapeHtml(KIND_ZH[m.kind] || m.kind) + "</td><td>" + escapeHtml(m.tool) + "</td><td>" +
          escapeHtml(m.name) + "</td><td class='loc' title='" + escapeHtml(m.original_path || m.config_path) + "'>" +
          escapeHtml(m.original_path || m.config_path) + "</td><td><button data-act='rpreview'>预览还原</button>" +
          "<button data-act='restore'>还原</button><button data-act='pspreview'>查运行中的进程</button>" +
          "<button data-act='vchecklist'>处置清单</button></td></tr>";
      }).join("") : "<tr><td colspan='6' class='hint'>保险库是空的。</td></tr>";
    }).catch(function (e) { toast("AI 工具加载失败: " + e.message, true); });
  }

  // Files that could not be read are not "clean": say so, or their servers just vanish.
  function renderAitoolProblems(d) {
    var el = document.getElementById("at-problems");
    var errs = d.errors || [], warns = d.warnings || [], proj = d.projects || [];
    var html = "";
    if (errs.length) {
      html += "<div class='finding high'><b>有 " + errs.length + " 个配置文件读不出来,里面的 MCP 服务不在下面的列表里:</b><ul>" +
        errs.map(function (e) { return "<li>" + escapeHtml(e) + "</li>"; }).join("") + "</ul></div>";
    }
    if (warns.length) {
      html += "<div class='finding medium'><b>这些文件按宽松格式读取:</b><ul>" +
        warns.map(function (e) { return "<li>" + escapeHtml(e) + "</li>"; }).join("") + "</ul></div>";
    }
    if (proj.length) {
      html += "<p class='hint'>同时检查了 " + proj.length + " 个项目目录里的 MCP 配置和技能: " +
        escapeHtml(proj.slice(0, 5).join(", ")) + (proj.length > 5 ? " …" : "") + "</p>";
    }
    el.innerHTML = html;
  }

  function stopRunning(force) {
    var box = document.getElementById("at-stop");
    var ref = box.getAttribute("data-ref");
    var msg = "确认结束这些进程?\n\n" + document.getElementById("at-plan").textContent.slice(0, 900) +
      "\n\n会先温和地请求退出" + (force ? ",无响应的将被强制结束(可能丢失它还没保存的数据)。" : "。") +
      "\n不会结束 AI 工具本身。";
    if (!window.confirm(msg)) { return; }
    runAitoolAction("aitool_stop_processes", { ref: ref, dry_run: false, force: !!force }, "结束进程").then(function (r) {
      showPlan(r.output || "", !r.ok);
      toast("结束进程" + (r.ok ? "成功" : "未完全成功") + (r.ok ? "" : ": 有进程没有退出"), !r.ok);
      if (r.ok) { box.style.display = "none"; }
      else { box.querySelector("span").textContent = "有进程没有退出。确认无误后可以强制结束。"; }
      box.setAttribute("data-forced", r.ok ? "" : "1");
      document.getElementById("at-stop-force").style.display = r.ok ? "none" : "inline-block";
    });
  }

  function showAitoolDetail(id) {
    var r = (atData.items || []).filter(function (x) { return x.id === id; })[0];
    if (!r) { return; }
    var det = r.detail || {};
    var html = "<h2>" + escapeHtml(r.name) + " · " + escapeHtml(VERDICT_ZH[r.verdict] || r.verdict) + "</h2><div class='hint'>" +
      Object.keys(det).filter(function (k) { return det[k] !== null && det[k] !== undefined && det[k] !== ""; })
        .map(function (k) { return escapeHtml(k) + ": " + escapeHtml(JSON.stringify(det[k])); }).join(" · ") + "</div>";
    html += r.hits.length ? r.hits.map(function (h) {
      var where = r.kind === "mcp_server" ? h.file : h.file + ":" + (h.line || "-");
      return "<div class='hit'><b>[" + escapeHtml(h.severity) + "] " + escapeHtml(h.rule) + "</b> " + escapeHtml(h.title) +
        " <span class='hint'>(" + escapeHtml(where) + ")</span><br><code>" + escapeHtml(h.snippet) + "</code>" +
        (h.note ? " <span class='hint'>" + escapeHtml(h.note) + "</span>" : "") + "</div>";
    }).join("") : "<p class='hint'>没有命中任何规则。</p>";
    (r.notes || []).forEach(function (n) { html += "<div class='hint'>注: " + escapeHtml(n) + "</div>"; });
    document.getElementById("at-detail").innerHTML = html;
  }

  function showChecklist(id) {
    api("/api/aitools/checklist?item_id=" + encodeURIComponent(id)).then(function (cl) {
      document.getElementById("at-checklist").innerHTML = "<h2>处置清单: " + escapeHtml(cl.item) + "</h2>" +
        cl.steps.map(function (s, i) {
          return "<div class='step'><b>" + (i + 1) + ". " + escapeHtml(s.title) + "</b>" +
            (s.manual ? "" : " <span class='hint'>(可由工具辅助)</span>") + "<div class='hint'>" + escapeHtml(s.why) +
            "</div>" + s.commands.map(function (c) { return "<span class='cmd'>" + escapeHtml(c) + "</span>"; }).join("") + "</div>";
        }).join("") + "<p class='hint'>" + escapeHtml(cl.note) + "</p>";
    }).catch(function (e) { toast("处置清单加载失败: " + e.message, true); });
  }

  var atBusy = false;
  function onAitoolClick(ev) {
    var b = ev.target.closest("button[data-act]");
    if (!b || atBusy) { return; }
    var tr = b.closest("tr"), id = tr.getAttribute("data-id"), vid = tr.getAttribute("data-vid"), act = b.getAttribute("data-act");
    if (act === "detail") { showAitoolDetail(id); return; }
    if (act === "checklist") { showChecklist(id); return; }
    if (act === "vchecklist") { showChecklist(vid); return; }
    if (act === "pspreview") {
      var ref = id || vid;
      atBusy = true;
      runAitoolAction("aitool_stop_processes", { ref: ref, dry_run: true }, "查进程").then(function (r) {
        atBusy = false;
        showPlan(r.output || "(无输出)", !r.ok);
        var matches = r.matches || [];
        var box = document.getElementById("at-stop");
        if (!r.ok || !matches.length) { box.style.display = "none"; return; }
        box.style.display = "block";
        box.setAttribute("data-ref", ref);
        box.querySelector("span").textContent = "找到 " + matches.length + " 个运行中的进程(完整命令见上面的预览)。";
      });
      return;
    }
    if (act === "preview" || act === "rpreview") {
      var t = act === "preview" ? "aitool_quarantine" : "aitool_restore";
      var p = act === "preview" ? { item_id: id, dry_run: true } : { vault_id: vid, dry_run: true };
      atBusy = true;
      runAitoolAction(t, p, "预览").then(function (r) { atBusy = false; showPlan(r.output || "(无输出)", !r.ok); });
      return;
    }
    var isQ = act === "quarantine";
    var name = tr.children[3].textContent;
    var msg = (isQ ? "确认隔离「" + name + "」?\n\n" : "确认还原「" + name + "」?\n\n") +
      (isQ ? "它会被停用(技能整体移进保险库 / MCP 条目从配置里摘除),不会被删除,随时可以还原。\n" +
             "建议先点「预览隔离」看清楚会改什么,并先关闭正在运行的 AI 工具。"
           : "会把保险库里的原文放回原位置(先核对哈希;原位置已有东西时会拒绝)。");
    if (!window.confirm(msg)) { return; }
    atBusy = true;
    runAitoolAction(isQ ? "aitool_quarantine" : "aitool_restore",
      isQ ? { item_id: id, dry_run: false } : { vault_id: vid, dry_run: false }, isQ ? "隔离" : "还原")
      .then(function (r) {
        atBusy = false;
        showPlan(r.output || "", !r.ok);
        toast((isQ ? "隔离" : "还原") + (r.ok ? "成功" : "失败") + (r.ok ? "" : ": " + (r.output || "")), !r.ok);
        renderAitools(true);
      });
  }

  function renderAudit() {
    api("/api/audit").then(function (r) {
      var tb = document.querySelector("#audit-table tbody");
      tb.innerHTML = r.entries.slice().reverse().map(function (e) {
        var t = new Date((e.ts || 0) * 1000).toLocaleString();
        return "<tr><td>" + t + "</td><td>" + escapeHtml(e.action) + "</td><td>" +
          escapeHtml(typeof e.params === "object" && e.params !== null ? JSON.stringify(e.params) : e.params) +
          "</td><td>" + (e.ok ? "成功" : "失败") + "</td><td>" +
          (e.elevated ? "是" : "") + "</td><td>" + (e.degraded ? "是" : "") + "</td><td>" +
          escapeHtml((e.output || "").slice(0, 200)) + "</td></tr>";
      }).join("");
    }).catch(function (e) { toast("审计加载失败: " + e.message, true); });
  }

  // ---- charts ----
  function chart(id) {
    if (!charts[id]) { charts[id] = window.echarts.init(document.getElementById(id)); }
    return charts[id];
  }
  function renderCharts(v) {
    chart("chart-timeline").setOption({
      title: { text: "流量时间线", textStyle: { color: "#e6ebf5", fontSize: 13 } },
      tooltip: { trigger: "axis" }, xAxis: { type: "time" }, yAxis: { type: "value" },
      series: [{ type: "line", data: v.timeline.map(function (x) { return [x[0] * 1000, x[1]]; }), smooth: true }]
    });
    chart("chart-proto").setOption({
      title: { text: "协议分布", textStyle: { color: "#e6ebf5", fontSize: 13 } },
      tooltip: {}, series: [{ type: "pie", radius: "60%", data: v.proto }]
    });
    chart("chart-ports").setOption({
      title: { text: "高危端口 Top10", textStyle: { color: "#e6ebf5", fontSize: 13 } },
      tooltip: {}, xAxis: { type: "category", data: v.top_ports.map(function (p) { return p.port; }) },
      yAxis: { type: "value" }, series: [{ type: "bar", data: v.top_ports.map(function (p) { return p.count; }) }]
    });
    chart("chart-severity").setOption({
      title: { text: "严重度分布", textStyle: { color: "#e6ebf5", fontSize: 13 } },
      tooltip: {}, series: [{ type: "pie", radius: ["40%", "65%"], data: v.severity }]
    });
    chart("chart-heat").setOption({
      title: { text: "ATT&CK 战术×严重度", textStyle: { color: "#e6ebf5", fontSize: 13 } },
      tooltip: { position: "top" },
      grid: { height: "55%", top: "18%" },
      xAxis: { type: "category", data: v.attack_heat.tactics, axisLabel: { rotate: 30, fontSize: 10 } },
      yAxis: { type: "category", data: v.attack_heat.severities },
      visualMap: { min: 0, max: 5, calculable: true, orient: "horizontal", left: "center", bottom: 0 },
      series: [{ type: "heatmap", data: v.attack_heat.data, label: { show: true } }]
    });
    chart("chart-gauge").setOption({
      title: { text: "最高攻击链评分", textStyle: { color: "#e6ebf5", fontSize: 13 } },
      series: [{ type: "gauge", max: 100, data: [{ value: v.top_chain_score }] }]
    });
    renderTopo(v.topology);
    renderChainTimeline(v.chain_timelines);
  }

  // ---- attack-chain timeline (AI risk drawn as diamonds) ----
  var SRC_NAMES = { network: "网络", dns: "DNS", system: "系统", sysmon: "Sysmon",
    ai: "AI 会话", correlation: "联动" };
  var SEV_COLOR = { critical: "#ff5370", high: "#ff8a65", medium: "#ffca28",
    low: "#66bb6a", info: "#78909c" };
  var SEV_SIZE = { critical: 20, high: 17, medium: 14, low: 11, info: 9 };
  var tlData = [], tlSelected = null, tlLastSig = null;

  function renderChainTimeline(tls) {
    tlData = tls || [];
    var sel = document.getElementById("tl-select");
    var note = document.getElementById("tl-note");
    var c = chart("chart-chain-timeline");
    if (!tlData.length) {
      sel.innerHTML = ""; sel.removeAttribute("data-sig");
      note.textContent = "当前没有攻击链";
      c.clear();
      return;
    }
    var sig = tlData.map(function (x) { return x.chain_id; }).join(",");
    if (sel.getAttribute("data-sig") !== sig) {
      sel.innerHTML = tlData.map(function (x, i) {
        return "<option value='" + i + "'>#" + (i + 1) + " 评分 " + x.score + " · " +
          x.stages.length + " 阶段" + (x.ai_count ? " · 含 AI 风险 " + x.ai_count + " 条" : "") +
          "</option>";
      }).join("");
      sel.setAttribute("data-sig", sig);
      var def = 0;
      for (var i = 0; i < tlData.length; i++) { if (tlData[i].ai_count > 0) { def = i; break; } }
      var keep = -1;
      tlData.forEach(function (x, idx) { if (x.chain_id === tlSelected) { keep = idx; } });
      sel.value = String(keep >= 0 ? keep : def);
      sel.onchange = function () {
        var cur = tlData[parseInt(sel.value, 10)];
        tlSelected = cur.chain_id;
        drawChainTimeline(cur);
      };
    }
    var cur = tlData[parseInt(sel.value, 10)] || tlData[0];
    tlSelected = cur.chain_id;
    drawChainTimeline(cur);
  }

  function shortTitle(t) {
    t = String(t || "").replace(/^(AI 会话风险|Sysmon):\s*/, "");
    return t.length > 16 ? t.slice(0, 16) + "…" : t;
  }

  function drawChainTimeline(ch) {
    var lanes = ch.lanes || [];
    var timed = ch.events.filter(function (e) { return e.time !== null && e.time !== undefined; });
    var real = timed.filter(function (e) { return !e.estimated; });
    var est = timed.filter(function (e) { return e.estimated; });
    var bits = ["事件 " + ch.event_count, "含 AI " + ch.ai_count];
    if (est.length) { bits.push(est.length + " 条无自带时间戳(灰底区)"); }
    if (ch.untimed) { bits.push(ch.untimed + " 条无任何时间,未绘制"); }
    if (ch.processes && ch.processes.length) { bits.push("关联进程 " + ch.processes.slice(0, 4).join(", ")); }
    document.getElementById("tl-note").textContent = bits.join(" · ");

    if (!timed.length) {
      // nothing can be placed on a time axis: show a message instead of an empty chart
      tlLastSig = null;
      chart("chart-chain-timeline").clear();
      chart("chart-chain-timeline").setOption({ title: { text: "这条攻击链的告警都没有时间戳,无法绘制时间线",
        subtext: "告警列表见上方「攻击链」卡片与「告警」页", left: "center", top: "middle",
        textStyle: { color: "#9aa7bf", fontSize: 14, fontWeight: "normal" },
        subtextStyle: { color: "#78909c" } } }, true);
      return;
    }

    // The page re-fetches every 15 s. Redrawing with notMerge would reset the user's
    // zoom/pan, so skip the redraw when this chain's events are unchanged.
    var sig = ch.chain_id + "|" + ch.events.map(function (e) {
      return e.id + ":" + e.time + ":" + e.estimated;
    }).join(",");
    if (sig === tlLastSig) { return; }
    tlLastSig = sig;

    // x geometry: real events keep their true time; events with no timestamp of their
    // own go in a separate grey band LEFT of the real range, so position there never
    // pretends to be a time. Both ends get padding so markers are not clipped.
    var base = (real.length ? real : timed).map(function (e) { return e.time * 1000; });
    var t0 = Math.min.apply(null, base), t1 = Math.max.apply(null, base);
    var span = t1 - t0;
    var pad = span > 0 ? span * 0.05 : 30000;
    var bandW = est.length ? Math.max(span * 0.14, 8000) : 0;
    var gap = est.length ? pad * 0.6 : 0;
    var bandEnd = t0 - gap, bandStart = bandEnd - bandW;
    var xMin = (est.length ? bandStart : t0) - pad, xMax = t1 + pad;

    var perLane = {};
    est.forEach(function (e) { perLane[e.tactic] = (perLane[e.tactic] || 0) + 1; });
    var seen = {}, dupSeen = {}, placed = {};
    var bucketW = span > 0 ? span / 40 : 1;
    // Where each point is drawn. Points that would land on top of each other get a small
    // vertical offset (the lane is only a category, so the offset carries no meaning).
    timed.forEach(function (e) {
      var li = lanes.indexOf(e.tactic);
      if (e.estimated) {
        var k = (seen[e.tactic] = (seen[e.tactic] || 0) + 1);
        placed[e.id] = { x: bandStart + (k / (perLane[e.tactic] + 1)) * bandW,
          y: li + (k % 2 ? -0.17 : 0.17) };
        return;
      }
      var x = e.time * 1000;
      var key = li + ":" + Math.round((x - t0) / bucketW);
      var d = (dupSeen[key] = (dupSeen[key] || 0) + 1) - 1;
      var off = d === 0 ? 0 : (d % 2 ? 0.2 : -0.2) * Math.ceil(d / 2);
      placed[e.id] = { x: x, y: li + off };
    });

    var showLabels = timed.length <= 10;
    var bySrc = {};
    timed.forEach(function (e) {
      var pt = { e: e, x: placed[e.id].x, y: placed[e.id].y };
      (bySrc[e.source] = bySrc[e.source] || []).push(pt);
    });
    var series = Object.keys(bySrc).map(function (src) {
      var isAi = src === "ai";
      return {
        name: SRC_NAMES[src] || src, type: "scatter", symbol: isAi ? "diamond" : "circle", z: 3,
        data: bySrc[src].map(function (pt) {
          var e = pt.e, col = SEV_COLOR[e.severity] || "#78909c";
          return {
            value: [pt.x, pt.y], ev: e,
            symbolSize: e.estimated ? Math.min(SEV_SIZE[e.severity] || 10, 13)
              : (SEV_SIZE[e.severity] || 10) + (isAi ? 4 : 0),
            itemStyle: e.estimated
              ? { color: "transparent", borderColor: col, borderWidth: 2, borderType: "dashed" }
              : { color: col, borderColor: isAi ? "#c792ea" : "#0f1420", borderWidth: isAi ? 2 : 1 },
            label: { show: showLabels && !e.estimated,
              position: ((pt.x - xMin) / (xMax - xMin)) > 0.72 ? "left" : "right", distance: 8,
              color: "#9aa7bf", fontSize: 10, formatter: shortTitle(e.title) }
          };
        })
      };
    });
    // the dashed path joins only events with a real time, in time order
    var linkData = real.map(function (e) { return [placed[e.id].x, placed[e.id].y]; });
    var linkSeries = {
      name: "链路", type: "line", symbol: "none", silent: true, z: 1, data: linkData,
      lineStyle: { color: "#4f9dff", width: 1, opacity: 0.35, type: "dashed" }
    };
    if (est.length) {
      linkSeries.markArea = {
        silent: true, itemStyle: { color: "rgba(120,144,156,0.14)" },
        label: { show: true, position: "insideTop", color: "#9aa7bf", fontSize: 11,
          formatter: "无自带时间戳(位置为推定)" },
        data: [[{ xAxis: bandStart }, { xAxis: bandEnd }]]
      };
    }
    series.push(linkSeries);

    chart("chart-chain-timeline").setOption({
      tooltip: {
        trigger: "item",
        formatter: function (p) {
          var e = p.data && p.data.ev;
          if (!e) { return ""; }
          return "<b>" + escapeHtml(e.title) + "</b><br>" +
            escapeHtml(SRC_NAMES[e.source] || e.source) + " · " + escapeHtml(e.severity) +
            (e.attack_id ? " · " + escapeHtml(e.attack_id) : "") + "<br>" + escapeHtml(e.tactic) +
            (e.estimated
              ? "<br><i>无自带时间戳,仅属于这条攻击链(位置不代表先后)</i>"
              : "<br>" + new Date(e.time * 1000).toLocaleString());
        }
      },
      legend: { show: false },
      grid: { left: 84, right: 40, top: 20, bottom: 50 },
      xAxis: { type: "time", min: xMin, max: xMax, position: "bottom",
        axisLine: { onZero: false }, axisLabel: { color: "#9aa7bf" },
        splitLine: { show: false } },
      // Points sit on a numeric axis (lane index + small offset) because a category axis
      // rounds fractional positions and would stack overlapping points again. A second,
      // label-only category axis draws the stage names; lane borders come from the grid.
      yAxis: [
        { type: "value", position: "left", min: -0.5, max: lanes.length - 0.5, interval: 1,
          inverse: true, axisLabel: { show: false }, axisTick: { show: false }, axisLine: { show: false },
          splitLine: { show: true, lineStyle: { color: "#30384d" } } },
        { type: "category", position: "left", data: lanes, inverse: true, axisTick: { show: false },
          axisLine: { show: false }, axisLabel: { color: "#9aa7bf" }, splitLine: { show: false } }
      ],
      dataZoom: [{ type: "inside", xAxisIndex: 0 }, { type: "slider", xAxisIndex: 0, height: 16, bottom: 6 }],
      series: series
    }, true);
  }

  function renderTopo(topo) {
    var sig = topo.nodes.length + ":" + topo.links.length;
    var c = chart("chart-topo");
    var cats = [{ name: "host" }, { name: "process" }, { name: "domain" },
      { name: "remote" }, { name: "ioc" }];
    var colorMap = { host: "#4f9dff", process: "#ab47bc", domain: "#ffca28", remote: "#66bb6a", ioc: "#ff5370" };
    c.setOption({
      tooltip: {},
      legend: [{ data: cats.map(function (x) { return x.name; }), textStyle: { color: "#9aa7bf" } }],
      series: [{
        type: "graph", layout: "force",
        roam: true, draggable: true,
        // keep layout stable when data signature unchanged
        force: { repulsion: 120, edgeLength: 80 },
        categories: cats,
        data: topo.nodes.map(function (n) {
          return { name: n.id, category: catIndex(n.category), symbolSize: n.category === "ioc" ? 28 : 18,
            itemStyle: { color: colorMap[n.category] } };
        }),
        links: topo.links,
        label: { show: true, color: "#e6ebf5", fontSize: 10 }
      }]
    }, sig !== lastTopoSig);  // notMerge only when topology actually changed
    lastTopoSig = sig;
  }
  function catIndex(c) { return ["host", "process", "domain", "remote", "ioc"].indexOf(c); }

  function escapeHtml(s) {
    if (s === null || s === undefined) { return ""; }
    return String(s).replace(/[&<>"']/g, function (m) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;" }[m];
    });
  }

  // ---- data loading ----
  var loadSeq = 0;
  function load() {
    var my = ++loadSeq;
    api("/api/snapshot?page=" + flowPage + "&size=200").then(function (d) {
      if (my !== loadSeq) { return; }
      renderOverview(d);
      renderAlerts(d.findings);
      renderDns(d.dns);
      renderFlows(d);
    }).catch(function (e) { toast("分析加载失败: " + e.message, true); });
  }

  function startPolling() {
    stopPolling();
    polling = setInterval(function () {
      if (document.hidden) { return; }           // pause when tab hidden
      var active = document.querySelector("#tabs button.active").getAttribute("data-tab");
      if (active === "overview" || active === "alerts" || active === "flows") { load(); }
    }, 15000);
  }
  function stopPolling() { if (polling) { clearInterval(polling); polling = null; } }

  // ---- wiring ----
  document.querySelectorAll("#tabs button").forEach(function (b) {
    b.addEventListener("click", function () {
      document.querySelectorAll("#tabs button").forEach(function (x) { x.classList.remove("active"); });
      document.querySelectorAll(".tab").forEach(function (x) { x.classList.remove("active"); });
      b.classList.add("active");
      var t = b.getAttribute("data-tab");
      document.getElementById("tab-" + t).classList.add("active");
      if (t === "forensics") { renderForensics(); }
      if (t === "ai") { renderAI(); }
      if (t === "aitools") { renderAitools(false); }
      if (t === "audit") { renderAudit(); }
      Object.keys(charts).forEach(function (k) { charts[k].resize(); });
    });
  });
  document.getElementById("refresh").onclick = load;
  document.getElementById("at-rescan").onclick = function () { renderAitools(true); };
  document.getElementById("at-stop-go").onclick = function () { stopRunning(false); };
  document.getElementById("at-stop-force").onclick = function () { stopRunning(true); };
  document.getElementById("tab-aitools").addEventListener("click", onAitoolClick);
  document.getElementById("report").onclick = function () {
    api("/api/report", { method: "POST", body: "{}" }).then(function (r) { toast("报告已生成: " + r.html); })
      .catch(function (e) { toast("报告生成失败: " + e.message, true); });
  };
  document.getElementById("uploadbtn").onclick = function () {
    document.getElementById("pcapfile").click();
  };
  document.getElementById("pcapfile").onchange = function (ev) {
    var file = ev.target.files[0];
    if (!file) { return; }
    var fd = new FormData(); fd.append("file", file);
    ev.target.value = "";
    fetch("/api/upload", { method: "POST", headers: { "X-CSRF-Token": CSRF }, body: fd })
      .then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (j) {
          if (!r.ok) { throw new Error(j.error || ("HTTP " + r.status)); }
          return j;
        });
      })
      .then(function (j) { toast("已导入 " + j.packets + " 个报文"); load(); })
      .catch(function (e) { toast("导入失败: " + e.message, true); });
  };
  window.addEventListener("resize", function () {
    Object.keys(charts).forEach(function (k) { charts[k].resize(); });
  });

  // ---- init ----
  api("/api/status").then(function (s) {
    CSRF = s.csrf_token;
    var m = document.getElementById("mode-chip");
    m.textContent = s.incident ? "应急模式(离线)" : (s.online_lookup ? "在线查询: 开" : "在线查询: 关");
    load();
    startPolling();
  }).catch(function (e) { toast("初始化失败: " + e.message, true); });
})();

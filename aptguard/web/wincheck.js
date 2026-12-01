/* Windows verification checklist. State lives in localStorage only; nothing is sent anywhere.
   Items come from wincheck-data.js (generated from WINDOWS_TEST.md). */
(function () {
  "use strict";
  var KEY = "aptguard.wincheck.v1";
  var ITEMS = window.WINCHECK || [];
  var LABEL = { todo: "未做", pass: "通过", fail: "失败", skip: "跳过" };
  var state = load();

  function load() {
    try {
      var s = JSON.parse(window.localStorage.getItem(KEY) || "{}");
      return (s && typeof s === "object" && !Array.isArray(s)) ? s : {};
    } catch (e) { return {}; }
  }
  function save() {
    try { window.localStorage.setItem(KEY, JSON.stringify(state)); }
    catch (e) { window.alert("浏览器不让保存结果。请先导出。"); }
  }
  function esc(s) {
    return String(s === null || s === undefined ? "" : s).replace(/[&<>"']/g, function (m) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;" }[m];
    });
  }
  function ent(id) {
    var e = state.items && state.items[id];
    return { st: (e && LABEL[e.st] && e.st) || "todo", note: (e && typeof e.note === "string") ? e.note : "" };
  }
  function setEnt(id, patch) {
    state.items = state.items || {};
    var cur = ent(id);
    state.items[id] = { st: patch.st !== undefined ? patch.st : cur.st,
      note: patch.note !== undefined ? patch.note : cur.note };
    save();
  }

  function counts() {
    var c = { todo: 0, pass: 0, fail: 0, skip: 0 };
    ITEMS.forEach(function (it) { c[ent(it.id).st]++; });
    return c;
  }

  function summary() {
    var c = counts(), done = ITEMS.length - c.todo;
    document.getElementById("wc-progress").textContent = done + " / " + ITEMS.length;
    document.getElementById("wc-counts").textContent = c.pass + " / " + c.fail;
    ["os", "build", "who"].forEach(function (k) {
      var el = document.getElementById("wc-" + k);
      if (document.activeElement !== el) { el.value = (state.env && state.env[k]) || ""; }
    });
  }

  function render() {
    var filter = document.getElementById("wc-filter").value;
    var html = "", last = null;
    ITEMS.forEach(function (it) {
      var e = ent(it.id);
      if (filter !== "all" && e.st !== filter) { return; }
      if (it.group !== last) { html += "<h2 class='wc-group'>" + esc(it.group) + "</h2>"; last = it.group; }
      html += "<div class='wc-item " + e.st + "' data-id='" + it.id + "'>" +
        "<div class='wc-head'><span class='wc-n'>" + it.id + "</span><span class='wc-title'>" + esc(it.title) +
        "</span><span class='wc-st'>" +
        ["pass", "fail", "skip"].map(function (k) {
          return "<button data-st='" + k + "' class='" + k + (e.st === k ? " on" : "") + "'>" + LABEL[k] + "</button>";
        }).join("") + "</span></div>" +
        "<div class='wc-how'>做法: " + esc(it.how) + "</div>" +
        "<div class='wc-exp'>预期: " + esc(it.expect) + "</div>" +
        "<textarea class='wc-note' placeholder='备注(失败时写命令、报错原文、截图名)'>" + esc(e.note) + "</textarea></div>";
    });
    document.getElementById("wc-list").innerHTML = html || "<p class='hint'>这个筛选下没有项目。</p>";
    summary();
  }

  function markdown() {
    var env = state.env || {}, c = counts();
    var out = ["# APTGuard Windows 验证结果", "",
      "- Windows: " + (env.os || "(未填)"), "- 版本/构建: " + (env.build || "(未填)"),
      "- 测试人: " + (env.who || "(未填)"), "- 导出时间: " + new Date().toLocaleString(),
      "- 通过 " + c.pass + " · 失败 " + c.fail + " · 跳过 " + c.skip + " · 未做 " + c.todo, "",
      "| # | 项目 | 结果 | 备注 |", "|---|---|---|---|"];
    ITEMS.forEach(function (it) {
      var e = ent(it.id);
      out.push("| " + it.id + " | " + it.title.replace(/\|/g, "\\|") + " | " + LABEL[e.st] + " | " +
        e.note.replace(/\|/g, "\\|").replace(/\r?\n/g, " ") + " |");
    });
    return out.join("\n") + "\n";
  }

  document.getElementById("wc-list").addEventListener("click", function (ev) {
    var b = ev.target.closest("button[data-st]");
    if (!b) { return; }
    var id = b.closest(".wc-item").getAttribute("data-id");
    var next = b.getAttribute("data-st");
    setEnt(id, { st: ent(id).st === next ? "todo" : next });   // a second click clears it
    render();
  });
  document.getElementById("wc-list").addEventListener("input", function (ev) {
    if (!ev.target.classList.contains("wc-note")) { return; }
    setEnt(ev.target.closest(".wc-item").getAttribute("data-id"), { note: ev.target.value });
  });
  ["os", "build", "who"].forEach(function (k) {
    document.getElementById("wc-" + k).addEventListener("input", function (ev) {
      state.env = state.env || {};
      state.env[k] = ev.target.value;
      save();
    });
  });
  document.getElementById("wc-filter").onchange = render;
  document.getElementById("wc-export").onclick = function () {
    var blob = new Blob([markdown()], { type: "text/markdown;charset=utf-8" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "aptguard_windows_result.md";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  };
  document.getElementById("wc-copy").onclick = function () {
    var out = document.getElementById("wc-out");
    out.textContent = markdown();
    out.style.display = "block";
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(out.textContent).catch(function () {});
    }
  };
  document.getElementById("wc-reset").onclick = function () {
    if (!window.confirm("清空所有结果和备注?无法恢复。建议先导出。")) { return; }
    state = {};
    save();
    render();
  };
  render();
})();

# -*- coding: utf-8 -*-
"""Flask API + static frontend. Local-first security: loopback bind, Host/Origin
validation (anti DNS-rebinding), CSRF tokens on writes, token for non-loopback."""
import functools
import os
import re
import secrets
import threading
import time

from flask import Flask, jsonify, request, send_from_directory, abort, redirect

from . import report as report_mod
from . import lineage as lineage_mod

WEB_DIR = os.path.join(os.path.dirname(__file__), "web")
COOKIE = "aptguard_token"


class AppState(object):
    def __init__(self, cfg, capture, analyzer, intel, audit, executor, geo,
                 forensics=None, incident=False, ai_sessions=None, aitools=None):
        self.cfg = cfg
        self.capture = capture
        self.analyzer = analyzer
        self.intel = intel
        self.audit = audit
        self.executor = executor
        self.geo = geo
        self.forensics = forensics
        self.ai_sessions = ai_sessions
        self.aitools = aitools            # last inventory+scan snapshot (None until first scan)
        self.incident = incident
        try:       # the executor quarantines with the same rule set the scan page used
            executor.ai_intel = analyzer.ai_intel
        except AttributeError:
            pass
        self.csrf_token = secrets.token_urlsafe(32)
        self.access_token = cfg["server"].get("access_token") or ""
        self._last = None
        self.lock = threading.RLock()     # Flask serves requests on threads; one analysis at a time

    def refresh_aitools(self):
        """Re-scan installed skills / MCP servers (reads files only) and cache the result."""
        if not self.cfg.get("aitools", {}).get("enabled", True):
            self.aitools = None
            return None
        from .aitools import actions
        self.aitools = actions.snapshot(self.cfg, self.analyzer.ai_intel)[0]
        return self.aitools

    def analyze(self):
        with self.lock:
            return self._analyze()

    def _analyze(self):
        if self.aitools is None and self.cfg.get("aitools", {}).get("enabled", True):
            # first analysis, or the disk changed after a quarantine/restore: scan now so the
            # alert page and the "AI 工具" tab never disagree about what is installed
            try:
                self.refresh_aitools()
            except Exception as e:  # a failing scan must not take the whole analysis down
                import sys
                sys.stderr.write("[APTGuard][WARN] AI-tool scan failed: %s\n" % e)
        flows, dns_rows = self.capture.snapshot(self.geo)
        res = self.analyzer.analyze(flows, self.capture.dns, self.forensics, self.ai_sessions,
                                    self.aitools)
        viz = self.analyzer.build_viz(flows, dns_rows, res["findings"], res["chains"])
        self._last = {"flows": flows, "dns_rows": dns_rows, "result": res, "viz": viz}
        return self._last


def create_app(state):
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = state.cfg["limits"]["max_upload_mb"] * 1024 * 1024
    host_cfg = state.cfg["server"]["host"]
    lock = getattr(state, "lock", None) or threading.RLock()
    loopback = host_cfg in ("127.0.0.1", "::1", "localhost")
    if not loopback and not (state.access_token or "").strip():
        # Without a token the whole API, including /api/execute, is open to the network.
        # A warning is not enough for a tool that can quarantine files and kill processes.
        raise ValueError("refusing to listen on %r without server.access_token; "
                         "set a token in config.json or bind to 127.0.0.1" % host_cfg)

    def _host_ok():
        from urllib.parse import urlparse
        try:
            host = urlparse("//" + (request.host or "")).hostname or ""     # handles [::1]:5000
        except ValueError:
            return False
        allowed = {"127.0.0.1", "localhost", "::1"}
        if not loopback:
            allowed.add(host_cfg)
        return host in allowed

    def _same(a, b):
        return bool(a) and secrets.compare_digest(str(a).encode("utf-8"), str(b).encode("utf-8"))

    def _origin_ok():
        origin = request.headers.get("Origin")
        if not origin:
            return True  # same-origin fetch may omit Origin
        from urllib.parse import urlparse
        h = urlparse(origin).hostname
        return h in ("127.0.0.1", "localhost", "::1") or (not loopback and h == host_cfg)

    @app.before_request
    def _guard():
        if not _host_ok():
            abort(403, "host not allowed (anti DNS-rebinding)")
        # non-loopback bind requires the access token on every request. A browser cannot set
        # a header on the first page load, so the token may be given ONCE in the address of
        # the start page (/?token=...); the server then sets a cookie and redirects, which
        # also keeps the token out of the address bar, history and later access logs.
        if not loopback and state.access_token:
            want = state.access_token
            if _same(request.headers.get("X-Access-Token"), want) or \
                    _same(request.cookies.get(COOKIE), want):
                return None
            if request.method == "GET" and request.path == "/" and _same(request.args.get("token"), want):
                resp = redirect("/")
                resp.set_cookie(COOKIE, want, httponly=True, samesite="Strict")
                return resp
            abort(403, "access token required")

    def require_csrf(fn):
        @functools.wraps(fn)
        def wrap(*a, **kw):
            if not _origin_ok():
                abort(403, "bad origin")
            tok = request.headers.get("X-CSRF-Token")
            if tok != state.csrf_token:
                abort(403, "CSRF token missing or invalid")
            return fn(*a, **kw)
        return wrap

    @app.after_request
    def _headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Content-Security-Policy", "frame-ancestors 'none'")   # no clickjacking of Execute
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    # ----- static -----
    @app.route("/")
    def index():
        return send_from_directory(WEB_DIR, "index.html")

    @app.route("/<path:fn>")
    def static_files(fn):
        if "/" in fn or "\\" in fn or ".." in fn:
            abort(404)
        if not os.path.isfile(os.path.join(WEB_DIR, fn)):
            abort(404)
        return send_from_directory(WEB_DIR, fn)

    # ----- read APIs -----
    @app.route("/api/status")
    def status():
        return jsonify({
            "incident": state.incident,
            "online_lookup": state.cfg["intel"]["online_lookup"] and not state.incident,
            "csrf_token": state.csrf_token,
            "loopback": loopback,
            "version": _version(),
        })

    @app.route("/api/snapshot")
    def snapshot():
        with lock:
            state.capture.sample_netstat()
            data = state.analyze()
        res = data["result"]
        page = _int_arg("page", 1, 1, 10 ** 6)
        size = _int_arg("size", 200, 1, 1000)
        flows = data["flows"]
        start = (page - 1) * size
        return jsonify({
            "risk": res["risk"],
            "stats": res["stats"],
            "findings": res["findings"],
            "chains": res["chains"],
            "viz": data["viz"],
            "dns": data["dns_rows"],
            "capture": state.capture.stats() if hasattr(state.capture, "stats") else {},
            "flows_page": flows[start:start + size],
            "flows_total": len(flows),
            "page": page, "size": size,
        })

    @app.route("/api/forensics")
    def forensics():
        f = state.forensics or {}
        lin = lineage_mod.build_lineage(f, (state._last or {}).get("result", {}).get("findings", []))
        return jsonify({"forensics": f, "lineage": lin})

    @app.route("/api/ai")
    def ai():
        ai_s = state.ai_sessions or {"available": False, "events": [], "stats": {}}
        last = state._last or state.analyze()
        ai_findings = [f for f in last["result"]["findings"] if f.get("source") == "ai"]
        intel = state.analyzer.ai_intel
        rule_stats = intel.stats if intel else {}
        return jsonify({
            "available": ai_s.get("available", False),
            "reason": ai_s.get("reason"),
            "stats": ai_s.get("stats", {}),
            "event_count": len(ai_s.get("events", [])),
            "rule_stats": rule_stats,
            "findings": ai_findings,
        })

    @app.route("/api/aitools")
    def aitools_view():
        """Inventory + scan verdicts + vault. ?refresh=1 re-scans the disk."""
        with lock:
            if state.aitools is None or request.args.get("refresh") == "1":
                state.refresh_aitools()
            snap = state.aitools
        if snap is None:
            return jsonify({"enabled": False, "items": [], "vault": [], "counts": {}})
        return jsonify(dict(snap, enabled=True))

    @app.route("/api/aitools/checklist")
    def aitools_checklist():
        from .aitools import actions
        item = request.args.get("item_id", "")
        cl = actions.run_checklist(state.cfg, item, state.analyzer.ai_intel, state.ai_sessions)
        if cl is None:
            return jsonify({"error": "no such item"}), 404
        return jsonify(cl)

    @app.route("/api/audit")
    def audit():
        return jsonify({"entries": state.audit.read(_int_arg("limit", 500, 1, 5000))})

    # ----- write APIs (CSRF required) -----
    @app.route("/api/report", methods=["POST"])
    @require_csrf
    def report():
        """Write the HTML+JSON report into the configured reports directory.

        State-changing, so POST + CSRF. The client cannot choose the output path:
        accepting one would let any web page that can reach this port overwrite files.
        """
        data = state.analyze()
        lin = lineage_mod.build_lineage(state.forensics or {}, data["result"]["findings"])
        outdir = os.path.abspath(state.cfg["paths"]["reports"])
        os.makedirs(outdir, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S")
        html_path = os.path.join(outdir, "aptguard_report_%s.html" % stamp)
        json_path = os.path.join(outdir, "aptguard_report_%s.json" % stamp)
        report_mod.write_report(data["result"], data["flows"], data["dns_rows"],
                                state.forensics, lin, html_path, json_path)
        return jsonify({"html": html_path, "json": json_path})

    @app.route("/api/execute", methods=["POST"])
    @require_csrf
    def execute():
        body = request.get_json(force=True, silent=True)
        if not isinstance(body, dict):
            return jsonify({"ok": False, "output": "request body must be a JSON object"}), 400
        params = body.get("params", {})
        if not isinstance(params, dict):
            return jsonify({"ok": False, "output": "params must be a JSON object"}), 400
        try:
            with lock:
                res = state.executor.run(body.get("type"), params,
                                         confirm=bool(body.get("confirm")), actor="web")
        finally:
            if str(body.get("type", "")).startswith("aitool_"):
                state.aitools = None      # the disk changed (or may have): re-scan on next read
        return jsonify(res)

    @app.route("/api/intel/add", methods=["POST"])
    @require_csrf
    def intel_add():
        body = request.get_json(force=True, silent=True)
        if not isinstance(body, dict):
            return jsonify({"ok": False, "error": "request body must be a JSON object"}), 400
        try:
            key = state.intel.add(body.get("ioc_type"), body.get("value", ""), body.get("meta"))
            saved = state.intel.save()
            return jsonify({"ok": True, "key": key, "saved": saved})
        except (ValueError, TypeError, AttributeError) as e:
            return jsonify({"ok": False, "error": str(e)}), 400

    @app.route("/api/upload", methods=["POST"])
    @require_csrf
    def upload():
        if "file" not in request.files:
            return jsonify({"ok": False, "error": "no file"}), 400
        up = request.files["file"]
        pcap_dir = os.path.abspath(state.cfg["paths"]["uploads"])
        os.makedirs(pcap_dir, exist_ok=True)
        _enforce_quota(pcap_dir, state.cfg["limits"])
        name = secrets.token_hex(8) + ".pcap"
        dest = os.path.join(pcap_dir, name)
        up.save(dest)  # werkzeug streams to disk
        try:
            with lock:
                count = state.capture.load_pcap(dest)
        except Exception as e:
            try:
                os.remove(dest)       # a file that did not parse is not kept
            except OSError:
                pass
            return jsonify({"ok": False, "error": str(e)}), 400
        return jsonify({"ok": True, "packets": count, "path": dest})

    @app.errorhandler(400)
    def _400(e):
        return jsonify({"error": str(e.description)}), 400

    @app.errorhandler(403)
    def _403(e):
        return jsonify({"error": str(e.description)}), 403

    @app.errorhandler(500)
    def _500(e):
        return jsonify({"error": "internal error"}), 500

    @app.errorhandler(413)
    def _413(e):
        return jsonify({"error": "upload too large"}), 413

    return app


def _int_arg(name, default, lo, hi):
    """Integer query argument clamped to [lo, hi]; a non-number is a 400, not a 500."""
    raw = request.args.get(name)
    if raw is None or raw == "":
        return default
    try:
        v = int(raw)
    except ValueError:
        abort(400, "%s must be a whole number" % name)
    return max(lo, min(hi, v))


_UPLOAD_NAME = re.compile(r"^[0-9a-f]{16}\.pcap$")      # what upload() creates, nothing else


def _enforce_quota(pcap_dir, limits):
    """Delete the oldest uploads once the folder is over its limits. Only files this server
    created are ever candidates: the folder is configurable and may hold other things."""
    files = []
    for f in os.listdir(pcap_dir):
        p = os.path.join(pcap_dir, f)
        if _UPLOAD_NAME.match(f) and os.path.isfile(p) and not os.path.islink(p):
            files.append(p)
    files.sort(key=lambda p: os.path.getmtime(p))
    total = sum(os.path.getsize(f) for f in files)
    maxb = limits["pcap_dir_max_mb"] * 1024 * 1024
    while files and (len(files) >= limits["pcap_dir_max_files"] or total > maxb):
        victim = files.pop(0)
        try:
            total -= os.path.getsize(victim)
            os.remove(victim)
        except OSError:
            break


def _version():
    from . import __version__
    return __version__

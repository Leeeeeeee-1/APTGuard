#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""APTGuard entry point. Local-first Windows APT detection / visualization / response.

Examples:
  python main.py                      # live capture + web UI (127.0.0.1:5000)
  python main.py --demo               # synthetic dataset, no capture, no real disposition
  python main.py --pcap file.pcap     # offline pcap analysis
  python main.py --incident           # rapid collect + timed capture + report + exit (offline)
  python main.py --rapid              # alias of a short incident run
  python main.py --collect-only       # host forensics only, no capture
  python main.py --no-capture         # web UI without starting live capture
  python main.py --duration 120       # capture N seconds then stop
  python main.py --add-ioc domain=evil.com
  python main.py --import-intel feed.json
  python main.py --cleanup            # remove APTGuard firewall rules / temp artifacts
"""
import argparse
import os
import sys
import threading
import time
import webbrowser


def parse_args(argv=None):
    p = argparse.ArgumentParser(prog="APTGuard", add_help=True)
    p.add_argument("--config", default="config.json")
    p.add_argument("--iocs", default="iocs.json")
    p.add_argument("--demo", action="store_true", help="synthetic demo dataset")
    p.add_argument("--pcap", help="analyze an offline pcap/pcapng file")
    p.add_argument("--incident", action="store_true", help="offline incident one-shot: collect+capture+report+exit")
    p.add_argument("--rapid", action="store_true", help="short incident run")
    p.add_argument("--collect-only", action="store_true", help="host forensics only")
    p.add_argument("--no-capture", action="store_true")
    p.add_argument("--duration", type=int, default=None, help="capture seconds then stop")
    p.add_argument("--iface", default=None)
    p.add_argument("--bpf", default=None)
    p.add_argument("--host", default=None)
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--no-browser", action="store_true")
    p.add_argument("--cleanup", action="store_true")
    p.add_argument("--add-ioc", help="type=value, e.g. domain=evil.com or ip=1.2.3.4")
    p.add_argument("--import-intel", help="import an IOC feed file")
    p.add_argument("--no-ai", action="store_true", help="skip AI-agent session scanning")
    p.add_argument("--no-aitools", action="store_true",
                   help="skip the skill / MCP-server inventory and static scan")
    p.add_argument("--refresh-ai-intel", action="store_true",
                   help="download the ATR AI threat-rule corpus (opt-in, online)")
    p.add_argument("--report-html", default="aptguard_report.html")
    p.add_argument("--report-json", default="aptguard_report.json")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    from aptguard.config import load_config, ConfigError, find_file, anchor_paths
    from aptguard.intel import IntelStore
    from aptguard.audit import AuditLog
    from aptguard.geoip import GeoIP
    from aptguard.capture import Capture
    from aptguard.analyzer import Analyzer
    from aptguard.execute import Executor

    if args.cleanup:                  # must work even when the config is broken
        return _cleanup()
    err = check_args(args)
    if err:
        print("[APTGuard][ERROR] %s" % err, file=sys.stderr)
        return 2
    cfg_path = find_file(args.config)
    if not os.path.isfile(cfg_path) and args.config != "config.json":
        print("[APTGuard][ERROR] config file not found: %s" % args.config, file=sys.stderr)
        return 2
    try:
        cfg = load_config(cfg_path, strict=True)
    except ConfigError as e:
        print("[APTGuard][ERROR] %s" % e, file=sys.stderr)
        return 2
    from aptguard.config import app_dir
    anchor_paths(cfg, os.path.dirname(os.path.abspath(cfg_path)) if os.path.isfile(cfg_path) else app_dir())
    args.iocs = find_file(args.iocs)
    # CLI overrides
    if args.host: cfg["server"]["host"] = args.host
    if args.port: cfg["server"]["port"] = args.port
    if args.no_browser: cfg["server"]["open_browser"] = False
    if args.iface: cfg["capture"]["iface"] = args.iface
    if args.bpf: cfg["capture"]["bpf"] = args.bpf
    if args.duration is not None: cfg["capture"]["duration"] = args.duration
    if args.no_capture: cfg["capture"]["enabled"] = False

    incident = args.incident or args.rapid
    if incident:
        cfg["intel"]["online_lookup"] = False  # incident forces offline

    apply_mode_switches(cfg, args)

    demo_home = None
    if args.demo and cfg["aitools"].get("enabled", True):
        # the demo must never read the real ~/.claude etc.: build a throw-away fake home
        import tempfile
        from aptguard.aitools.demo_home import build_demo_home
        demo_home = build_demo_home(tempfile.mkdtemp(prefix="aptguard_demo_home_"))
        cfg["aitools"]["home"] = demo_home
        print("[APTGuard] demo: AI-tool scan uses a synthetic home at %s" % demo_home)

    geo = GeoIP(home_country=cfg["geoip"]["home_country"])
    intel = IntelStore(cfg, path=args.iocs, demo=args.demo)
    audit = AuditLog(cfg)
    executor = Executor(cfg, audit)

    from aptguard.ai_intel import AIIntel
    ai_intel = AIIntel(cfg)

    if args.refresh_ai_intel:
        dest = os.path.abspath(cfg["ai"].get("atr_rules_dir") or os.path.join(app_dir(), "ai_rules"))
        try:
            n = ai_intel.refresh_atr(dest, incident_mode=incident)
            print("[APTGuard] refreshed AI rules: +%d from ATR -> %s" % (n, dest))
        except Exception as e:
            print("[APTGuard] AI intel refresh failed: %s" % e, file=sys.stderr)
        return 0

    if args.add_ioc:
        return _add_ioc(intel, args.add_ioc)
    if args.import_intel:
        try:
            n = intel.import_feed(args.import_intel)
        except ValueError as e:
            print("[APTGuard][ERROR] %s" % e, file=sys.stderr)
            return 2
        intel.save()
        print("[APTGuard] imported %d IOC(s)" % n)
        return 0

    analyzer = Analyzer(cfg, intel, geo, ai_intel=ai_intel)
    aitools = None
    if cfg["aitools"].get("enabled", True) and not args.pcap:
        try:
            from aptguard.aitools import actions as aitool_actions
            aitools = aitool_actions.snapshot(cfg, ai_intel)[0]
        except Exception as e:  # a broken scan must not stop the rest of the tool
            print("[APTGuard][WARN] AI-tool scan failed: %s" % e, file=sys.stderr)
    capture = Capture(cfg)
    forensics = None
    ai_sessions = None

    # host forensics + AI sessions
    if args.demo:
        from aptguard.demo import build_demo, demo_ai_sessions
        ft, dns, local, forensics = build_demo(cfg)
        capture.flows = ft
        capture.dns = dns
        capture.local_ips = {local}
        ai_sessions = demo_ai_sessions()
    else:
        if not args.pcap:  # live/collect modes gather host forensics
            from aptguard.collectors import collect_forensics
            try:
                forensics = collect_forensics(cfg)
            except Exception as e:
                forensics = {"available": False, "system_error": str(e)}
        if cfg["ai"].get("scan_sessions", True):
            from aptguard.collectors import ai_sessions as ai_mod
            try:
                ai_sessions = ai_mod.collect(cfg)
            except Exception as e:
                ai_sessions = {"available": False, "reason": str(e), "events": []}

    if args.collect_only:
        return _oneshot_report(cfg, analyzer, capture, forensics, args, intel, ai_sessions, aitools)

    if args.pcap:
        print("[APTGuard] loading pcap: %s" % args.pcap)
        try:
            count = capture.load_pcap(args.pcap)
        except Exception as e:
            print("[APTGuard][ERROR] cannot read pcap '%s': %s" % (args.pcap, e), file=sys.stderr)
            return 2
        print("[APTGuard] processed %d packets" % count)

    # incident: rapid collect + timed capture + report + exit (no web, offline)
    if incident:
        dur = cfg["incident"]["duration"] if args.duration is None else args.duration
        if cfg["capture"]["enabled"] and not args.pcap:
            print("[APTGuard] incident capture for %ds (offline)..." % dur)
            capture.start_live()
            try:
                _countdown(capture, dur)
            except KeyboardInterrupt:      # Ctrl-C ends the capture early; the report is still written
                print("[APTGuard] interrupted: writing the report with what was captured")
            finally:
                capture.stop_live()
        return _oneshot_report(cfg, analyzer, capture, forensics, args, intel, ai_sessions, aitools)

    # start live capture for interactive mode
    if cfg["capture"]["enabled"] and not args.pcap and not args.demo:
        if capture.start_live():
            print("[APTGuard] live capture started")
            if cfg["capture"]["duration"]:
                threading.Thread(target=_auto_stop, args=(capture, cfg["capture"]["duration"]),
                                 daemon=True).start()

    return _serve(cfg, analyzer, capture, intel, audit, executor, geo, forensics, incident, args,
                  ai_sessions, aitools)


def apply_mode_switches(cfg, args):
    """Config changes implied by the command-line modes."""
    if args.no_ai:
        cfg["ai"]["scan_sessions"] = False
    if args.no_aitools or args.pcap:
        # an offline pcap is about a capture, not about this machine: do not inventory (or scan) the
        # analyst's own AI tools into someone else's traffic analysis (the web page would otherwise
        # scan them on its first refresh)
        cfg["aitools"]["enabled"] = False


def check_args(args):
    """A message for a combination that makes no sense, else None."""
    if args.demo and args.pcap:
        return "--demo and --pcap cannot be used together"
    if args.pcap and not os.path.isfile(args.pcap):
        return "pcap file not found: %s" % args.pcap
    if args.port is not None and not (1 <= args.port <= 65535):
        return "--port must be between 1 and 65535"
    if args.duration is not None and args.duration < 0:
        return "--duration must not be negative"
    return None


def display_url(host, port):
    """Where the user opens the page. A wildcard bind is reached through loopback; an IPv6 address
    needs brackets."""
    if host in ("0.0.0.0", "::", ""):
        host = "127.0.0.1"
    if ":" in host and not host.startswith("["):
        host = "[%s]" % host
    return "http://%s:%d/" % (host, port)


def browser_url(url, host, token):
    """The address to open in the browser. Off the loopback address the server wants its access token,
    and a browser cannot send a header on its first request, so the token goes in the start-page
    address once; the server turns it into a cookie and redirects it away."""
    if host not in ("127.0.0.1", "::1", "localhost") and token:
        from urllib.parse import quote
        return url + "?token=" + quote(token, safe="")
    return url


def _serve(cfg, analyzer, capture, intel, audit, executor, geo, forensics, incident, args,
           ai_sessions=None, aitools=None):
    from aptguard.server import AppState, create_app
    state = AppState(cfg, capture, analyzer, intel, audit, executor, geo, forensics,
                     incident, ai_sessions=ai_sessions, aitools=aitools)
    try:
        app = create_app(state)
    except ValueError as e:
        print("[APTGuard][ERROR] %s" % e)
        return 2
    host, port = cfg["server"]["host"], cfg["server"]["port"]
    url = display_url(host, port)
    print("[APTGuard] serving on %s (bind %s)" % (url, host))
    if cfg["server"]["open_browser"] and not args.no_browser:
        open_url = browser_url(url, host, state.access_token)
        threading.Timer(1.0, lambda: webbrowser.open(open_url)).start()
    try:
        app.run(host=host, port=port, threaded=True, use_reloader=False)
    except KeyboardInterrupt:
        pass
    finally:
        capture.stop_live()
    return 0


def _oneshot_report(cfg, analyzer, capture, forensics, args, intel, ai_sessions=None, aitools=None):
    from aptguard import report as report_mod
    from aptguard import lineage as lineage_mod
    flows, dns_rows = capture.snapshot(analyzer.geo)
    result = analyzer.analyze(flows, capture.dns, forensics, ai_sessions, aitools)
    lin = lineage_mod.build_lineage(forensics or {}, result["findings"])
    html, js = report_mod.write_report(result, flows, dns_rows, forensics, lin,
                                       os.path.abspath(args.report_html),
                                       os.path.abspath(args.report_json))
    print("[APTGuard] risk: %s (%s)" % (result["risk"]["level"], result["risk"]["score"]))
    print("[APTGuard] findings: %d, chains: %d" % (len(result["findings"]), len(result["chains"])))
    print("[APTGuard] report HTML: %s" % html)
    print("[APTGuard] report JSON: %s" % js)
    return 0


def _add_ioc(intel, spec):
    if "=" not in spec:
        print("[APTGuard] --add-ioc expects type=value", file=sys.stderr)
        return 2
    t, v = spec.split("=", 1)
    try:
        key = intel.add(t.strip(), v.strip(), {"source": "cli"})
        intel.save()
        print("[APTGuard] added %s IOC: %s" % (t, key))
        return 0
    except ValueError as e:
        print("[APTGuard] failed: %s" % e, file=sys.stderr)
        return 2


def _cleanup():
    if sys.platform != "win32":
        print("[APTGuard] cleanup: nothing to do on non-Windows")
        return 0
    import re
    import subprocess

    def netsh(*args):
        return subprocess.run(("netsh", "advfirewall", "firewall") + args, capture_output=True,
                              text=True, errors="replace", timeout=60)
    try:
        out = netsh("show", "rule", "name=all")
    except (OSError, subprocess.SubprocessError) as e:
        print("[APTGuard] cleanup failed: cannot run netsh: %s" % e, file=sys.stderr)
        return 1
    # the label before the name is translated ("Rule Name:" / "规则名称:" with a full-width colon),
    # the name itself is not: match the name, not the label
    names = sorted(set(re.findall(r"APTGuard_block_(?:in|out)_[0-9A-Fa-f:.]+", out.stdout)))
    removed = failed = 0
    for name in names:
        try:
            r = netsh("delete", "rule", "name=%s" % name)
            ok = r.returncode == 0
        except (OSError, subprocess.SubprocessError):
            ok = False
        removed += ok
        failed += not ok
    print("[APTGuard] removed %d APTGuard firewall rule(s)" % removed)
    if failed:
        print("[APTGuard] %d rule(s) could not be removed (run as administrator)" % failed,
              file=sys.stderr)
        return 1
    return 0


def _countdown(capture, seconds):
    end = time.time() + seconds
    while time.time() < end:
        time.sleep(1)


def _auto_stop(capture, seconds):
    time.sleep(seconds)
    capture.stop_live()
    print("[APTGuard] capture auto-stopped after %ds" % seconds)


if __name__ == "__main__":
    sys.exit(main())

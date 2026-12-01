# -*- coding: utf-8 -*-
"""Configuration and IOC loading. Never silently swallows parse errors."""
import json
import os
import sys

DEFAULTS = {
    "server": {"host": "127.0.0.1", "port": 5000, "open_browser": True, "access_token": ""},
    "capture": {"enabled": True, "iface": None, "bpf": None, "duration": 0,
                "max_flows": 20000, "max_ts_samples": 200, "max_pcap_packets": 2000000,
                "netstat_interval": 10},
    "analysis": {"heartbeat_min_samples": 6, "heartbeat_cv_max": 0.15, "beacon_min_period": 5,
                 "exfil_single_bytes": 10485760, "exfil_slow_bytes": 1048576,
                 "scan_distinct_ports": 15, "scan_syn_rst_ratio": 0.6,
                 "lateral_distinct_hosts": 20, "lateral_window": 600,
                 "scan_probe_max_bytes": 400, "dns_many_subdomains": 100,
                 "dns_subdomain_exclude": [
                     "cloudfront.net", "akamaihd.net", "akamaiedge.net", "edgekey.net", "azureedge.net",
                     "amazonaws.com", "googleusercontent.com", "gstatic.com", "fastly.net",
                     "windowsupdate.com", "microsoft.com", "office.com", "apple.com", "icloud.com",
                     "qq.com", "myqcloud.com", "aliyuncs.com", "alicdn.com", "baidu.com"], "dns_tunnel_label_len": 40,
                 "dns_txt_large": 200, "dns_dga_entropy": 3.6,
                 "memscan_enabled": True, "memscan_max_procs": 300,
                 "memscan_max_regions": 50000, "memscan_max_report_regions": 10,
                 "memscan_time_budget": 60, "sysmon_max_events": 2000,
                 "correlation_generic_ips": [], "correlation_generic_domains": [],
                 "correlation_max_span": 86400,
                 "correlation_generic_procs": [
                     "svchost.exe", "services.exe", "lsass.exe", "csrss.exe",
                     "winlogon.exe", "wininit.exe", "smss.exe", "explorer.exe",
                     "dwm.exe", "conhost.exe", "cmd.exe", "powershell.exe", "pwsh.exe",
                     "powershell_ise.exe", "rundll32.exe", "regsvr32.exe", "dllhost.exe",
                     "taskhostw.exe", "taskhost.exe", "wmiprvse.exe", "mmc.exe",
                     "mshta.exe", "wscript.exe", "cscript.exe", "werfault.exe",
                     "searchindexer.exe", "searchprotocolhost.exe", "runtimebroker.exe",
                     "sihost.exe", "ctfmon.exe", "spoolsv.exe", "fontdrvhost.exe",
                     "lsaiso.exe", "notepad.exe", "msiexec.exe", "wuauclt.exe",
                     "backgroundtaskhost.exe", "applicationframehost.exe", "system"]},
    "intel": {"online_lookup": False, "max_iocs_per_type": 100000, "max_iocs_total": 400000,
              "max_value_len": 512, "providers": []},
    "geoip": {"foreign_weight": 1.3, "home_country": "CN"},
    "execute": {"allow_disposition": True, "allow_system_elevation": True, "require_confirm": True},
    "audit": {"path": "audit.log.jsonl", "max_entries": 50000, "max_param_len": 2000,
              "max_output_len": 8000},
    "limits": {"max_upload_mb": 512, "pcap_dir_max_files": 50, "pcap_dir_max_mb": 4096},
    "incident": {"duration": 120, "offline": True},
    "paths": {"reports": "reports", "uploads": "pcap_uploads", "quarantine": "quarantine"},
    "aitools": {"enabled": True, "home": None, "vault": None, "project_dirs": []},
    "ai": {"scan_sessions": True, "online_refresh": False, "atr_rules_dir": None,
           "atr_status": ["stable", "experimental"], "bad_names": [],
           "max_files": 200, "max_events": 5000, "max_file_bytes": 8388608,
           "max_event_chars": 4000},
}


def _deep_merge(base, override):
    out = dict(base)
    for k, v in override.items():
        if k.startswith("_"):
            continue
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


class ConfigError(ValueError):
    """The config file exists but cannot be used. Starting on defaults would silently turn
    safety switches (execute.allow_disposition, access_token) back to their default values."""


def app_dir():
    """Folder of the program: next to the EXE when frozen, else the project folder."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def find_file(name, base=None):
    """A file given by a relative name: the current folder first (what a user typing a command
    expects), then the program folder (a double-clicked or 'Run as administrator' EXE starts in
    C:\\Windows\\System32, where config.json is not)."""
    if not name or os.path.isabs(name) or os.path.exists(name):
        return name
    alt = os.path.join(base or app_dir(), name)
    return alt if os.path.exists(alt) else name


_PATH_KEYS = (("paths", "reports"), ("paths", "uploads"), ("paths", "quarantine"),
              ("audit", "path"), ("ai", "atr_rules_dir"), ("aitools", "vault"))


def anchor_paths(cfg, base):
    """Make the relative output folders of a config absolute under `base` (the folder the config
    was read from, or the program folder). Without this, output goes wherever the process was
    started: System32 for an elevated shortcut."""
    for sec, key in _PATH_KEYS:
        v = (cfg.get(sec) or {}).get(key)
        if isinstance(v, str) and v and not os.path.isabs(v) and not v.startswith("~"):
            cfg[sec][key] = os.path.join(base, v)
    return cfg


def _check(cfg, defaults, where, warn):
    """Put back the default for any value of the wrong type, and say so. A wrong type would
    otherwise fail later with an unrelated error (or, for a bool, behave as a number)."""
    for k in list(cfg.keys()):
        if k not in defaults and not k.startswith("_") and where:
            warn("unknown setting '%s.%s' (typo?) -- ignored" % (where, k))
    for k, d in defaults.items():
        v = cfg.get(k)
        name = (where + "." if where else "") + k
        if d is None:
            continue                                    # free-form: iface, home, ...
        if isinstance(d, dict):
            if not isinstance(v, dict):
                warn("'%s' must be an object -- using the default" % name)
                cfg[k] = json.loads(json.dumps(d))
            else:
                _check(v, d, name, warn)
            continue
        ok = isinstance(v, type(d)) and not (not isinstance(d, bool) and isinstance(v, bool))
        if isinstance(d, float) and isinstance(v, int) and not isinstance(v, bool):
            ok = True
        if isinstance(d, int) and not isinstance(d, bool) and isinstance(v, float):
            ok = False
        if not ok:
            warn("'%s' must be %s, got %r -- using the default" % (name, type(d).__name__, v))
            cfg[k] = json.loads(json.dumps(d))


_RANGES = (("server", "port", 1, 65535), ("capture", "duration", 0, None),
           ("capture", "max_flows", 100, None), ("capture", "max_pcap_packets", 1, None),
           ("limits", "max_upload_mb", 1, None), ("audit", "max_entries", 100, None))


def _clamp(cfg, warn):
    for sec, key, lo, hi in _RANGES:
        v = cfg[sec][key]
        if v < lo or (hi is not None and v > hi):
            warn("'%s.%s' = %r is out of range -- using the default" % (sec, key, v))
            cfg[sec][key] = DEFAULTS[sec][key]


def load_config(path, strict=False):
    """Load config.json, merged over defaults.

    strict=False: a file that cannot be read warns on stderr and defaults are used.
    strict=True : it raises ConfigError instead (the program refuses to start on a half-read
    config). Wrong-typed values always fall back to the default for that value, with a warning."""
    def warn(msg):
        sys.stderr.write("[APTGuard][WARN] config '%s': %s\n" % (path, msg))

    cfg = json.loads(json.dumps(DEFAULTS))  # deep copy
    if path and os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8-sig") as f:      # Notepad may add a BOM
                user = json.load(f)
            if not isinstance(user, dict):
                raise ValueError("config root must be a JSON object")
            cfg = _deep_merge(cfg, user)
        except (ValueError, OSError) as e:
            if strict:
                raise ConfigError("cannot read config '%s': %s" % (path, e))
            sys.stderr.write("[APTGuard][WARN] failed to parse config '%s': %s -- using defaults\n"
                             % (path, e))
            return cfg
        _check(cfg, DEFAULTS, "", warn)
        _clamp(cfg, warn)
    return cfg


def load_iocs(path):
    """Load IOC store. Returns dict with ip/domain/process/hash maps (values=meta dict)."""
    store = {"ip": {}, "domain": {}, "process": {}, "hash": {}}
    if path and os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("IOC file root must be a JSON object")
            for t in ("ip", "domain", "process", "hash"):
                entries = data.get(t, {})
                if isinstance(entries, list):          # a plain list of values is accepted too
                    entries = {str(x): {} for x in entries if isinstance(x, str)}
                if isinstance(entries, dict):
                    for k, v in entries.items():
                        key = k.lower() if t in ("domain", "hash") else k
                        store[t][key] = v if isinstance(v, dict) else {}
        except (ValueError, OSError) as e:
            sys.stderr.write("[APTGuard][WARN] failed to parse IOCs '%s': %s\n" % (path, e))
    return store

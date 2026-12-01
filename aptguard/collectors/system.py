# -*- coding: utf-8 -*-
"""Top-level forensic collection orchestrator. Windows-only; guarded elsewhere."""
import csv
import datetime
import io
import locale
import os
import platform
import re
import socket
import subprocess
import sys

from .. import util
from . import registry
from .sysmon import parse_sysmon_xml_ex as parse_events_xml

IS_WIN = sys.platform == "win32"
SUSPECT_CMD_HINTS = ("powershell -enc", "-encodedcommand", "iex ", "downloadstring",
                     "frombase64string", "\\temp\\", "\\users\\public\\", "cmd /c start")


def collect_forensics(cfg):
    """Return forensic dict. On non-Windows returns an explicit availability flag."""
    if not IS_WIN:
        return {"available": False,
                "system_error": "host forensics require Windows (current: %s)" % platform.system(),
                "host": _basic_host()}
    f = {"available": True, "host": _basic_host()}
    try:
        f["processes"] = _processes()
    except Exception as e:
        f["system_error_processes"] = str(e)
    try:
        f["run_keys"] = registry.collect_run_keys()
        f["winlogon"] = registry.collect_winlogon()
        f["ifeo"] = registry.collect_ifeo()
        f["lsa"] = registry.collect_lsa()
        f["appinit"] = registry.collect_appinit()
        f["active_setup"] = registry.collect_active_setup()
        f["boot_execute"] = registry.collect_boot_execute()
        f["appcert_dlls"] = registry.collect_appcert_dlls()
        auto = registry.collect_autologon()
        f["autologon_user"] = auto.get("autologon_user")
        f["autologon_password_present"] = auto.get("autologon_password_present")
    except Exception as e:
        f["system_error_registry"] = str(e)
    try:
        f["startup_folder"] = _startup_folder()
        f["prefetch"] = _prefetch()
    except Exception as e:
        f["system_error_startup"] = str(e)
    try:
        f["scheduled_tasks"] = _scheduled_tasks()
    except Exception as e:
        f["system_error_tasks"] = str(e)
    try:
        f["services"] = _services()
    except Exception as e:
        f["system_error_services"] = str(e)
    try:
        f["hosts_entries"] = _hosts()
    except Exception as e:
        f["system_error_hosts"] = str(e)
    try:
        f["events_summary"] = _events()
        if f["events_summary"].get("error"):
            f["system_error_events"] = f["events_summary"]["error"]
    except Exception as e:
        f["system_error_events"] = str(e)
    if cfg.get("analysis", {}).get("memscan_enabled", True):
        from . import memscan
        f["memscan"] = memscan.scan(cfg)
        if f["memscan"].get("error"):
            f["system_error_memscan"] = f["memscan"]["error"]
    from . import sysmon
    f["sysmon"] = sysmon.collect(cfg)
    if f["sysmon"].get("available") and (f["sysmon"].get("error") or f["sysmon"].get("note")):
        f["system_error_sysmon"] = f["sysmon"].get("error") or f["sysmon"].get("note")
    try:
        f.setdefault("wmi", _wmi())
    except Exception as e:
        f["wmi"] = []
        f["system_error_wmi"] = str(e)
    f.setdefault("firewall", _firewall())
    return f


def _basic_host():
    try:
        name = socket.gethostname()
    except Exception:
        name = "unknown"
    ips = []
    try:
        ips = sorted({ai[4][0].split("%")[0] for ai in socket.getaddrinfo(name, None)})
    except Exception:
        pass
    return {"hostname": name, "os": platform.platform(), "arch": platform.machine(),
            "admin": _is_admin(), "ips": ips}


def _is_admin():
    if not IS_WIN:
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _decode(raw):
    """Command output as text: UTF-8 if it is, else the machine's code page, never an error.
    (subprocess's own text mode uses the code page and raises on a byte it cannot read,
    which on a Chinese or Japanese Windows lost a whole collection to one odd file name.)"""
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    for enc in ("utf-8-sig", locale.getpreferredencoding(False)):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "replace")


def _run_rc(args, timeout=20):
    """(return code, stdout, stderr) as text."""
    p = subprocess.run(args, capture_output=True, timeout=timeout)
    return p.returncode, _decode(p.stdout), _decode(p.stderr)


def _run(args, timeout=20):
    return _run_rc(args, timeout)[1]


_PS_UTF8 = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "


def _run_ps(script, timeout=40):
    """PowerShell result as (rc, stdout, stderr). CSV output and Get-WmiObject work on every
    Windows PowerShell from 2.0 (Windows 7) up; property names are English on every locale."""
    return _run_rc(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_UTF8 + script], timeout)


def parse_process_csv(text):
    """Process rows from `wmic process ... /format:csv` or PowerShell ConvertTo-Csv (the
    column NAMES are the same, only their order differs)."""
    rows = []
    for r in csv.DictReader(io.StringIO((text or "").strip())):
        if not (r.get("ProcessId") or "").strip():
            continue
        rows.append({
            "pid": _int(r.get("ProcessId")),
            "ppid": _int(r.get("ParentProcessId")),
            "name": r.get("Name"),
            "path": r.get("ExecutablePath") or "",
            "cmdline": r.get("CommandLine"),
        })
    return rows


MODULE_SCAN_MAX_PROCS = 40
MODULES_PER_PROCESS = 200
_WRITABLE_DIR_HINTS = ("\\temp\\", "\\tmp\\", "\\appdata\\", "\\downloads\\", "\\users\\public\\",
                       "\\programdata\\", "\\perflogs\\", "\\$recycle.bin\\")


def parse_module_csv(text):
    """{pid: [module paths]} from PowerShell `ConvertTo-Csv` rows with columns Id and FileName."""
    out = {}
    for r in csv.DictReader(io.StringIO((text or "").strip())):
        pid, fn = _int(r.get("Id")), (r.get("FileName") or "").strip()
        if pid is None or not fn:
            continue
        lst = out.setdefault(pid, [])
        if len(lst) < MODULES_PER_PROCESS:
            lst.append(fn)
    return out


def _attach_modules(rows):
    """Add `loaded_modules` to the processes that run from a user-writable folder: those are the
    ones DLL side-loading is about (a trusted-looking program next to a planted DLL), and listing
    modules for every process would be slow and noisy. Without this field the side-load rule never
    had anything to look at on a real machine."""
    chosen = [r["pid"] for r in rows
              if r.get("pid") and any(h in (r.get("path") or "").lower().replace("/", "\\") for h in _WRITABLE_DIR_HINTS)]
    chosen = chosen[:MODULE_SCAN_MAX_PROCS]
    if not chosen:
        return
    script = ("Get-Process -Id %s -ErrorAction SilentlyContinue | ForEach-Object { $p = $_; "
              "try { $p.Modules | ForEach-Object { New-Object PSObject -Property @{Id=$p.Id; FileName=$_.FileName} } } "
              "catch {} } | ConvertTo-Csv -NoTypeInformation" % ",".join(str(p) for p in chosen))
    try:
        rc, out, _err = _run_ps(script, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return
    mods = parse_module_csv(out) if rc == 0 else {}
    for r in rows:
        if r.get("pid") in mods:
            r["loaded_modules"] = mods[r["pid"]]


def _processes():
    rows, why = [], []
    try:
        rc, out, err = _run_rc(["wmic", "process", "get",
                                "ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine",
                                "/format:csv"])
        rows = parse_process_csv(out) if rc == 0 else []
        if not rows:
            why.append("wmic: %s" % (err.strip()[:120] or "no output"))
    except (OSError, subprocess.SubprocessError) as e:
        why.append("wmic: %s" % e)           # wmic is removed from current Windows 11
    if not rows:
        rc, out, err = _run_ps(
            "Get-WmiObject Win32_Process | Select-Object ProcessId,ParentProcessId,Name,"
            "ExecutablePath,CommandLine | ConvertTo-Csv -NoTypeInformation")
        rows = parse_process_csv(out) if rc == 0 else []
        if not rows:
            why.append("PowerShell: %s" % (err.strip()[:120] or "no output"))
            raise RuntimeError("could not list processes (%s)" % "; ".join(why))
    by_pid = {}
    for row in rows:
        path = row["path"]
        row["sha256"] = util.sha256_file(path) if path and os.path.isfile(path) else None
        by_pid[row["pid"]] = row.get("name")
    for row in rows:
        row["parent"] = by_pid.get(row.get("ppid"))
    _attach_modules(rows)
    return rows


_STARTUP_TAIL = ("Microsoft", "Windows", "Start Menu", "Programs", "Startup")
MAX_PROFILES = 60


def startup_folders():
    """[(owner, folder)]: the all-users Startup folder and that of EVERY profile under
    <SystemDrive>\\Users, not only the current user's."""
    out = []
    programdata = os.environ.get("ProgramData")
    if programdata:
        out.append(("all users", os.path.join(programdata, *_STARTUP_TAIL[:-1] + ("StartUp",))))
    appdata = os.environ.get("APPDATA")
    if appdata:
        out.append(("current user", os.path.join(appdata, *_STARTUP_TAIL)))
    users = os.path.join(os.environ.get("SystemDrive", "C:") + os.sep, "Users")
    try:
        names = sorted(os.listdir(users))[:MAX_PROFILES]
    except OSError:
        names = []
    for n in names:
        folder = os.path.join(users, n, "AppData", "Roaming", *_STARTUP_TAIL)
        if all(os.path.normcase(folder) != os.path.normcase(f) for _o, f in out):
            out.append((n, folder))
    return out


def _startup_folder():
    """Items in the Startup folders, with size and SHA-256 so a known-bad file can be matched."""
    rows = []
    for owner, d in startup_folders():
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for fn in names:
            if fn.lower() == "desktop.ini":
                continue
            full = os.path.join(d, fn)
            row = {"name": fn, "path": full, "owner": owner, "size": None, "sha256": None}
            try:
                if os.path.isfile(full):
                    row["size"] = os.path.getsize(full)
                    row["sha256"] = util.sha256_file(full)
            except OSError:
                pass
            rows.append(row)
    return rows


def _prefetch():
    rows = []
    pf_dir = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "Prefetch")
    try:
        for fn in os.listdir(pf_dir):
            if fn.lower().endswith(".pf"):
                rows.append({"name": fn})
    except OSError:
        pass
    return rows


def parse_schtasks_csv(text):
    """Tasks from `schtasks /query /fo csv /v /nh`. The header is left out and columns are read
    BY POSITION: their titles are translated (on a Chinese Windows they are Chinese), the order
    is not. TaskName is column 2 and "Task To Run" column 9 from Windows 7 to 11."""
    rows, seen = [], set()
    for r in csv.reader(io.StringIO(text or "")):
        if len(r) < 9:
            continue
        name, action = (r[1] or "").strip(), (r[8] or "").strip()
        if not name or name == "TaskName":
            continue                      # a continuation row of a multi-trigger task, or a header
        key = (name, action)
        if key in seen:
            continue
        seen.add(key)
        susp = any(h in action.lower() for h in SUSPECT_CMD_HINTS)
        rows.append({"name": name, "action": action, "suspicious": susp})
    return rows


def _scheduled_tasks():
    rc, out, err = _run_rc(["schtasks", "/query", "/fo", "csv", "/v", "/nh"])
    rows = parse_schtasks_csv(out)
    if rc != 0 and not rows:
        raise RuntimeError("schtasks failed: %s" % (err.strip()[:160] or rc))
    return rows


def _services():
    """Services from the registry (HKLM\\SYSTEM\\CurrentControlSet\\Services): the image path,
    the ServiceDll of svchost-hosted ones and the account, with no parsing of translated
    command output."""
    return registry.collect_services()


def parse_hosts(text):
    """One row per host NAME: a line can map several names to one address, and a hijack can
    hide in any of them. Inline comments are cut off."""
    rows = []
    for line in (text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        parts = line.split()
        if len(parts) < 2:
            continue
        ip = parts[0]
        for host in parts[1:]:
            susp = any(k in host.lower() for k in ("microsoft.com", "windowsupdate",
                      "google.com")) and not util.is_private_ip(ip)
            rows.append({"ip": ip, "host": host, "suspicious": susp})
    return rows


def _hosts():
    path = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"),
                        "System32", "drivers", "etc", "hosts")
    try:
        with open(path, "rb") as fh:
            return parse_hosts(_decode(fh.read()))
    except OSError:
        return []


_EVENT_IDS = {4624: "successful_logons", 4625: "failed_logons", 4688: "proc_created",
              4720: "new_accounts", 7045: "service_installed", 1102: "audit_cleared",
              4728: "admin_group_adds", 4732: "admin_group_adds"}

_OFF_HOURS = set(range(0, 7)) | {22, 23}  # 22:00-06:59 treated as off-hours
# 7045 is written to the SYSTEM log, not Security. Rare, important events are fetched in
# their own queries so a flood of ordinary logons cannot push them out of the newest-N window.
_EVENT_QUERIES = [
    ("Security", (1102, 4720, 4728, 4732)),
    ("Security", (4624, 4625)),
    ("System", (7045,)),
]


def _local_hour(system_time):
    """Local hour of an event's UTC SystemTime ('2026-11-29T15:14:02.123456700Z'), or None."""
    try:
        base = datetime.datetime.strptime((system_time or "")[:19], "%Y-%m-%dT%H:%M:%S")
        return base.replace(tzinfo=datetime.timezone.utc).astimezone().hour
    except (ValueError, TypeError):
        return None


def summarize_events(events, summary=None):
    """Counts from parsed event dicts (language independent: EventID and EventData names)."""
    summary = summary if summary is not None else _empty_summary()
    for ev in events:
        eid = ev.get("event_id")
        if eid in _EVENT_IDS:
            summary[_EVENT_IDS[eid]] += 1
        if eid in (4728, 4732):
            summary["group_changes"] += 1
        if eid == 4624:
            if str(ev.get("LogonType", "")).strip() == "10":
                summary["rdp_logons"] += 1
            hour = _local_hour(ev.get("time"))
            if hour is not None and hour in _OFF_HOURS:
                summary["off_hours_logons"] += 1
    return summary


def _empty_summary():
    summary = {v: 0 for v in _EVENT_IDS.values()}
    summary.update({"rdp_logons": 0, "off_hours_logons": 0, "group_changes": 0})
    return summary


def _events(limit=2000):
    summary = _empty_summary()
    problems = []
    for log, ids in _EVENT_QUERIES:
        q = "*[System[(%s)]]" % " or ".join("EventID=%d" % i for i in ids)
        rc, out, err = _run_rc(["wevtutil", "qe", log, "/q:" + q, "/c:%d" % limit, "/rd:true",
                                "/f:xml"], timeout=40)
        if rc != 0:
            problems.append("%s: %s" % (log, err.strip()[:120] or "exit %s" % rc))
            continue
        events, bad = parse_events_xml(out, limit, wanted=None)
        summarize_events(events, summary)
        if bad:
            problems.append("%s: %d event(s) unreadable" % (log, bad))
    if problems:
        # a count of 0 from a log that could not be read is NOT "nothing happened"
        summary["error"] = ("event log counts are incomplete (the Security log needs an "
                            "administrator): " + "; ".join(problems))
    return summary


_BENIGN_WMI_CONSUMERS = {"scm event log consumer"}      # present on a stock Windows
_WMI_NAME = re.compile(r'Name="((?:[^"\\]|\\.)*)"')


def _wmi_name(ref):
    m = _WMI_NAME.search(ref or "")
    return m.group(1).replace('\\"', '"').replace("\\\\", "\\") if m else (ref or "")


def parse_wmi(consumers, filters, bindings):
    """WMI permanent event subscriptions from three lists of dicts (the rows of
    __EventConsumer, __EventFilter and __FilterToConsumerBinding): one row per consumer, with
    the filter bound to it. The one consumer a stock Windows ships with is left out."""
    filt_by_name = {f.get("Name"): f for f in filters}
    bound = {}
    for b in bindings:
        bound.setdefault(_wmi_name(b.get("Consumer")), []).append(_wmi_name(b.get("Filter")))
    rows = []
    for c in consumers:
        name = c.get("Name") or ""
        if name.lower() in _BENIGN_WMI_CONSUMERS:
            continue
        names = bound.get(name) or [None]
        for fname in names:
            flt = filt_by_name.get(fname) or {}
            rows.append({"consumer": name, "filter": fname, "type": c.get("__CLASS"),
                         "command": c.get("CommandLineTemplate") or c.get("ExecutablePath")
                         or c.get("ScriptText") or "", "query": flt.get("Query") or ""})
    return rows


_WMI_PROPS = {
    "__EventFilter": "Name,Query,QueryLanguage",
    "__FilterToConsumerBinding": "Consumer,Filter",
}
_WMI_CONSUMER_PROPS = "Name,CommandLineTemplate,ExecutablePath,ScriptText"


def _wmi_class(cls):
    """Rows of one class in root\\subscription as dicts (properties it lacks come back empty)."""
    props = _WMI_PROPS.get(cls, _WMI_CONSUMER_PROPS)
    rc, out, err = _run_ps(
        "Get-WmiObject -Namespace root\\subscription -Class %s | Select-Object %s | "
        "ConvertTo-Csv -NoTypeInformation" % (cls, props))
    if rc != 0 and not out.strip():
        raise RuntimeError("%s: %s" % (cls, err.strip()[:160] or "exit %s" % rc))
    return list(csv.DictReader(io.StringIO(out.strip())))


def _wmi():
    """Permanent WMI event subscriptions (a classic fileless persistence). Reading needs admin.
    One class that cannot be read is skipped; if NONE can be, that is an error, not 'none found'."""
    consumers, errors, tried = [], [], 0
    for cls in ("CommandLineEventConsumer", "ActiveScriptEventConsumer", "NTEventLogEventConsumer",
                "SMTPEventConsumer", "LogFileEventConsumer"):
        tried += 1
        try:
            for r in _wmi_class(cls):
                r["__CLASS"] = cls
                consumers.append(r)
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            errors.append(str(e))
    filters, bindings = [], []
    for cls in ("__EventFilter", "__FilterToConsumerBinding"):
        tried += 1
        try:
            rows = _wmi_class(cls)
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            errors.append(str(e))
            continue
        if cls == "__EventFilter":
            filters = rows
        else:
            bindings = rows
    if len(errors) >= tried:
        raise RuntimeError("WMI subscriptions could not be read: %s" % errors[0])
    return parse_wmi(consumers, filters, bindings)


def _firewall():
    try:
        out = _run(["netsh", "advfirewall", "show", "allprofiles", "state"])
        return {"enabled": "ON" in out.upper()}
    except Exception:
        return {"enabled": None}


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None

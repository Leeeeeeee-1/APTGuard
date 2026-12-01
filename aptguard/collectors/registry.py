# -*- coding: utf-8 -*-
"""Registry autostart collection. Handles all REG_* value types correctly.

REG_MULTI_SZ is split on literal NUL (\\0), never on spaces.
"""
import os
import re
import sys

if sys.platform == "win32":
    import winreg
else:  # pragma: no cover
    winreg = None

# winreg type constants mirrored so the parser works and is unit-testable off-Windows.
REG_SZ = 1
REG_EXPAND_SZ = 2
REG_BINARY = 3
REG_DWORD = 4
REG_DWORD_BIG_ENDIAN = 5
REG_MULTI_SZ = 7
REG_QWORD = 11


def parse_reg_value(data, vtype):
    """Normalize a raw registry value to a Python representation.

    REG_MULTI_SZ -> list[str] split on NUL. Never split on whitespace.
    """
    if vtype in (REG_SZ, REG_EXPAND_SZ):
        return "" if data is None else str(data)
    if vtype == REG_MULTI_SZ:
        if isinstance(data, (list, tuple)):
            items = [str(x) for x in data]
        elif isinstance(data, bytes):
            text = data.decode("utf-16-le", "replace")
            items = text.split("\x00")
        else:
            items = str(data).split("\x00")
        return [i for i in items if i != ""]
    if vtype in (REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_QWORD):
        try:
            return int(data)
        except (TypeError, ValueError):
            return data
    if vtype == REG_BINARY:
        if isinstance(data, bytes):
            return data.hex()
        return str(data)
    return data


def _read_values(root, subkey):
    out = []
    if winreg is None:
        return out
    try:
        key = winreg.OpenKey(root, subkey)
    except OSError:
        return out
    try:
        i = 0
        while True:
            try:
                name, data, vtype = winreg.EnumValue(key, i)
            except OSError:
                break
            out.append((name, parse_reg_value(data, vtype), vtype))
            i += 1
    finally:
        winreg.CloseKey(key)
    return out


_RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
_RUNONCE = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
_WOW_RUN = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
_WOW_RUNONCE = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
_POLICY_RUN = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
_RUNSERVICES = r"Software\Microsoft\Windows\CurrentVersion\RunServices"
_RUNSERVICESONCE = r"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce"
_RUNONCEEX = r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx"
MAX_USER_HIVES = 40


def _subkeys(root, path):
    out = []
    try:
        key = winreg.OpenKey(root, path)
    except OSError:
        return out
    try:
        i = 0
        while True:
            try:
                out.append(winreg.EnumKey(key, i))
            except OSError:
                break
            i += 1
    finally:
        winreg.CloseKey(key)
    return out


def user_hive_sids():
    """SIDs of the user hives that are loaded under HKEY_USERS (logged-on users, service
    accounts), without the `_Classes` halves. An unloaded profile (NTUSER.DAT of someone who is
    not logged on) is not visible here; see LIMITATIONS."""
    hku = getattr(winreg, "HKEY_USERS", None) if winreg is not None else None
    if hku is None:
        return []
    sids = [n for n in _subkeys(hku, "") if not n.lower().endswith("_classes")
            and (n.upper().startswith("S-1-") or n == ".DEFAULT")]
    return sids[:MAX_USER_HIVES]


def collect_run_keys():
    """Autostart values. Besides Run/RunOnce this reads the 32-bit view (WOW6432Node, where 32-bit
    malware on 64-bit Windows registers itself), Policies\\Explorer\\Run, the legacy
    RunServices/RunServicesOnce, RunOnceEx (values and its numbered sub-keys) and the same keys of
    EVERY loaded user hive under HKEY_USERS, not only the user running this tool. `location` says
    which key a row came from; `hive` and `path` are what the delete action needs."""
    rows = []
    if winreg is None:
        return rows
    targets = [
        ("HKCU", winreg.HKEY_CURRENT_USER, _RUN, "HKCU\\Run"),
        ("HKCU", winreg.HKEY_CURRENT_USER, _RUNONCE, "HKCU\\RunOnce"),
        ("HKCU", winreg.HKEY_CURRENT_USER, _POLICY_RUN, "HKCU\\Policies\\Explorer\\Run"),
        ("HKCU", winreg.HKEY_CURRENT_USER, _RUNSERVICES, "HKCU\\RunServices"),
        ("HKCU", winreg.HKEY_CURRENT_USER, _RUNSERVICESONCE, "HKCU\\RunServicesOnce"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, _RUN, "HKLM\\Run"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, _RUNONCE, "HKLM\\RunOnce"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, _WOW_RUN, "HKLM\\WOW6432Node\\Run"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, _WOW_RUNONCE, "HKLM\\WOW6432Node\\RunOnce"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, _POLICY_RUN, "HKLM\\Policies\\Explorer\\Run"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, _RUNSERVICES, "HKLM\\RunServices"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, _RUNSERVICESONCE, "HKLM\\RunServicesOnce"),
    ]
    for hive, root, path, label in targets:
        for name, value, _ in _read_values(root, path):
            rows.append({"hive": hive, "path": path, "location": label,
                         "name": name, "value": value})
    # RunOnceEx keeps its commands in numbered sub-keys
    for hive, root in (("HKLM", winreg.HKEY_LOCAL_MACHINE), ("HKCU", winreg.HKEY_CURRENT_USER)):
        base = _RUNONCEEX
        for where in [base] + [base + "\\" + k for k in _subkeys(root, base)]:
            for name, value, _ in _read_values(root, where):
                rows.append({"hive": hive, "path": where, "location": "%s\\RunOnceEx" % hive,
                             "name": name, "value": value})
    # other users: the same per-user keys under HKEY_USERS\<SID>. HKCU is one of those hives and
    # winreg does not say which, so a hive whose rows are exactly the current user's rows is taken
    # to be that one and not listed twice (a different user with the very same entries would show
    # nothing new anyway).
    hku = getattr(winreg, "HKEY_USERS", None)
    if hku is not None:
        mine = {(r["path"], r["name"], str(r["value"])) for r in rows
                if r["hive"] == "HKCU" and not r["location"].endswith("RunOnceEx")}
        for sid in user_hive_sids():
            found = []
            for tail, label in ((_RUN, "Run"), (_RUNONCE, "RunOnce"), (_POLICY_RUN, "Policies\\Explorer\\Run"),
                                (_RUNSERVICES, "RunServices"), (_RUNSERVICESONCE, "RunServicesOnce")):
                path = sid + "\\" + tail
                for name, value, _ in _read_values(hku, path):
                    found.append({"hive": "HKU", "path": path, "tail": tail,
                                  "location": "HKU\\%s\\%s" % (sid, label), "name": name, "value": value})
            if found and {(r["tail"], r["name"], str(r["value"])) for r in found} == mine:
                continue
            for r in found:
                r.pop("tail")
                rows.append(r)
    return rows


# ---- other autostart places -----------------------------------------------------------------
_APPINIT = r"Software\Microsoft\Windows NT\CurrentVersion\Windows"
_WOW_APPINIT = r"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows"
_ACTIVE_SETUP = r"Software\Microsoft\Active Setup\Installed Components"
_WOW_ACTIVE_SETUP = r"Software\WOW6432Node\Microsoft\Active Setup\Installed Components"
_SESSION_MGR = r"System\CurrentControlSet\Control\Session Manager"
BOOT_EXECUTE_DEFAULT = ["autocheck autochk *"]


_SCRIPT_HOSTS = re.compile(r"(?i)\b(cmd(\.exe)?\s+/[ck]|powershell(\.exe)?\s+.*-e(nc)?\b|pwsh|mshta|"
                           r"wscript|cscript)\b")
_LOADER = re.compile(r"(?i)\b(rundll32|regsvr32)(\.exe)?\b\s+(?:/\w+(?::\S*)?\s+)*\"?([^\s\",]+\.(?:dll|ocx|cpl))")
_REMOTE_CODE = re.compile(r"(?i)https?://|javascript:|vbscript:|scrobj\.dll")


def command_suspicious(cmd):
    """Why an autostart command line looks wrong, or None. Stock Windows entries run
    `rundll32 C:\\Windows\\System32\\x.dll,Func` from Active Setup, so a DLL loader is only flagged
    when it fetches code from a URL / script moniker (regsvr32 /i:http://... scrobj.dll), or loads
    a DLL by a path outside the system folders and Program Files. A bare DLL name resolves to
    System32 and is left alone."""
    c = (cmd or "").strip()
    n = _norm(c)
    if any(m in n for m in _ODD_DIRS):
        return "命令在临时/公共/用户目录: %s" % n[:120]
    if _SCRIPT_HOSTS.search(c):
        return "命令是 shell/脚本宿主命令行: %s" % c[:120]
    m = _LOADER.search(c)
    if m:
        if _REMOTE_CODE.search(c):
            return "DLL 加载器带远程代码/脚本引用: %s" % c[:120]
        dll = _norm(m.group(3))
        if ("\\" in dll or ":" in dll) and not dll.startswith(_SYSTEM_DIRS + _PROGRAM_DIRS):
            return "加载的 DLL 不在系统目录或 Program Files: %s" % dll[:120]
    return None


def _split_dlls(value):
    """AppInit_DLLs is one string: names separated by spaces or commas."""
    return [x for x in re.split(r"[\s,]+", str(value or "").strip()) if x]


def collect_appinit():
    """AppInit_DLLs: every DLL listed is loaded into each process that loads user32.dll.
    Windows ignores it when LoadAppInit_DLLs is 0 and (since 8) when Secure Boot is on, so the
    switches are reported next to the list."""
    rows = []
    if winreg is None:
        return rows
    for view, path in (("native", _APPINIT), ("wow64", _WOW_APPINIT)):
        vals = {n.lower(): v for n, v, _t in _read_values(winreg.HKEY_LOCAL_MACHINE, path)}
        dlls = _split_dlls(vals.get("appinit_dlls"))
        if dlls:
            rows.append({"view": view, "hive": "HKLM", "path": path, "name": "AppInit_DLLs",
                         "dlls": dlls, "value": str(vals.get("appinit_dlls")),
                         "enabled": bool(vals.get("loadappinit_dlls") or 0),
                         "require_signed": bool(vals.get("requiresignedappinit_dlls") or 0)})
    return rows


def collect_active_setup(limit=800):
    """Active Setup components with a StubPath: the command runs once for every user at logon,
    which makes it a quiet persistence spot (and it runs elevated for a new profile). Only the
    ones whose command looks wrong are marked suspicious; most are stock Windows or installers."""
    rows = []
    if winreg is None:
        return rows
    for view, base in (("native", _ACTIVE_SETUP), ("wow64", _WOW_ACTIVE_SETUP)):
        for comp in _subkeys(winreg.HKEY_LOCAL_MACHINE, base):
            if len(rows) >= limit:
                return rows
            path = base + "\\" + comp
            vals = {n.lower(): v for n, v, _t in _read_values(winreg.HKEY_LOCAL_MACHINE, path)}
            stub = str(vals.get("stubpath") or "").strip()
            if not stub:
                continue
            why = command_suspicious(stub)
            rows.append({"view": view, "hive": "HKLM", "path": path, "name": "StubPath",
                         "component": comp, "label": str(vals.get("") or ""), "stub": stub,
                         "suspicious": bool(why), "reason": why})
    return rows


def collect_boot_execute():
    """Programs the session manager starts before Windows is up (native executables): BootExecute
    should be exactly `autocheck autochk *`, SetupExecute and PlatformExecute empty. Anything else
    is a boot-time persistence point."""
    if winreg is None:
        return {}
    found = _read_values(winreg.HKEY_LOCAL_MACHINE, _SESSION_MGR)
    if not found:
        return {}                              # the key could not be read: say nothing rather than guess
    vals = {n.lower(): v for n, v, _t in found}
    out = {"entries": [], "tampered": False}
    for name, default in (("bootexecute", BOOT_EXECUTE_DEFAULT), ("setupexecute", []),
                          ("platformexecute", [])):
        v = vals.get(name)
        items = [str(x).strip() for x in (v if isinstance(v, (list, tuple)) else ([v] if v else [])) if str(x).strip()]
        out[name] = items
        if [x.lower() for x in items] != [x.lower() for x in default]:
            out["tampered"] = True
            out["entries"].append({"name": name, "value": items, "default": default})
    return out


def collect_appcert_dlls():
    """AppCertDLLs: DLLs loaded into every process that calls CreateProcess*. The key is absent on a
    clean system, so any value in it is worth a look."""
    rows = []
    if winreg is None:
        return rows
    path = _SESSION_MGR + "\\AppCertDlls"
    for name, value, _t in _read_values(winreg.HKEY_LOCAL_MACHINE, path):
        rows.append({"hive": "HKLM", "path": path, "name": name, "value": str(value)})
    return rows


# ---- services ------------------------------------------------------------------------------
_SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
_ODD_DIRS = ("\\temp\\", "\\tmp\\", "\\users\\public\\", "\\appdata\\", "\\downloads\\",
             "\\$recycle.bin\\", "\\perflogs\\")
_SYSTEM_DIRS = ("%systemroot%\\system32\\", "%systemroot%\\syswow64\\", "%windir%\\system32\\",
                "%windir%\\syswow64\\", "c:\\windows\\system32\\", "c:\\windows\\syswow64\\",
                "system32\\", "\\systemroot\\system32\\")
_PROGRAM_DIRS = ("c:\\program files\\", "c:\\program files (x86)\\", "%programfiles%\\",
                 "%programfiles(x86)%\\")
_SHELL_WRAP = re.compile(r"(?i)\b(cmd(\.exe)?\s+/[ck]|powershell(\.exe)?\s+.*-e(nc)?\b|pwsh|mshta|"
                         r"wscript|cscript|rundll32|regsvr32)\b")


def _norm(p):
    return (p or "").strip().strip('"').replace("/", "\\").lower()


def service_suspicious(image, dll):
    """Why a service's image or ServiceDll looks wrong, or None. Raw (unexpanded) paths are fine.

    Flags: a path in a temp / public / user-profile / download folder, an image that is a shell
    or script host command line, and a ServiceDll that is neither in the Windows system folders
    nor under Program Files (the usual mark of a hijacked svchost service)."""
    img, d = _norm(image), _norm(dll)
    for label, p in (("镜像", img), ("ServiceDll", d)):
        if p and any(m in p for m in _ODD_DIRS):
            return "%s 在临时/公共/用户目录: %s" % (label, p[:120])
    # on the raw text: normalising slashes would turn the `/c` of `cmd /c` into a path separator
    if _SHELL_WRAP.search((image or "").strip().strip('"')):
        return "镜像是 shell/脚本宿主命令行: %s" % (image or "")[:120]
    if d and not d.startswith(_SYSTEM_DIRS + _PROGRAM_DIRS):
        return "ServiceDll 不在系统目录或 Program Files: %s" % d[:120]
    return None


def collect_services(limit=1500):
    """Services from HKLM\\SYSTEM\\CurrentControlSet\\Services (the registry, not translated
    command output): name, image path, ServiceDll, start type and account."""
    rows = []
    if winreg is None:
        return rows
    try:
        base = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _SERVICES_KEY)
    except OSError:
        return rows
    try:
        i = 0
        while len(rows) < limit:
            try:
                name = winreg.EnumKey(base, i)
            except OSError:
                break
            i += 1
            vals = {n.lower(): v for n, v, _t in _read_values(winreg.HKEY_LOCAL_MACHINE,
                                                              _SERVICES_KEY + "\\" + name)}
            stype = vals.get("type")
            if not isinstance(stype, int) or not (stype & 0x30):       # services only, not drivers
                continue
            params = {n.lower(): v for n, v, _t in _read_values(
                winreg.HKEY_LOCAL_MACHINE, _SERVICES_KEY + "\\" + name + "\\Parameters")}
            image = str(vals.get("imagepath") or "")
            dll = str(params.get("servicedll") or "")
            why = service_suspicious(image, dll)
            rows.append({"name": name, "display": str(vals.get("displayname") or ""),
                         "path": dll or image, "image": image, "service_dll": dll,
                         "start": vals.get("start"), "account": str(vals.get("objectname") or ""),
                         "suspicious": bool(why), "reason": why})
    finally:
        winreg.CloseKey(base)
    return rows


def _userinit_ok(userinit):
    """True for the stock Userinit value (with or without the trailing comma)."""
    root = os.environ.get("SystemRoot", "C:\\Windows").lower()
    got = str(userinit or "").strip().rstrip(",").strip().lower()
    return got in (root + "\\system32\\userinit.exe", "c:\\windows\\system32\\userinit.exe")


def collect_winlogon():
    """Shell, Userinit and Taskman. Userinit is a comma-separated list the system runs at logon;
    only the stock `userinit.exe` is expected. Taskman replaces the task manager and does not
    exist on a clean system."""
    if winreg is None:
        return {}
    path = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
    vals = {n: v for n, v, _ in _read_values(winreg.HKEY_LOCAL_MACHINE, path)}
    shell = vals.get("Shell", "")
    userinit = vals.get("Userinit", "")
    taskman = vals.get("Taskman", "")
    shell_bad = bool(shell) and str(shell).strip().lower() != "explorer.exe"
    userinit_bad = bool(userinit) and not _userinit_ok(userinit)
    return {"shell": shell, "userinit": userinit, "taskman": taskman,
            "shell_tampered": shell_bad, "userinit_tampered": userinit_bad,
            "tampered": shell_bad or userinit_bad or bool(taskman)}


def collect_lsa():
    """LSA Security Packages + Notification Packages (REG_MULTI_SZ)."""
    if winreg is None:
        return {}
    path = r"System\CurrentControlSet\Control\Lsa"
    vals = {n: v for n, v, _ in _read_values(winreg.HKEY_LOCAL_MACHINE, path)}
    sec = vals.get("Security Packages", []) or []
    notify = vals.get("Notification Packages", []) or []
    if isinstance(sec, str):
        sec = [sec]
    if isinstance(notify, str):
        notify = [notify]
    return {"security_packages": sec, "notification_packages": notify}


def collect_autologon():
    """Autologon presence ONLY. The plaintext DefaultPassword is never read."""
    if winreg is None:
        return {"autologon_user": None, "autologon_password_present": False}
    path = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
    present = False
    user = None
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path)
    except OSError:
        return {"autologon_user": None, "autologon_password_present": False}
    try:
        i = 0
        while True:
            try:
                name, data, _ = winreg.EnumValue(key, i)
            except OSError:
                break
            i += 1
            if name == "DefaultUserName":
                user = str(data)
            if name == "DefaultPassword":
                present = True  # existence only; value intentionally discarded
    finally:
        winreg.CloseKey(key)
    return {"autologon_user": user, "autologon_password_present": present}


def collect_ifeo():
    rows = []
    if winreg is None:
        return rows
    base = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError:
        return rows
    try:
        i = 0
        while True:
            try:
                image = winreg.EnumKey(key, i)
            except OSError:
                break
            i += 1
            for name, value, _ in _read_values(winreg.HKEY_LOCAL_MACHINE, base + "\\" + image):
                if name.lower() == "debugger":
                    rows.append({"image": image, "debugger": value})
    finally:
        winreg.CloseKey(key)
    return rows

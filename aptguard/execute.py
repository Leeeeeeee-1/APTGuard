# -*- coding: utf-8 -*-
"""Disposition actions. Safe by construction: arg arrays only, no shell=True,
confirm required, evidence preserved, every outcome audited (success/fail/degrade)."""
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

IS_WIN = sys.platform == "win32"

# Built-in accounts protected by well-known RID (never delete/disable).
PROTECTED_RIDS = {500, 501, 502, 503, 504}  # Administrator, Guest, krbtgt, etc.
PROTECTED_NAMES = {"administrator", "guest", "krbtgt", "defaultaccount", "system",
                   "local service", "network service", "wdagutilityaccount"}

# Actions that may be elevated to SYSTEM (whitelist).
SYSTEM_WHITELIST = {
    "delete_reg_value", "delete_ifeo", "stop_disable_service", "disable_task",
    "remove_wmi", "restore_winlogon", "remove_lsa_package",
}

# What an "access denied" looks like in the languages the tool is used in. reg.exe, sc.exe and
# schtasks.exe all return plain 1 for it, so the text (or return code 5) is what tells it apart.
_DENIED = re.compile(r"(?i)access is denied|access denied|拒绝访问|拒絕存取|アクセスが拒否|zugriff verweigert|accès refusé")


def looks_denied(rc, out, err):
    return rc == 5 or bool(_DENIED.search("%s\n%s" % (out or "", err or "")))


_CMD_INJECT = re.compile(r"[\r\n;&|`$<>^]")
_PS_SAFE = re.compile(r"^[A-Za-z0-9_\-\\\.:\\ /]+$")


_HIVES = {"HKLM", "HKCU", "HKU", "HKCR", "HKCC", "HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER",
          "HKEY_USERS", "HKEY_CLASSES_ROOT", "HKEY_CURRENT_CONFIG"}
_HOSTNAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")


def _unique_path(path):
    """`path`, or `path.1`, `path.2` ... the first one that does not exist yet."""
    if not os.path.lexists(path):
        return path
    n = 1
    while os.path.lexists("%s.%d" % (path, n)):
        n += 1
    return "%s.%d" % (path, n)


class ExecuteError(Exception):
    pass


def _result(ok, output, **extra):
    r = {"ok": bool(ok), "output": output, "elevated": False,
         "degraded": False, "disabled": False}
    r.update(extra)
    return r


def _validate_path(p, allow_traversal=False):
    if not p:
        raise ExecuteError("empty path")
    if ".." in p.replace("\\", "/").split("/"):
        raise ExecuteError("path traversal ('..') rejected")
    if _CMD_INJECT.search(p):
        raise ExecuteError("path contains command metacharacters")
    return p


def _ps_value(v):
    """Whitelist a value destined for PowerShell; reject anything risky."""
    s = str(v)
    if not _PS_SAFE.match(s):
        raise ExecuteError("value rejected for PowerShell use: %r" % s)
    return s


class Executor(object):
    def __init__(self, cfg, audit):
        self.cfg = cfg
        self.audit = audit
        # configured like the report and upload folders (paths.quarantine); an absolute path
        # pins it, a relative one is taken from the working directory
        self._tls = threading.local()        # per request: which action runs, and whether it was elevated
        self.quarantine_dir = os.path.abspath(
            (cfg.get("paths") or {}).get("quarantine") or "quarantine")

    def _ensure_quarantine_dir(self):
        """Create the folder owner-only (0700). A folder that already exists is left alone:
        it may be one the user chose on purpose, and we must not change its permissions.
        On Windows the folder inherits its parent's access rules; see LIMITATIONS."""
        d = self.quarantine_dir
        if os.path.isdir(d):
            return
        os.makedirs(d, exist_ok=True)
        if os.name != "nt":
            os.chmod(d, 0o700)

    @staticmethod
    def _private(path):
        """Owner-only (0600), and no execute bit, for what lands in the quarantine folder."""
        if os.name != "nt" and os.path.isfile(path) and not os.path.islink(path):
            os.chmod(path, 0o600)

    # ------------------------------------------------------------------ entry
    def run(self, action_type, params, confirm=False, actor="user"):
        if self.cfg["execute"].get("require_confirm", True) and not confirm:
            return _result(False, "refused: confirm=true required")
        if not self.cfg["execute"].get("allow_disposition", True):
            return _result(False, "refused: disposition disabled by config")
        handler = getattr(self, "_do_" + action_type, None)
        if handler is None:
            return _result(False, "unknown action: %s" % action_type)
        if params is not None and not isinstance(params, dict):
            return _result(False, "refused: params must be an object")
        started = time.time()
        self._tls.action = action_type
        self._tls.elevated = False
        try:
            res = handler(params or {})
        except ExecuteError as e:
            res = _result(False, "validation error: %s" % e)
        except Exception as e:  # never crash the server on an action
            res = _result(False, "error: %s" % e)
        if getattr(self._tls, "elevated", False):
            res["elevated"] = True           # at least one command had to run as SYSTEM
        self._tls.action = None
        self._audit(action_type, params, res, actor, started)
        return res

    def _audit(self, action_type, params, res, actor, started):
        self.audit.record({
            "ts": int(started), "actor": actor, "action": action_type,
            "params": params, "ok": res.get("ok"), "elevated": res.get("elevated"),
            "degraded": res.get("degraded"), "disabled": res.get("disabled"),
            "fallback_action": res.get("fallback_action"),
            "output": res.get("output"), "duration": round(time.time() - started, 3),
        })

    def _may_elevate(self):
        action = getattr(self._tls, "action", None)
        if not action:
            return False
        from . import elevate
        return elevate.can_elevate(action, self.cfg)[0]

    def _exec(self, args, timeout=30):
        """Run external command via arg array (never shell=True).

        If it fails with "access denied" and the action is one of the whitelisted ones, the same
        validated command is run once more as SYSTEM through a temporary service (see elevate.py).
        Anything else that fails is reported as it is."""
        if not IS_WIN:
            return (127, "", "not supported on %s (Windows-only action)" % sys.platform)
        try:
            p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
            rc, out, err = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            return (124, "", "timeout")
        except Exception as e:
            return (1, "", str(e))
        if rc != 0 and looks_denied(rc, out, err) and self._may_elevate():
            from . import elevate
            ok, text = elevate.run_as_system(list(args))
            self._tls.elevated = True
            if ok:
                return (0, text, "")
            return (rc, out, "%s\n[SYSTEM retry failed] %s" % (err or "", text))
        return (rc, out, err)

    # ----------------------------------------------------------- net actions
    def _do_block_ip_out(self, p):
        ip = _validate_path(str(p.get("ip", "")))
        rc, out, err = self._exec([
            "netsh", "advfirewall", "firewall", "add", "rule",
            "name=APTGuard_block_out_%s" % ip, "dir=out", "action=block",
            "remoteip=%s" % ip])
        return _result(rc == 0, out or err)

    def _do_block_ip_in(self, p):
        ip = _validate_path(str(p.get("ip", "")))
        rc, out, err = self._exec([
            "netsh", "advfirewall", "firewall", "add", "rule",
            "name=APTGuard_block_in_%s" % ip, "dir=in", "action=block",
            "remoteip=%s" % ip])
        return _result(rc == 0, out or err)

    # -------------------------------------------------------- process actions
    def _do_kill_process_tree(self, p):
        pid = p.get("pid")
        if not isinstance(pid, int) or isinstance(pid, bool):
            raise ExecuteError("pid must be an integer")
        if pid <= 4:
            raise ExecuteError("refused: pid %d is a system process" % pid)
        if pid in self._own_pids():
            raise ExecuteError("refused: pid %d is this tool or one of its parents" % pid)
        expect = p.get("expect")
        if expect:
            # PID reuse guard: the caller names what it saw (part of the command line)
            from .aitools import procs
            now = procs._read_cmd(pid)
            if now is None or str(expect).lower() not in now.lower():
                raise ExecuteError("refused: pid %d is no longer the process that was flagged" % pid)
        rc, out, err = self._exec(["taskkill", "/PID", str(pid), "/T", "/F"])
        return _result(rc == 0, out or err)

    @staticmethod
    def _own_pids():
        pids = {os.getpid(), os.getppid()}
        try:
            import psutil
            pids |= {a.pid for a in psutil.Process().parents()}
        except Exception:
            pass
        return pids

    # -------------------------------------------------------- registry actions
    def _export_key(self, key):
        """Save the key (all its values) as a .reg file before anything is deleted.
        Returns the file path, or None if it could not be saved or does not exist.
        `reg import <file>` puts everything back."""
        try:
            self._ensure_quarantine_dir()
        except OSError:
            return None
        tag = hashlib.sha256(key.lower().encode("utf-8")).hexdigest()[:10]
        dest = _unique_path(os.path.join(self.quarantine_dir, "reg_%d_%s.reg" % (int(time.time()), tag)))
        rc, _out, _err = self._exec(["reg", "export", key, dest, "/y"])
        if rc == 0 and os.path.isfile(dest):
            self._private(dest)
            return dest
        return None

    def _do_delete_reg_value(self, p):
        hive = str(p.get("hive") or "HKLM")
        if hive.upper() not in _HIVES:
            raise ExecuteError("unknown registry hive: %r" % hive)
        path = _validate_path(str(p.get("path", "")))
        name = str(p.get("name", ""))
        if _CMD_INJECT.search(name):
            raise ExecuteError("value name has metacharacters")
        key = "%s\\%s" % (hive, path)
        saved = self._export_key(key)
        if not saved:
            # fail closed: deleting without a copy would destroy the evidence
            return _result(False, "refused: could not save the original value first; nothing was deleted")
        rc, out, err = self._exec(["reg", "delete", key, "/v", name, "/f"])
        if rc == 0:
            return _result(True, "%s\nsaved before deleting: %s (restore: reg import)" % (out or "deleted", saved),
                           evidence={"reg_export": saved, "key": key, "value": name})
        # degrade: blank the value but keep key name (evidence)
        rc2, out2, err2 = self._exec(["reg", "add", key, "/v", name, "/t", "REG_SZ",
                                      "/d", "", "/f"])
        return _result(rc2 == 0, "delete failed; value blanked (original saved in %s): %s" % (saved, out2 or err2),
                       degraded=True, fallback_action="blank_reg_value",
                       evidence={"reg_export": saved, "key": key, "value": name})

    def _do_delete_ifeo(self, p):
        image = str(p.get("image", ""))
        if not image or ".." in image or "\\" in image or "/" in image:
            raise ExecuteError("invalid IFEO image name")
        if _CMD_INJECT.search(image):
            raise ExecuteError("image name has metacharacters")
        key = (r"HKLM\Software\Microsoft\Windows NT\CurrentVersion"
               r"\Image File Execution Options\%s" % image)
        saved = self._export_key(key)
        if not saved:
            return _result(False, "refused: could not save the original value first; nothing was deleted")
        rc, out, err = self._exec(["reg", "delete", key, "/v", "Debugger", "/f"])
        return _result(rc == 0, "%s\nsaved before deleting: %s (restore: reg import)" % (out or err, saved),
                       evidence={"reg_export": saved, "key": key, "value": "Debugger"})

    def _do_restore_winlogon(self, p):
        key = r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
        rc1, o1, e1 = self._exec(["reg", "add", key, "/v", "Shell", "/t", "REG_SZ",
                                  "/d", "explorer.exe", "/f"])
        rc2, o2, e2 = self._exec(["reg", "add", key, "/v", "Userinit", "/t", "REG_SZ",
                                  "/d", r"C:\Windows\system32\userinit.exe,", "/f"])
        return _result(rc1 == 0 and rc2 == 0, (o1 + o2) or (e1 + e2))

    def _do_remove_lsa_package(self, p):
        # High-risk: validated but intentionally conservative (reports manual step).
        return _result(False, "LSA package edits require manual review; not auto-applied",
                       degraded=True)

    # -------------------------------------------------------- service / task
    def _do_stop_disable_service(self, p):
        name = str(p.get("name", ""))
        if _CMD_INJECT.search(name):
            raise ExecuteError("service name has metacharacters")
        self._exec(["sc", "stop", name])
        rc, out, err = self._exec(["sc", "config", name, "start=", "disabled"])
        return _result(rc == 0, out or err, disabled=True)

    def _do_disable_task(self, p):
        name = str(p.get("name", ""))
        if _CMD_INJECT.search(name):
            raise ExecuteError("task name has metacharacters")
        rc, out, err = self._exec(["schtasks", "/Change", "/TN", name, "/DISABLE"])
        return _result(rc == 0, out or err, disabled=True)

    def _do_remove_wmi(self, p):
        consumer = _ps_value(p.get("consumer", ""))
        script = ("Get-WmiObject -Namespace root\\subscription -Class "
                  "__EventConsumer -Filter \"Name='%s'\" | Remove-WmiObject" % consumer)
        rc, out, err = self._exec(["powershell", "-NoProfile", "-NonInteractive",
                                   "-Command", script])
        return _result(rc == 0, out or err)

    # ------------------------------------------------------------- hosts/file
    def _do_clean_hosts(self, p):
        host = str(p.get("host", "")).strip()
        if not _HOSTNAME.match(host):
            raise ExecuteError("host must be a plain hostname")
        try:
            ipaddress.ip_address(host)
            raise ExecuteError("host must be a hostname, not an IP address")
        except ValueError:
            pass
        path = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"),
                            "System32", "drivers", "etc", "hosts")
        try:
            with open(path, "rb") as fh:
                data = fh.read()
            # keep the original bytes: the file may be GBK or have odd line endings
            lines = data.splitlines(True)
            want = host.lower()
            kept = []
            for ln in lines:
                body = ln.split(b"#", 1)[0].decode("latin-1").split()
                # first token is the address; only the names after it can match
                if want in [t.lower() for t in body[1:]]:
                    continue
                kept.append(ln)
            backup = _unique_path(path + ".aptguard.bak")     # never overwrite earlier evidence
            with open(backup, "wb") as fh:
                fh.write(data)
            tmp = path + ".aptguard.tmp"
            with open(tmp, "wb") as fh:
                fh.write(b"".join(kept))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
            return _result(True, "hosts cleaned; backup: %s" % backup)
        except OSError as e:
            return _result(False, "hosts edit failed: %s" % e)

    def _do_remove_startup_item(self, p):
        path = _validate_path(str(p.get("path", "")))
        if not os.path.isfile(path):
            return _result(False, "startup item not found: %s" % path)
        try:
            self._ensure_quarantine_dir()
            dest = _unique_path(os.path.join(self.quarantine_dir, "startup_" +
                                             os.path.basename(path)))
            shutil.move(path, dest)
            self._private(dest)
            return _result(True, "moved out of startup -> %s" % dest)
        except OSError as e:
            return _result(False, "remove startup failed: %s" % e)

    def _do_clear_autologon_password(self, p):
        # Clear plaintext autologon password and disable autologon. Never reads the value.
        key = r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
        r1 = self._exec(["reg", "delete", key, "/v", "DefaultPassword", "/f"])
        r2 = self._exec(["reg", "add", key, "/v", "AutoAdminLogon", "/t", "REG_SZ",
                         "/d", "0", "/f"])
        ok = r1[0] == 0 and r2[0] == 0
        return _result(ok, (r1[1] + r2[1]) or (r1[2] + r2[2]))

    # ------------------------------------------------- AI tools (skills / MCP servers)
    # Reversible by design. `dry_run` defaults to TRUE: a caller that forgets the argument
    # gets a preview, never a change. The item must come from a fresh inventory (by id);
    # no path is accepted from the caller.
    def _do_aitool_quarantine(self, p):
        from .aitools import actions
        item_id = str(p.get("item_id", ""))
        if not item_id:
            raise ExecuteError("item_id required")
        dry = p.get("dry_run", True) is not False
        ok, text, extra = actions.run_quarantine(self.cfg, item_id, dry_run=dry,
                                                 reason=str(p.get("reason", ""))[:200],
                                                 ai_intel=getattr(self, "ai_intel", None))
        return _result(ok, text, **extra)

    def _do_aitool_stop_processes(self, p):
        """Stop the still-running processes of a skill / MCP server. Preview by default;
        `force` (SIGKILL / taskkill /F) is a separate explicit choice."""
        from .aitools import actions
        ref = str(p.get("ref", "") or p.get("item_id", "") or p.get("vault_id", ""))
        if not ref:
            raise ExecuteError("ref (item id or vault id) required")
        dry = p.get("dry_run", True) is not False
        ok, text, extra = actions.run_stop_processes(self.cfg, ref, dry_run=dry,
                                                     force=p.get("force", False) is True)
        extra.pop("matches", None) if not dry else None
        return _result(ok, text, **extra)

    def _do_aitool_restore(self, p):
        from .aitools import actions
        vid = str(p.get("vault_id", ""))
        if not vid:
            raise ExecuteError("vault_id required")
        dry = p.get("dry_run", True) is not False
        ok, text, extra = actions.run_restore(self.cfg, vid, dry_run=dry)
        return _result(ok, text, **extra)

    def _do_quarantine_file(self, p):
        path = _validate_path(str(p.get("path", "")))
        if not os.path.isfile(path):
            return _result(False, "file not found: %s" % path)
        try:
            self._ensure_quarantine_dir()
            h = hashlib.sha256()
            with open(path, "rb") as fh:
                for block in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(block)
            sha = h.hexdigest()
            # same content from two places must not overwrite the first one's record
            dest = _unique_path(os.path.join(self.quarantine_dir, sha + ".quarantine"))
            meta = {"original_path": path, "sha256": sha, "quarantine_path": dest,
                    "time": int(time.time())}
            shutil.move(path, dest)
            self._private(dest)
            with open(dest + ".json", "w", encoding="utf-8") as fh:
                json.dump(meta, fh, ensure_ascii=False, indent=2)
            self._private(dest + ".json")
            return _result(True, "quarantined -> %s" % dest, evidence=meta)
        except OSError as e:
            return _result(False, "quarantine failed: %s" % e)

    # --------------------------------------------------------------- accounts
    def _do_disable_account(self, p):
        name = str(p.get("name", "")).strip()
        if name.lower() in PROTECTED_NAMES:
            return _result(False, "refused: protected built-in account")
        if self._is_current_user(name):
            return _result(False, "refused: cannot disable the current logged-in account")
        if _CMD_INJECT.search(name):
            raise ExecuteError("account name has metacharacters")
        rc, out, err = self._exec(["net", "user", name, "/active:no"])
        return _result(rc == 0, out or err, disabled=True)

    def _do_remove_from_group(self, p):
        name = str(p.get("name", "")).strip()
        group = str(p.get("group", "Administrators")).strip()
        if name.lower() in PROTECTED_NAMES or _CMD_INJECT.search(name) or _CMD_INJECT.search(group):
            return _result(False, "refused: protected or invalid account/group")
        rc, out, err = self._exec(["net", "localgroup", group, name, "/delete"])
        return _result(rc == 0, out or err)

    def _is_current_user(self, name):
        try:
            return name.lower() == os.environ.get("USERNAME", "").lower()
        except Exception:
            return False

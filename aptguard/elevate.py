# -*- coding: utf-8 -*-
"""SYSTEM elevation via a temporary, manual-start Windows service.

Rules enforced here:
- only whitelisted actions may be elevated;
- service is manual-start (never auto), in an ACL-restricted random workspace;
- success judged by the command's REAL exit code written to a result file;
- a stopped service is NOT treated as success;
- service + workspace are always removed, success or failure.
"""
import os
import secrets
import subprocess
import sys
import tempfile
import time

from .execute import SYSTEM_WHITELIST

IS_WIN = sys.platform == "win32"


def can_elevate(action_type, cfg):
    if not cfg["execute"].get("allow_system_elevation", True):
        return False, "SYSTEM elevation disabled by config"
    if action_type not in SYSTEM_WHITELIST:
        return False, "action '%s' is not in the SYSTEM whitelist" % action_type
    return True, "ok"


def run_as_system(command_args, timeout=60):
    """Run an arg-array command as SYSTEM via a temp service. Returns (ok, output).

    ok is True ONLY when the real exit code is 0, read from the result file.
    """
    if not IS_WIN:
        return False, "SYSTEM elevation only supported on Windows"

    svc = "APTGuardElev_" + secrets.token_hex(4)
    workdir = os.path.join(tempfile.gettempdir(), "aptguard_" + secrets.token_hex(8))
    rc_file = os.path.join(workdir, "rc.txt")
    out_file = os.path.join(workdir, "out.txt")
    try:
        os.makedirs(workdir, exist_ok=False)
        _lock_down_acl(workdir)

        # wrapper batch records the REAL exit code of the target command.
        wrapper = os.path.join(workdir, "run.cmd")
        try:
            script = build_wrapper(command_args, out_file, rc_file)
        except ValueError as e:
            return False, "refused to elevate: %s" % e
        with open(wrapper, "w", encoding="ascii", errors="replace") as fh:
            fh.write(script)

        bin_path = 'cmd.exe /c "%s"' % wrapper
        # create service: manual start (demand), run as LocalSystem by default.
        c = subprocess.run(["sc", "create", svc, "binPath=", bin_path,
                            "start=", "demand"], capture_output=True, text=True)
        if c.returncode != 0:
            return False, "service create failed: %s" % (c.stdout + c.stderr)
        subprocess.run(["sc", "start", svc], capture_output=True, text=True)

        # wait for the result file (command completion), not service state.
        deadline = time.time() + timeout
        rc = None
        while time.time() < deadline:
            # the file can exist before the number is in it: wait for a readable number, not just the file
            if os.path.isfile(rc_file):
                rc = _read_int(rc_file)
                if rc is not None:
                    break
            time.sleep(0.5)
        if rc is None:
            return False, "timed out waiting for SYSTEM command completion"
        out = _read_text(out_file)
        return (rc == 0), "exit=%s\n%s" % (rc, out)
    finally:
        subprocess.run(["sc", "stop", svc], capture_output=True, text=True)
        subprocess.run(["sc", "delete", svc], capture_output=True, text=True)
        _rmtree(workdir)


def _lock_down_acl(path):
    """SYSTEM and Administrators only. The current user used to be granted full control as well, which
    let any process of that user rewrite run.cmd between it being written and the service running it
    as SYSTEM; the caller is an administrator anyway (it must be, to create the service)."""
    try:
        subprocess.run(["icacls", path, "/inheritance:r"], capture_output=True, text=True)
        subprocess.run(["icacls", path, "/grant:r", "SYSTEM:(OI)(CI)F"],
                       capture_output=True, text=True)
        subprocess.run(["icacls", path, "/grant:r", "Administrators:(OI)(CI)F"],
                       capture_output=True, text=True)
    except Exception:
        pass


# Characters that mean something to cmd.exe even inside a batch file's double quotes
# (%VAR% expansion, ^ escapes, command separators, redirection) or that end the quoting.
_UNSAFE_FOR_BATCH = set('&|<>^%"\r\n\0')


def _quote(a):
    """One argument for the batch wrapper, always in double quotes. An argument holding a character
    cmd.exe would interpret is refused rather than escaped: the escaping rules differ between
    contexts, and this text runs as SYSTEM."""
    a = str(a)
    bad = sorted(c for c in set(a) if c in _UNSAFE_FOR_BATCH)
    if bad:
        raise ValueError("argument %r contains %s" % (a[:60], " ".join(repr(c) for c in bad)))
    return '"' + a + '"'


def build_wrapper(command_args, out_file, rc_file):
    """The text of run.cmd: run the command, send its output to out_file, write its REAL exit code to
    rc_file. Pure, so it can be checked without Windows."""
    safe = " ".join(_quote(a) for a in command_args)
    return ("@echo off\r\n"
            "%s > \"%s\" 2>&1\r\n"
            "echo %%ERRORLEVEL%% > \"%s\"\r\n" % (safe, out_file, rc_file))


def _read_int(path):
    try:
        return int(_read_text(path).strip())
    except (ValueError, OSError):
        return None


def _read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _rmtree(path):
    try:
        import shutil
        shutil.rmtree(path, ignore_errors=True)
    except Exception:
        pass

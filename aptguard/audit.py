# -*- coding: utf-8 -*-
"""Atomic, bounded audit log (JSON lines). Write failures surface to stderr."""
import json
import os
import sys
import threading

from . import util


class AuditLog(object):
    def __init__(self, cfg):
        self.path = cfg["audit"]["path"]
        self.max_entries = cfg["audit"]["max_entries"]
        self.max_param = cfg["audit"]["max_param_len"]
        self.max_output = cfg["audit"]["max_output_len"]
        self._lock = threading.Lock()
        self._since_trim = None        # None: the file has not been measured yet

    TRIM_EVERY = 50                    # re-measure the file this often, not on every record

    def record(self, entry):
        entry = dict(entry)
        entry["params"] = util.truncate(json.dumps(entry.get("params"), ensure_ascii=False,
                                                    default=str), self.max_param)
        entry["output"] = util.truncate(entry.get("output"), self.max_output)
        line = json.dumps(entry, ensure_ascii=False, default=str)
        with self._lock:
            try:
                self._append_atomic(line)
                # Reading the whole file back after every action made each one cost O(file size).
                # The cap is enforced on the first write and then every TRIM_EVERY records, so the
                # file can run at most that many lines over before it is cut back.
                if self._since_trim is None or self._since_trim >= self.TRIM_EVERY:
                    self._trim()
                    self._since_trim = 0
                else:
                    self._since_trim += 1
            except OSError as e:
                sys.stderr.write("[APTGuard][ERROR] audit write failed: %s\n" % e)
                sys.stderr.write("[APTGuard][AUDIT] %s\n" % line)

    def _append_atomic(self, line):
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())

    def _trim(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except OSError:
            return
        if len(lines) <= self.max_entries:
            return
        keep = lines[-self.max_entries:]
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.writelines(keep)
        os.replace(tmp, self.path)

    def read(self, limit=500):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                lines = f.readlines()[-limit:]
            return [json.loads(x) for x in lines if x.strip()]
        except (OSError, ValueError):
            return []

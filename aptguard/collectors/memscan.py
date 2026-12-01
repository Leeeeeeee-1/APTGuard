# -*- coding: utf-8 -*-
"""Read-only process memory scan for injection artifacts (Windows API via ctypes).

What it looks for, per process:
  1. Executable PRIVATE/MAPPED (non-image) memory regions; whether they start with a
     valid PE header (MZ + PE\\0\\0)  -> reflective DLL / PE injection / shellcode.
  2. Threads whose start address (NtQueryInformationThread class 9) lies outside any
     MEM_IMAGE region -> CreateRemoteThread / APC / thread-hijack style injection.
  3. Main image base (from PEB) not backed by MEM_IMAGE -> process hollowing.

Safety:
  - Opens processes with PROCESS_QUERY_INFORMATION | PROCESS_VM_READ only. Never writes,
    never suspends, never injects. Handles are always closed.
  - Bounded by max processes, max regions per process, bytes read per region, and a
    total time budget. Protected / access-denied processes are counted and skipped.
  - Skips our own PID.
  - Refuses to run from 32-bit Python on 64-bit Windows (results would be wrong).

The detection logic lives in threat.py and consumes the plain dicts returned here,
so it is unit-testable off Windows.
"""
import os
import sys
import time

IS_WIN = sys.platform == "win32"

# Memory constants
MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000
MEM_PRIVATE = 0x20000
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01
EXEC_MASK = 0x10 | 0x20 | 0x40 | 0x80  # EXECUTE / _READ / _READWRITE / _WRITECOPY
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80

TYPE_NAMES = {MEM_IMAGE: "image", MEM_MAPPED: "mapped", MEM_PRIVATE: "private"}

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
THREAD_QUERY_INFORMATION = 0x0040
TH32CS_SNAPPROCESS = 0x2
TH32CS_SNAPTHREAD = 0x4
ThreadQuerySetWin32StartAddress = 9
ProcessBasicInformation = 0

HEADER_READ = 0x400  # bytes read from a region start to check for a PE header


def protect_flags(protect):
    """Human-readable protection string, e.g. 'RWX'."""
    p = protect & 0xFF
    table = {0x01: "---", 0x02: "R--", 0x04: "RW-", 0x08: "RC-",
             0x10: "--X", 0x20: "R-X", 0x40: "RWX", 0x80: "RCX"}
    return table.get(p, hex(protect))


def is_pe_header(buf):
    """True if buf starts with a DOS header whose e_lfanew points to 'PE\\0\\0'."""
    if not buf or len(buf) < 0x40 or buf[:2] != b"MZ":
        return False
    e_lfanew = int.from_bytes(buf[0x3C:0x40], "little")
    if e_lfanew <= 0 or e_lfanew + 4 > len(buf):
        return False
    return buf[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"


def scan(cfg):
    """Return {"available", "processes": [...], "stats": {...}, "error"?}."""
    if not IS_WIN:
        return {"available": False, "error": "memory scan requires Windows",
                "processes": [], "stats": {}}
    try:
        return _scan_windows(cfg)
    except Exception as e:  # never break collection
        return {"available": False, "error": "memory scan failed: %s" % e,
                "processes": [], "stats": {}}


# ---------------------------------------------------------------------------
# Windows implementation
# ---------------------------------------------------------------------------

def _scan_windows(cfg):
    import ctypes
    from ctypes import wintypes

    a = cfg.get("analysis", {})
    max_procs = int(a.get("memscan_max_procs", 300))
    max_regions = int(a.get("memscan_max_regions", 50000))
    max_report = int(a.get("memscan_max_report_regions", 10))
    budget = float(a.get("memscan_time_budget", 60))

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    PTR = ctypes.sizeof(ctypes.c_void_p)

    # Refuse 32-bit Python on 64-bit Windows: pointers/PEB layout would be wrong.
    is_wow = wintypes.BOOL(False)
    try:
        k32.IsWow64Process(k32.GetCurrentProcess(), ctypes.byref(is_wow))
    except Exception:
        pass
    if is_wow.value:
        return {"available": False, "processes": [], "stats": {},
                "error": "memory scan needs 64-bit Python on 64-bit Windows"}

    class MBI(ctypes.Structure):
        # Field alignment yields the correct layout on both x86 and x64
        # (x64 PartitionId WORD sits in the padding before RegionSize).
        _fields_ = [("BaseAddress", ctypes.c_void_p),
                    ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", wintypes.DWORD),
                    ("RegionSize", ctypes.c_size_t),
                    ("State", wintypes.DWORD),
                    ("Protect", wintypes.DWORD),
                    ("Type", wintypes.DWORD)]

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_void_p),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
                    ("szExeFile", ctypes.c_wchar * 260)]

    class THREADENTRY32(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ThreadID", wintypes.DWORD),
                    ("th32OwnerProcessID", wintypes.DWORD),
                    ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD)]

    class PBI(ctypes.Structure):
        _fields_ = [("ExitStatus", ctypes.c_long),
                    ("PebBaseAddress", ctypes.c_void_p),
                    ("AffinityMask", ctypes.c_void_p),
                    ("BasePriority", ctypes.c_long),
                    ("UniqueProcessId", ctypes.c_void_p),
                    ("InheritedFromUniqueProcessId", ctypes.c_void_p)]

    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenThread.restype = wintypes.HANDLE
    k32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                                   ctypes.POINTER(MBI), ctypes.c_size_t]
    k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                      ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    ntdll.NtQueryInformationThread.argtypes = [wintypes.HANDLE, ctypes.c_ulong,
                                               ctypes.c_void_p, ctypes.c_ulong,
                                               ctypes.c_void_p]
    ntdll.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, ctypes.c_ulong,
                                                ctypes.c_void_p, ctypes.c_ulong,
                                                ctypes.c_void_p]
    INVALID = wintypes.HANDLE(-1).value

    def read(h, addr, size):
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t(0)
        if k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got)):
            return buf.raw[:got.value]
        return b""

    def query(h, addr):
        mbi = MBI()
        if k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi),
                              ctypes.sizeof(mbi)) == 0:
            return None
        return mbi

    # ----- enumerate processes -----
    procs = []
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap and snap != INVALID:
        try:
            pe = PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(pe)
            ok = k32.Process32FirstW(snap, ctypes.byref(pe))
            while ok:
                procs.append((int(pe.th32ProcessID), pe.szExeFile))
                ok = k32.Process32NextW(snap, ctypes.byref(pe))
        finally:
            k32.CloseHandle(snap)

    # ----- enumerate threads, grouped by owner pid -----
    threads = {}
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if snap and snap != INVALID:
        try:
            te = THREADENTRY32()
            te.dwSize = ctypes.sizeof(te)
            ok = k32.Thread32First(snap, ctypes.byref(te))
            while ok:
                threads.setdefault(int(te.th32OwnerProcessID), []).append(int(te.th32ThreadID))
                ok = k32.Thread32Next(snap, ctypes.byref(te))
        finally:
            k32.CloseHandle(snap)

    me = os.getpid()
    started = time.time()
    results, skipped, scanned, truncated = [], 0, 0, False
    max_addr = (1 << 47) if PTR == 8 else (1 << 31)

    for pid, name in procs:
        if pid in (0, 4, me):
            continue
        if scanned >= max_procs or (time.time() - started) > budget:
            truncated = True
            break
        h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not h:
            skipped += 1  # protected (PPL) / access denied
            continue
        scanned += 1
        try:
            entry = {"pid": pid, "name": name, "regions": [], "threads": [],
                     "image_base": None, "image_base_type": None}

            # 1. walk regions
            addr, n = 0, 0
            while addr < max_addr and n < max_regions:
                mbi = query(h, addr)
                if mbi is None or not mbi.RegionSize:
                    break
                n += 1
                base = mbi.BaseAddress or 0
                if (mbi.State == MEM_COMMIT and (mbi.Protect & EXEC_MASK)
                        and not (mbi.Protect & PAGE_GUARD)
                        and mbi.Type in (MEM_PRIVATE, MEM_MAPPED)
                        and len(entry["regions"]) < max_report):
                    head = read(h, base, min(HEADER_READ, mbi.RegionSize))
                    entry["regions"].append({
                        "base": hex(base), "size": int(mbi.RegionSize),
                        "protect": protect_flags(mbi.Protect),
                        "type": TYPE_NAMES.get(mbi.Type, hex(mbi.Type)),
                        "has_pe": is_pe_header(head),
                    })
                addr = base + mbi.RegionSize

            # 2. thread start addresses
            for tid in threads.get(pid, [])[:512]:
                th = k32.OpenThread(THREAD_QUERY_INFORMATION, False, tid)
                if not th:
                    continue
                try:
                    start = ctypes.c_void_p(0)
                    st = ntdll.NtQueryInformationThread(
                        th, ThreadQuerySetWin32StartAddress, ctypes.byref(start),
                        ctypes.sizeof(start), None)
                    if st != 0 or not start.value:
                        continue
                    mbi = query(h, start.value)
                    if mbi is None:
                        continue
                    if mbi.Type != MEM_IMAGE:
                        entry["threads"].append({
                            "tid": tid, "start": hex(start.value),
                            "type": TYPE_NAMES.get(mbi.Type, hex(mbi.Type)),
                            "protect": protect_flags(mbi.Protect)})
                finally:
                    k32.CloseHandle(th)

            # 3. hollowing: PEB.ImageBaseAddress must be MEM_IMAGE
            pbi = PBI()
            if ntdll.NtQueryInformationProcess(h, ProcessBasicInformation,
                                               ctypes.byref(pbi), ctypes.sizeof(pbi),
                                               None) == 0 and pbi.PebBaseAddress:
                raw = read(h, pbi.PebBaseAddress + 2 * PTR, PTR)
                if len(raw) == PTR:
                    ib = int.from_bytes(raw, "little")
                    mbi = query(h, ib) if ib else None
                    if mbi is not None:
                        entry["image_base"] = hex(ib)
                        entry["image_base_type"] = TYPE_NAMES.get(mbi.Type, hex(mbi.Type))

            if entry["regions"] or entry["threads"] or \
                    (entry["image_base_type"] and entry["image_base_type"] != "image"):
                results.append(entry)
        finally:
            k32.CloseHandle(h)

    return {
        "available": True,
        "processes": results,
        "stats": {"scanned": scanned, "skipped": skipped, "truncated": truncated,
                  "duration": round(time.time() - started, 2)},
    }

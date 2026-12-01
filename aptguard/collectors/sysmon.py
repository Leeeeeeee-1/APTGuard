# -*- coding: utf-8 -*-
"""Sysmon injection telemetry (if Sysmon is installed).

  Event 8  CreateRemoteThread  - a process created a thread in another process.
  Event 10 ProcessAccess       - a process opened another (GrantedAccess, CallTrace).
  Event 25 ProcessTampering    - image replaced in memory (hollowing / herpaderping).

Sysmon is optional. When it is absent the collector says so; nothing is inferred.
"""
import locale
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

IS_WIN = sys.platform == "win32"
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
EVENT_IDS = (8, 10, 25)
QUERY_FOR = "*[System[(EventID=%d)]]"


def _local(tag):
    return tag.rsplit("}", 1)[-1]


# characters XML 1.0 does not allow at all; one of them in a process name or command line
# makes a strict parser reject the WHOLE batch, which would be an easy way to hide events
_ILLEGAL_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
_EVENT_BLOCK = re.compile(r"<Event\b.*?</Event>", re.S)


def _parse_event(xml):
    root = ET.fromstring(xml)
    rec = {"event_id": None, "time": None}
    for part in root:
        name = _local(part.tag)
        if name == "System":
            for s in part:
                sn = _local(s.tag)
                if sn == "EventID":
                    try:
                        rec["event_id"] = int((s.text or "").strip())
                    except ValueError:
                        pass
                elif sn == "TimeCreated":
                    rec["time"] = s.get("SystemTime")
        elif name == "EventData":
            for d in part:
                key = d.get("Name")
                if key:
                    rec[key] = (d.text or "").strip()
    return rec


def parse_sysmon_xml_ex(text, limit=2000, wanted=(8, 10, 25)):
    """(events, bad) from concatenated <Event> XML as printed by `wevtutil qe /f:xml`.

    Each event is parsed on its own, after dropping characters XML forbids, so one malformed
    event cannot take the others down with it. `bad` counts events that still could not be
    read; the caller reports it instead of treating "nothing parsed" as "nothing happened"."""
    if not text or not text.strip():
        return [], 0
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return [], 1  # no DTD expected in event output; refuse entity tricks
    text = _ILLEGAL_XML.sub("?", text)
    events, bad = [], 0
    for block in _EVENT_BLOCK.findall(text):
        try:
            rec = _parse_event(block)
        except ET.ParseError:
            bad += 1
            continue
        if wanted is None or rec["event_id"] in wanted:
            events.append(rec)
        if len(events) >= limit:
            break
    return events, bad


def parse_sysmon_xml(text, limit=2000):
    """Events only (see parse_sysmon_xml_ex for the count of unreadable ones)."""
    return parse_sysmon_xml_ex(text, limit)[0]


def _decode(raw):
    """Console output of wevtutil: UTF-8 if it is, else the machine's code page, never an error."""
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


def collect(cfg):
    """One query per event type, each with its own limit: Event 10 (ProcessAccess) is very
    chatty, and in a single combined query a flood of them pushes the rare, important
    CreateRemoteThread / ProcessTampering events out of the newest-N window."""
    if not IS_WIN:
        return {"available": False, "error": "Sysmon telemetry requires Windows", "events": []}
    limit = int(cfg.get("analysis", {}).get("sysmon_max_events", 2000))
    events, bad, truncated = [], 0, {}
    for eid in EVENT_IDS:
        try:
            p = subprocess.run(["wevtutil", "qe", CHANNEL, "/q:" + QUERY_FOR % eid,
                                "/c:%d" % limit, "/rd:true", "/f:xml"],
                               capture_output=True, timeout=40)
        except Exception as e:
            return {"available": False, "error": "wevtutil failed: %s" % e, "events": []}
        if p.returncode != 0:
            return {"available": False, "events": [],
                    "error": "Sysmon not installed or channel unreadable: %s"
                             % _decode(p.stderr).strip()[:200]}
        got, b = parse_sysmon_xml_ex(_decode(p.stdout), limit, wanted=(eid,))
        events.extend(got)
        bad += b
        truncated[str(eid)] = len(got) >= limit
    events.sort(key=lambda e: e.get("time") or "")
    out = {"available": True, "events": events, "truncated": truncated}
    if bad:
        out["parse_errors"] = bad
        out["error"] = "%d Sysmon event(s) could not be parsed and were skipped" % bad
    if any(truncated.values()):
        out["note"] = ("event types at their limit (%s): older events of those types were not read; "
                       "raise analysis.sysmon_max_events" % ", ".join(k for k, v in truncated.items() if v))
    return out

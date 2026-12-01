# -*- coding: utf-8 -*-
"""Attack-chain correlation across findings using shared entities and time windows."""
from . import util

# tactic -> ordered stage. A tactic missing here does not count as a stage, so a finding
# of that tactic can never help form a chain: "初始访问" (what poisoned skills / MCP servers
# and phishing are) used to be missing, so an AI-tool compromise followed by execution or
# exfiltration did not chain.
STAGE_ORDER = ["资源开发", "初始访问", "发现", "执行", "持久化", "凭据访问", "横向移动",
               "指挥控制", "外传", "防御规避", "影响"]

# Addresses that many unrelated findings share and that say nothing about one incident:
# public resolvers, and anything private / loopback / link-local / multicast / unspecified.
# Linking on them would merge unrelated findings into one giant chain. Configurable.
DEFAULT_GENERIC_IPS = frozenset({
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "114.114.114.114", "114.114.115.115",
    "223.5.5.5", "223.6.6.6", "119.29.29.29", "180.76.76.76",
})
DEFAULT_MAX_SPAN = 24 * 3600     # one chain never stretches over more than a day

# Ubiquitous process names that must NOT link findings by name (they appear across
# unrelated activity and would over-merge chains). Used only if no config list is
# supplied. Generic names still link by exact PID.
DEFAULT_GENERIC_PROCS = frozenset({
    "svchost.exe", "services.exe", "lsass.exe", "csrss.exe", "winlogon.exe",
    "wininit.exe", "smss.exe", "explorer.exe", "dwm.exe", "conhost.exe",
    "cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe", "rundll32.exe",
    "regsvr32.exe", "dllhost.exe", "taskhostw.exe", "taskhost.exe", "wmiprvse.exe",
    "mmc.exe", "mshta.exe", "wscript.exe", "cscript.exe", "werfault.exe",
    "searchindexer.exe", "searchprotocolhost.exe", "runtimebroker.exe", "sihost.exe",
    "ctfmon.exe", "spoolsv.exe", "fontdrvhost.exe", "lsaiso.exe", "notepad.exe",
    "msiexec.exe", "wuauclt.exe", "backgroundtaskhost.exe", "applicationframehost.exe",
    "system",
})


def _stage(finding):
    return (finding.get("attack") or {}).get("tactic") or "其他"


def _generic_address(ip, generic_ips):
    """True for an address that must not link findings: a listed resolver, or a local one
    (private, shared, loopback, link-local, multicast, unspecified). Documentation ranges
    (203.0.113.0/24 ...) are NOT local: they stand in for real addresses in examples."""
    ip = str(ip).strip().lower()
    return ip in generic_ips or util.is_local_ip(ip)


def _entities(f, generic_procs, generic_ips=DEFAULT_GENERIC_IPS, generic_domains=frozenset()):
    """Linking keys for a finding. A process name in `generic_procs` is skipped as a
    `proc:` key (and as an `ent:` primary) so it cannot merge unrelated findings by
    name; such a finding still links through its exact `pid:` keys. The same goes for
    shared resolver / private addresses and for configured generic domains."""
    ent = f.get("intel", {}) or {}
    keys = set()
    for ip in ent.get("ips", []):
        if ip and not _generic_address(ip, generic_ips):
            keys.add("ip:" + ip)
    for d in ent.get("domains", []):
        if d and str(d).lower() not in generic_domains:
            keys.add("dom:" + d)
    for proc in ent.get("procs", []):
        if proc and str(proc).lower() not in generic_procs:
            keys.add("proc:" + str(proc).lower())
    for pid in ent.get("pids", []):
        if pid is not None:
            keys.add("pid:" + str(pid))
    for sess in ent.get("sessions", []):
        if sess:
            keys.add("sess:" + str(sess))
    prim = ent.get("primary")
    if prim and str(prim).lower() not in generic_procs:
        keys.add("ent:" + str(prim).lower())
    return keys


def correlate(findings, time_window=600, generic_procs=None, generic_ips=None,
              generic_domains=None, max_span=DEFAULT_MAX_SPAN):
    """Cluster findings by shared entity, then split by time window; emit chains >=2 stages.

    Entities include IPs, domains, non-generic process names (proc:) and PIDs (pid:).
    These keys pull an injection alert, its source/victim processes and that process's
    network activity into one chain (e.g. updater.exe beaconing, injecting into
    notepad.exe, and dumping LSASS all cluster via proc:updater.exe). Generic names
    (cmd.exe, svchost.exe, ...) are excluded from name-linking to avoid over-merging;
    they still link by exact PID."""
    if generic_procs is None:
        generic_procs = DEFAULT_GENERIC_PROCS
    else:
        generic_procs = {str(x).lower() for x in generic_procs}
    generic_ips = DEFAULT_GENERIC_IPS if generic_ips is None else \
        DEFAULT_GENERIC_IPS | {str(x).strip().lower() for x in generic_ips}
    generic_domains = frozenset(str(x).lower() for x in (generic_domains or ()))
    # union-find over findings sharing any entity
    parent = list(range(len(findings)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x, y):
        parent[find(x)] = find(y)

    ent_map = {}
    for idx, f in enumerate(findings):
        for e in _entities(f, generic_procs, generic_ips, generic_domains):
            if e in ent_map:
                union(idx, ent_map[e])
            else:
                ent_map[e] = idx

    clusters = {}
    for idx in range(len(findings)):
        clusters.setdefault(find(idx), []).append(idx)

    chains = []
    for members in clusters.values():
        group = [findings[i] for i in members]
        for sub in _split_by_time(group, time_window, max_span):
            stages = {}
            for f in sub:
                stages.setdefault(_stage(f), []).append(f)
            if len([s for s in stages if s in STAGE_ORDER]) >= 2:
                chains.append(_build_chain(sub, stages, generic_procs, generic_ips, generic_domains))
    chains.sort(key=lambda c: c["score"], reverse=True)
    return chains


def _split_by_time(group, window, max_span=DEFAULT_MAX_SPAN):
    """Split a cluster into time buckets: a gap longer than `window` starts a new one, and so
    does a bucket that would stretch over more than `max_span` seconds (otherwise a trickle of
    findings, each a few minutes after the last, chains days of unrelated activity)."""
    timed = sorted([f for f in group if f.get("time")], key=lambda f: f["time"])
    untimed = [f for f in group if not f.get("time")]
    if not timed:
        return [group] if len(group) >= 2 else []
    buckets = []
    cur = [timed[0]]
    for f in timed[1:]:
        gap_ok = f["time"] - cur[-1]["time"] <= window
        span_ok = not max_span or f["time"] - cur[0]["time"] <= max_span
        if gap_ok and span_ok:
            cur.append(f)
        else:
            buckets.append(cur)
            cur = [f]
    buckets.append(cur)
    # attach untimed findings to the largest bucket (shared entity already guaranteed)
    if untimed and buckets:
        buckets.sort(key=len, reverse=True)
        buckets[0].extend(untimed)
    return [b for b in buckets if len(b) >= 2]


SEV_SCORE = {"critical": 40, "high": 25, "medium": 12, "low": 5, "info": 1}


def _build_chain(sub, stages, generic_procs, generic_ips=DEFAULT_GENERIC_IPS,
                 generic_domains=frozenset()):
    present = [s for s in STAGE_ORDER if s in stages]
    score = 0
    for f in sub:
        score += SEV_SCORE.get(f.get("severity"), 5)
    score += len(present) * 10  # more distinct stages -> higher score
    score = util.clamp(score, 0, 100)
    confidence = util.clamp(len(present) / len(STAGE_ORDER) + (0.1 * (len(sub) - 1)), 0, 1)
    ents = set()
    for f in sub:
        ents |= _entities(f, generic_procs, generic_ips, generic_domains)
    times = [f["time"] for f in sub if f.get("time")]
    processes = sorted(e.split(":", 1)[1] for e in ents if e.startswith("proc:"))
    return {
        "processes": processes,
        "id": util.stable_id(*sorted(f["id"] for f in sub)),
        "score": round(score, 1),
        "confidence": round(confidence, 2),
        "stages": present,
        "entities": sorted(ents),
        "findings": [f["id"] for f in sub],
        "titles": [f["title"] for f in sub],
        "start": min(times) if times else None,
        "end": max(times) if times else None,
        "sources": sorted({f.get("source") for f in sub if f.get("source")}),
        "ai_count": sum(1 for f in sub if f.get("source") == "ai"),
    }


# ---------------------------------------------------------------------------
# Attack-chain timeline dataset (consumed by the web chart and the HTML report)
# ---------------------------------------------------------------------------

# Lane order for the timeline (y axis). Tactics outside this list fall into "其他".
TIMELINE_LANES = ["初始访问", "发现", "执行", "持久化", "凭据访问", "横向移动",
                  "指挥控制", "外传", "防御规避", "影响", "资源开发", "其他"]

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def chain_timelines(findings, chains, max_chains=10, max_events=200):
    """Per-chain ordered event lists.

    A finding without its own timestamp (most host findings) is pinned to the chain's
    earliest known time and flagged `estimated`, so the chart can draw it hollow instead
    of pretending the time is real. A chain with no timed finding at all gets
    `time=None` events, which the chart skips and only counts.
    """
    by_id = {f["id"]: f for f in findings}
    out = []
    for c in chains[:max_chains]:
        members = [by_id[i] for i in c["findings"] if i in by_id]
        timed = [f["time"] for f in members if f.get("time")]
        t0 = min(timed) if timed else None
        events = []
        for f in members:
            tactic = (f.get("attack") or {}).get("tactic") or "其他"
            if tactic not in TIMELINE_LANES:
                tactic = "其他"
            events.append({
                "id": f["id"], "title": f["title"], "severity": f["severity"],
                "source": f.get("source"), "tactic": tactic,
                "attack_id": (f.get("attack") or {}).get("id"),
                "time": f.get("time") or t0,
                "estimated": not f.get("time"),
                "ai": f.get("source") == "ai",
            })
        # keep the most severe when capping, then order by time
        events.sort(key=lambda e: (_SEV_RANK.get(e["severity"], 5), e["title"]))
        events = events[:max_events]
        events.sort(key=lambda e: (e["time"] is None, e["time"] or 0))
        out.append({
            "chain_id": c["id"], "score": c["score"], "confidence": c["confidence"],
            "stages": c["stages"], "start": c.get("start"), "end": c.get("end"),
            "ai_count": c.get("ai_count", 0), "sources": c.get("sources", []),
            "processes": c.get("processes", []),
            "event_count": len(members),
            "untimed": sum(1 for e in events if e["time"] is None),
            "lanes": [l for l in TIMELINE_LANES if any(e["tactic"] == l for e in events)],
            "events": events,
        })
    return out

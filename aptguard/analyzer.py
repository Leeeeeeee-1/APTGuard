# -*- coding: utf-8 -*-
"""Analysis orchestrator: snapshot -> detect -> correlate -> risk + viz datasets."""
import copy
import json

from . import threat, correlation
from .geoip import GeoIP

SEV_WEIGHT = {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0}
# How many findings of one severity still add to the score. Beyond that a few more of the same
# kind say little (30 ordinary autostart entries are not "critical"); a critical finding forces
# the level anyway (see _risk), so its cap only limits how far it pushes the number.
SEV_COUNT_CAP = {"critical": 10, "high": 8, "medium": 6, "low": 5, "info": 0}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
MAX_MERGED_EVIDENCE = 40


def merge_findings(base, dup):
    """Fold a second finding with the same id into the first, in place. The same rule firing for
    several things (two processes with one name, two same-named autostart values) is ONE finding
    that keeps all of the evidence and every action, instead of dropping all but the first."""
    for line in dup.get("evidence", []):
        if line not in base["evidence"] and len(base["evidence"]) < MAX_MERGED_EVIDENCE:
            base["evidence"].append(line)
    seen = {(a.get("type"), json.dumps(a.get("params"), sort_keys=True, default=str))
            for a in base.get("actions", [])}
    for a in dup.get("actions", []):
        key = (a.get("type"), json.dumps(a.get("params"), sort_keys=True, default=str))
        if key not in seen:
            seen.add(key)
            base.setdefault("actions", []).append(a)
    bi, di = base.setdefault("intel", {}), dup.get("intel") or {}
    for k, v in di.items():
        if isinstance(v, list):
            have = bi.setdefault(k, [])
            for x in v:
                if x not in have:
                    have.append(x)
    if SEV_RANK.get(dup.get("severity"), 5) < SEV_RANK.get(base.get("severity"), 5):
        base["severity"] = dup["severity"]
    if dup.get("time") and (not base.get("time") or dup["time"] < base["time"]):
        base["time"] = dup["time"]
    base["merged"] = base.get("merged", 1) + 1
    return base


class Analyzer(object):
    def __init__(self, cfg, intel, geo=None, ai_intel=None):
        self.cfg = cfg
        self.intel = intel
        self.ai_intel = ai_intel
        self.geo = geo or GeoIP(home_country=cfg["geoip"]["home_country"])
        self._cache = {}

    @staticmethod
    def _shape(obj):
        """A cheap fingerprint of a collected-data object: its identity is checked separately, this
        catches the usual in-place change (a list that grew or shrank)."""
        if isinstance(obj, dict):
            return tuple(sorted((str(k), len(v) if hasattr(v, "__len__") else 0) for k, v in obj.items()))
        return len(obj) if hasattr(obj, "__len__") else 0

    def _cached(self, name, obj, extra, fn):
        """Results of detectors that read data which does NOT change between page refreshes (host
        forensics, AI session logs, the skill/MCP scan). Recomputing them every 15 seconds cost
        seconds each time with a large rule set; the network detectors, which do read live data,
        always run. A hit is a deep copy, because later steps edit the findings they are given.
        Same object + same shape + same `extra` (rule/IOC counts) = same result."""
        key = (self._shape(obj), extra)
        hit = self._cache.get(name)
        if hit is not None and hit[0] is obj and hit[1] == key:
            return copy.deepcopy(hit[2])
        result = fn()
        self._cache[name] = (obj, key, copy.deepcopy(result))
        return result

    def clear_cache(self):
        self._cache.clear()

    def _ioc_size(self):
        return sum(len(b) for b in getattr(self.intel, "store", {}).values())

    @staticmethod
    def _guard(where, fn, *args):
        """Run one family of detectors. If it crashes, its results are replaced by a visible
        "check did not run" finding, so a bad record cannot take the whole page down."""
        try:
            return fn(*args)
        except Exception as e:
            return [threat.internal_error_finding(where, e)]

    def analyze(self, flows, dns_table, forensics=None, ai_sessions=None, aitools=None):
        net = self._guard("网络检测", threat.detect_network, flows, dns_table, self.intel, self.geo, self.cfg)
        sysf = (self._cached("system", forensics, self._ioc_size(),
                             lambda: self._guard("主机检测", threat.detect_system, forensics, self.intel, self.cfg))
                if forensics else [])
        cross = (self._guard("联动检测", threat.detect_cross, net + sysf, forensics)
                 if forensics else [])
        ai = (self._cached("ai", ai_sessions, (id(self.ai_intel), len(self.ai_intel.rules)),
                           lambda: self._guard("AI 会话检测", threat.detect_ai, ai_sessions, self.ai_intel, self.cfg))
              if (ai_sessions and self.ai_intel) else [])
        tools = (self._cached("aitools", aitools, aitools.get("generated") if isinstance(aitools, dict) else 0,
                              lambda: self._guard("AI 工具检测", threat.detect_aitools, aitools))
                 if aitools else [])
        findings = net + sysf + cross + ai + tools
        # Same id = same rule about the same entity. Keep one finding and fold the rest in.
        by_id, uniq = {}, []
        for f in findings:
            first = by_id.get(f["id"])
            if first is None:
                by_id[f["id"]] = f
                uniq.append(f)
            else:
                merge_findings(first, f)
        an = self.cfg["analysis"]
        chains = correlation.correlate(
            uniq, generic_procs=an.get("correlation_generic_procs"),
            generic_ips=an.get("correlation_generic_ips"),
            generic_domains=an.get("correlation_generic_domains"),
            max_span=an.get("correlation_max_span", correlation.DEFAULT_MAX_SPAN))
        risk = self._risk(uniq, chains)
        return {
            "findings": uniq,
            "chains": chains,
            "risk": risk,
            "stats": self._stats(flows, dns_table),
        }

    def _risk(self, findings, chains):
        score = 0
        counts = {k: 0 for k in SEV_WEIGHT}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        for sev, n in counts.items():
            score += SEV_WEIGHT.get(sev, 0) * min(n, SEV_COUNT_CAP.get(sev, n))
        chain_bonus = max((c["score"] for c in chains), default=0) * 0.5
        total = min(100, score + chain_bonus)
        if total >= 70 or counts.get("critical"):
            level = "critical"
        elif total >= 40:
            level = "high"
        elif total >= 15:
            level = "medium"
        elif total > 0:
            level = "low"
        else:
            level = "info"
        return {"score": round(total, 1), "level": level, "severity_counts": counts}

    def _stats(self, flows, dns_table):
        total_bytes = sum(f["bytes"] for f in flows)
        protos = {}
        for f in flows:
            protos[f["proto"]] = protos.get(f["proto"], 0) + 1
        return {
            "flow_count": len(flows),
            "total_bytes": total_bytes,
            "proto_dist": protos,
            "dns_domains": len(set(dns_table.query_count) | set(dns_table.response_count)),
        }

    def build_viz(self, flows, dns_rows, findings, chains):
        """Build datasets for the frontend charts."""
        return {
            "topology": self._topology(flows, dns_rows),
            "timeline": self._timeline(flows),
            "proto": self._proto(flows),
            "top_ports": self._top_ports(flows),
            "severity": self._severity(findings),
            "attack_heat": self._attack_heat(findings),
            "sev_by_source": self._sev_by_source(findings),
            "chain_matrix": self._chain_matrix(chains),
            "chain_timelines": correlation.chain_timelines(findings, chains),
            "top_chain_score": max((c["score"] for c in chains), default=0),
        }

    def _topology(self, flows, dns_rows):
        nodes, links, seen = [], [], set()
        ip_dom = {}
        for r in dns_rows:
            for ip in r["ips"]:
                ip_dom.setdefault(ip, set()).add(r["domain"])

        def node(nid, cat):
            if nid not in seen:
                seen.add(nid)
                nodes.append({"id": nid, "category": cat})

        for f in flows[:500]:
            lp = f["process"] or ("PID %s" % f["pid"] if f["pid"] else "本机")
            node(f["local_ip"], "host")
            node(lp, "process")
            node(f["remote_ip"], "ioc" if f.get("ioc") else "remote")
            links.append({"source": f["local_ip"], "target": lp})
            links.append({"source": lp, "target": f["remote_ip"]})
            for dom in ip_dom.get(f["remote_ip"], []):
                node(dom, "domain")
                links.append({"source": dom, "target": f["remote_ip"]})
        return {"nodes": nodes, "links": links}

    def _timeline(self, flows):
        buckets = {}
        for f in flows:
            if not f.get("first_ts"):
                continue
            b = int(f["first_ts"] // 60) * 60
            buckets[b] = buckets.get(b, 0) + f["bytes"]
        return sorted([[k, v] for k, v in buckets.items()])

    def _proto(self, flows):
        d = {}
        for f in flows:
            d[f["proto"]] = d.get(f["proto"], 0) + 1
        return [{"name": k, "value": v} for k, v in d.items()]

    def _top_ports(self, flows):
        d = {}
        for f in flows:
            d[f["remote_port"]] = d.get(f["remote_port"], 0) + 1
        top = sorted(d.items(), key=lambda kv: kv[1], reverse=True)[:10]
        return [{"port": p, "count": c} for p, c in top]

    def _severity(self, findings):
        d = {}
        for f in findings:
            d[f["severity"]] = d.get(f["severity"], 0) + 1
        return [{"name": k, "value": v} for k, v in d.items()]

    def _attack_heat(self, findings):
        tactics, sevs = [], ["critical", "high", "medium", "low"]
        cell = {}
        for f in findings:
            t = (f.get("attack") or {}).get("tactic") or "其他"
            if t not in tactics:
                tactics.append(t)
            cell[(t, f["severity"])] = cell.get((t, f["severity"]), 0) + 1
        data = []
        for ti, t in enumerate(tactics):
            for si, s in enumerate(sevs):
                data.append([ti, si, cell.get((t, s), 0)])
        return {"tactics": tactics, "severities": sevs, "data": data}

    def _sev_by_source(self, findings):
        d = {}
        for f in findings:
            key = (f["source"], f["severity"])
            d[key] = d.get(key, 0) + 1
        return [{"source": k[0], "severity": k[1], "count": v} for k, v in d.items()]

    def _chain_matrix(self, chains):
        return [{"id": c["id"], "stages": c["stages"], "score": c["score"],
                 "confidence": c["confidence"]} for c in chains]

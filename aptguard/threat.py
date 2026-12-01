# -*- coding: utf-8 -*-
"""Threat detection: network and host/system rules. Every finding is explainable."""
import contextlib
import re

from . import util

# Common backdoor / suspicious outbound ports and mining pools.
BACKDOOR_PORTS = {4444, 4445, 5555, 6666, 6667, 1337, 31337, 12345, 9001, 8081}
# Ports that are just as common for ordinary services (a web app on 8081, Tor/relay on 9001, ADB on
# 5555): toward the internet a lead (medium), toward a private address not worth a finding.
AMBIGUOUS_PORTS = {8081, 9001, 5555}
MINING_PORTS = {3333, 4444, 5555, 7777, 14444, 45560}
MINING_DOMAINS = ("pool.", "xmr", "minexmr", "nanopool", "miningpool", "stratum")
SYSTEM_PROC_NAMES = {"svchost.exe", "lsass.exe", "services.exe", "csrss.exe",
                     "winlogon.exe", "explorer.exe", "smss.exe", "wininit.exe"}
TEMP_DIR_HINTS = ("\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\",
                  "\\downloads\\", "\\public\\", "\\programdata\\", "\\users\\public\\")


def finding(severity, title, attack, description, evidence, recommendation,
            source, entities=None, actions=None, ts=None, uid=None):
    """`uid` tells apart findings that share a title and a primary entity (the same autostart
    name in two registry keys, say); without it the analyzer would drop all but the first as a
    duplicate and their evidence and actions would be lost."""
    ids = [title, source, (entities or {}).get("primary")]
    if uid is not None:
        ids.append(uid)
    return {
        "id": util.stable_id(*ids),
        "severity": severity,
        "title": title,
        "attack": attack,
        "description": description,
        "evidence": list(evidence),
        "recommendation": recommendation,
        "actions": actions or [],
        "intel": entities or {},
        "source": source,
        "time": ts,
    }


# ATT&CK helper
def atk(tid, name, tactic):
    return {"id": tid, "name": name, "tactic": tactic}


def _rows(d, key):
    """The list under `key` in a collected-data dict, keeping only dict items. A field that is
    missing, null or the wrong type is an empty list: one odd value from a collector must not
    stop every rule that follows."""
    v = d.get(key) if isinstance(d, dict) else None
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _low(v):
    """A collected value as lower-case text, whatever it was (None, a number ...)."""
    return str(v if v is not None else "").lower()


@contextlib.contextmanager
def _isolated(out, label):
    """Inside the block a crash becomes a visible finding and the loop goes on with the next item."""
    try:
        yield
    except Exception as e:
        out.append(internal_error_finding(label, e))


def _strings(d, key):
    v = d.get(key) if isinstance(d, dict) else None
    return [x for x in v if isinstance(x, (str, int))] if isinstance(v, list) else []


def internal_error_finding(where, exc):
    """A rule that crashed becomes a visible finding instead of silently missing (or taking the whole
    analysis down). Low severity: it says "a check did not run", not "something is wrong"."""
    return finding(
        "low", "检测规则出错: %s" % where, atk("", "检测规则没有运行", "其他"),
        "这条检测规则在处理收集到的数据时出错,它的结果缺失。其他规则不受影响。",
        ["规则: %s" % where, "错误: %s: %s" % (type(exc).__name__, str(exc)[:200])],
        "把这条信息和对应的数据文件一起报告;在修好之前,这一类发现可能漏报。",
        "internal", {"primary": "error:%s" % where}, [], None)


# ---------------------------------------------------------------------------
# Network detection
# ---------------------------------------------------------------------------

def detect_network(flows, dns_table, intel, geo, cfg, incident_ts=None):
    a = cfg["analysis"]
    findings = []
    ip_to_domains = dns_table.ip_to_domains

    # group flows by remote host once (avoid rescanning all flows per target)
    by_remote = {}
    for f in flows:
        by_remote.setdefault(f["remote_ip"], []).append(f)

    for remote_ip, group in by_remote.items():
        foreign = geo.is_foreign(remote_ip)

        # 1. direct IP IOC
        meta = intel.match_ip(remote_ip)
        if meta:
            for f in group:
                f["ioc"] = True
                if "ioc" not in f["tags"]:          # analysing the same flows again must not pile tags up
                    f["tags"].append("ioc")
            findings.append(finding(
                "critical", "通信目标命中 IP 情报",
                atk("T1071", "应用层协议(C2)", "指挥控制"),
                "远端地址出现在本地 IOC 库中。",
                ["目标: %s" % remote_ip, "来源: %s" % meta.get("source", "?"),
                 "家族: %s" % meta.get("family", "?")],
                "核实业务必要性后封禁该出站地址并排查相关进程。",
                "network", {"primary": remote_ip, "ips": [remote_ip]},
                [{"type": "block_ip_out", "params": {"ip": remote_ip}, "desc": "封禁出站 IP"}],
                _first_ts(group)))

        # 2. shared CDN IP: any associated domain is an IOC
        cdn_hits = intel.match_ip_shared_cdn(remote_ip, ip_to_domains)
        for dom, ioc_name, dmeta in cdn_hits:
            findings.append(finding(
                "high", "共享 IP 上关联到恶意域名",
                atk("T1071.001", "Web 协议(C2)", "指挥控制"),
                "该 IP 可能是共享 CDN，但其关联域名命中情报。",
                ["IP: %s" % remote_ip, "命中域名: %s" % ioc_name, "请求域名: %s" % dom],
                "按域名而非 IP 封禁，避免误伤共享 CDN 上的正常服务。",
                "network", {"primary": remote_ip, "ips": [remote_ip], "domains": [ioc_name]},
                [], _first_ts(group)))

        # 3. fixed-period C2 heartbeat
        hb = _heartbeat(group, a)
        if hb:
            period, cv, samples = hb
            # A regular poll is how update checks, sync clients and keep-alives behave too, so on its
            # own it is a lead, not a verdict: high toward a foreign address, medium otherwise. It
            # becomes critical through what it is combined with (an IOC hit, an attack chain).
            sev = "high" if foreign else "medium"
            findings.append(finding(
                sev, "疑似 C2 回连(固定周期心跳)",
                atk("T1071", "应用层协议(C2)", "指挥控制"),
                "目的主机以高度规律的间隔通信，符合信标特征。",
                ["目标: %s" % remote_ip, "平均周期: %.1f 秒" % period,
                 "CV: %.3f" % cv, "样本数: %d" % samples,
                 "境外: %s" % ("是" if foreign else "否/未知")],
                "核实是否为正常轮询；确认异常则封禁目标并排查对应进程。",
                "network", {"primary": remote_ip, "ips": [remote_ip]},
                [{"type": "block_ip_out", "params": {"ip": remote_ip}, "desc": "封禁心跳目标"}],
                _first_ts(group)))

        # 7/8/9. exfiltration (single large, slow aggregate, upload-heavy)
        total_out = sum(f["bytes_out"] for f in group)
        single_big = max((f["bytes_out"] for f in group), default=0)
        total_in = sum(f["bytes_in"] for f in group)
        if single_big >= a["exfil_single_bytes"]:
            findings.append(finding(
                "high", "单会话大流量外传",
                atk("T1041", "通过 C2 通道外传", "外传"),
                "单个会话向外发送了异常大的数据量。",
                ["目标: %s" % remote_ip, "最大出站: %s" % _hsize(single_big)],
                "确认数据内容与去向，必要时封禁并取证。",
                "network", {"primary": remote_ip, "ips": [remote_ip]},
                [{"type": "block_ip_out", "params": {"ip": remote_ip}, "desc": "封禁外传目标"}],
                _first_ts(group)))
        elif total_out >= a["exfil_slow_bytes"] and len(group) >= 3:
            findings.append(finding(
                "medium", "跨会话低速分片外传",
                atk("T1030", "数据分块传输", "外传"),
                "多个小会话累计向同一目标发送了较大数据量。",
                ["目标: %s" % remote_ip, "累计出站: %s" % _hsize(total_out),
                 "会话数: %d" % len(group)],
                "核查是否为同步/备份类业务，否则取证并封禁。",
                "network", {"primary": remote_ip, "ips": [remote_ip]}, [], _first_ts(group)))
        if total_out > 0 and total_out > total_in * 5 and total_out >= a["exfil_slow_bytes"]:
            findings.append(finding(
                "medium", "上行明显大于下行(上传型外传)",
                atk("T1048", "通过非 C2 协议外传", "外传"),
                "与该目标的通信中出站字节远大于入站。",
                ["目标: %s" % remote_ip, "出站: %s" % _hsize(total_out),
                 "入站: %s" % _hsize(total_in)],
                "确认是否为正常上传业务。",
                "network", {"primary": remote_ip, "ips": [remote_ip]}, [], _first_ts(group)))

        # 10. backdoor port
        local_remote = util.is_local_ip(remote_ip)
        for f in group:
            if f["remote_port"] in BACKDOOR_PORTS:
                if local_remote and f["remote_port"] in AMBIGUOUS_PORTS:
                    continue
                if local_remote:
                    port_sev = "medium"           # an internal host on a reverse-shell port: look, but not "high"
                elif f["remote_port"] in AMBIGUOUS_PORTS:
                    port_sev = "medium"
                else:
                    port_sev = "high"
                findings.append(finding(
                    port_sev, "连接常见后门端口",
                    atk("T1571", "非标准端口", "指挥控制"),
                    "出现到常见后门/反向 shell 端口的外连。",
                    ["目标: %s:%d" % (remote_ip, f["remote_port"]),
                     "进程: %s" % (f.get("process") or "?")],
                    "排查对应进程来源，确认异常则结束进程并封禁。",
                    "network", {"primary": remote_ip, "ips": [remote_ip]},
                    [{"type": "block_ip_out", "params": {"ip": remote_ip}, "desc": "封禁后门端口目标"}],
                    f.get("first_ts")))
                break

        # 28. mining pool
        for f in group:
            if f["remote_port"] in MINING_PORTS and not local_remote:
                findings.append(finding(
                    "medium", "疑似矿池端口外连",
                    atk("T1496", "资源劫持(挖矿)", "影响"),
                    "连接到常见挖矿端口。",
                    ["目标: %s:%d" % (remote_ip, f["remote_port"])],
                    "排查挖矿进程并清理。",
                    "network", {"primary": remote_ip, "ips": [remote_ip]}, [], f.get("first_ts")))
                break

    # 5. vertical port scan (one target, many ports)  + 6 SYN half-open
    probe_max = a.get("scan_probe_max_bytes", 400)
    for remote_ip, group in by_remote.items():
        # A scan touches many ports and says almost nothing on each. A server that simply offers
        # many services (a domain controller: DNS, Kerberos, LDAP, SMB, RPC ...) has real traffic on
        # every port, so only connections that carried (nearly) nothing count as probes.
        ports = {f["remote_port"] for f in group if f["proto"] == "TCP"
                 and (f.get("bytes_in", 0) == 0 or f.get("bytes", 0) <= probe_max)}
        if len(ports) >= a["scan_distinct_ports"]:
            syn = sum(f["syn"] for f in group)
            rst = sum(f["rst"] for f in group)
            half_open = (rst and syn and (rst / max(syn, 1)) >= a["scan_syn_rst_ratio"])
            findings.append(finding(
                "medium", "单目标多端口纵向扫描" + ("(SYN 半开)" if half_open else ""),
                atk("T1046", "网络服务发现", "发现"),
                "对单一目标探测了大量端口。",
                ["目标: %s" % remote_ip, "端口数: %d" % len(ports),
                 "SYN: %d RST: %d" % (syn, rst)],
                "确认是否为合法资产扫描，否则定位发起进程。",
                "network", {"primary": remote_ip, "ips": [remote_ip]}, [], _first_ts(group)))

    # 4. lateral movement: one local source reaching many LAN hosts within `lateral_window` seconds.
    # Only private-network hosts count (multicast, link-local and loopback are discovery noise), and
    # the hosts must be reached close together in time, not just over the whole capture.
    by_local = {}
    for f in flows:
        if util.is_lan_ip(f["remote_ip"]):
            by_local.setdefault(f["local_ip"], []).append((f.get("first_ts"), f["remote_ip"]))
    window = a.get("lateral_window", 600)
    for local_ip, seen in by_local.items():
        peak, first = _peak_distinct(seen, window)
        if peak >= a["lateral_distinct_hosts"]:
            findings.append(finding(
                "medium", "内网横向移动/批量连接",
                atk("T1021", "远程服务", "横向移动"),
                "单一主机在 %d 秒内连接了大量内网主机。" % window if first is not None
                else "单一主机连接了大量内网主机(抓包没有时间信息,无法按时间窗判断)。",
                ["源: %s" % local_ip, "内网目标数: %d" % peak]
                + (["时间窗: %d 秒" % window] if first is not None else []),
                "确认是否为合法扫描/部署工具。",
                "network", {"primary": local_ip}, [], first))

    # 11. ICMP anomaly (large/high-freq)
    icmp = [f for f in flows if f["proto"] == "ICMP"]
    big_icmp = [f for f in icmp if f["packets"] >= 100 or (f["bytes"] / max(f["packets"], 1)) > 1000]
    for f in big_icmp:
        findings.append(finding(
            "low", "ICMP 异常(大包或高频)",
            atk("T1095", "非应用层协议", "指挥控制"),
            "ICMP 流量包大或频次高，可能被用作隐蔽信道。",
            ["目标: %s" % f["remote_ip"], "报文: %d" % f["packets"],
             "字节: %s" % _hsize(f["bytes"])],
            "核查 ICMP 用途。",
            "network", {"primary": f["remote_ip"], "ips": [f["remote_ip"]]}, [], f.get("first_ts")))

    # Attach the processes/PIDs behind each remote host so network alerts cluster
    # into the same attack chain as that process's host-side activity.
    remote_procs, remote_pids = {}, {}
    for remote_ip, group in by_remote.items():
        remote_procs[remote_ip] = sorted({f["process"] for f in group if f.get("process")})
        remote_pids[remote_ip] = sorted({f["pid"] for f in group if f.get("pid")})
    for fd in findings:
        if fd.get("source") == "network":
            rip = (fd.get("intel") or {}).get("primary")
            procs = remote_procs.get(rip)
            if procs:
                fd["intel"].setdefault("procs", []).extend(procs)
            pids = remote_pids.get(rip)
            if pids:
                fd["intel"].setdefault("pids", []).extend(pids)

    findings.extend(detect_dns(dns_table, intel, cfg))
    return findings


def _peak_distinct(seen, window):
    """(most distinct hosts inside any `window` seconds, start of that stretch).

    `seen` is [(timestamp or None, host)]. Entries with a timestamp are slid over; when none has
    one the plain count is returned with start None."""
    timed = sorted((t, h) for t, h in seen if t)
    if not timed:
        return len({h for _t, h in seen}), None
    best, best_start, lo = 0, None, 0
    counts = {}
    for hi, (t, host) in enumerate(timed):
        counts[host] = counts.get(host, 0) + 1
        while t - timed[lo][0] > window:
            old = timed[lo][1]
            counts[old] -= 1
            if not counts[old]:
                del counts[old]
            lo += 1
        if len(counts) > best:
            best, best_start = len(counts), timed[lo][0]
    return best, best_start


def _heartbeat(group, a):
    ts = []
    for f in group:
        ts.extend(f.get("ts_samples", []))
    ts = sorted(ts)
    if len(ts) < a["heartbeat_min_samples"]:
        return None
    ivals = util.intervals(ts)
    if len(ivals) < a["heartbeat_min_samples"] - 1:
        return None
    import statistics
    period = statistics.fmean(ivals)
    if period < a["beacon_min_period"]:
        return None
    cv = util.coefficient_of_variation(ivals)
    if cv is not None and cv <= a["heartbeat_cv_max"]:
        return (period, cv, len(ts))
    return None


def detect_dns(dns_table, intel, cfg):
    a = cfg["analysis"]
    findings = []
    for name, qcount in dns_table.query_count.items():
        # domain IOC
        ioc_name, meta = intel.match_domain(name)
        if ioc_name:
            findings.append(finding(
                "critical", "DNS 查询命中域名情报",
                atk("T1071.004", "DNS(C2)", "指挥控制"),
                "查询的域名命中本地情报(后缀匹配)。",
                ["域名: %s" % name, "命中: %s" % ioc_name,
                 "来源: %s" % meta.get("source", "?")],
                "封禁域名解析并排查发起进程。",
                "dns", {"primary": name, "domains": [name]}, [], None))

        # DNS tunnel / long encoded subdomain
        if dns_table.max_len_label.get(name, 0) >= a["dns_tunnel_label_len"]:
            findings.append(finding(
                "high", "疑似 DNS 隧道(超长编码子域)",
                atk("T1071.004", "DNS(C2/外传)", "指挥控制"),
                "子域标签异常长，疑似编码数据外带。",
                ["域名: %s" % name, "最长标签: %d" % dns_table.max_len_label[name]],
                "核查该域名用途，封禁解析。",
                "dns", {"primary": name, "domains": [name]}, [], None))


    # very many different, random-looking sub-domains under one parent: data (or beacons) are being
    # spelled out in the names. CDNs and telemetry hosts do the same legitimately, so a configurable
    # exclusion list of such parents is skipped.
    exclude = tuple(str(x).lower().strip(".") for x in a.get("dns_subdomain_exclude", []))
    threshold = a.get("dns_many_subdomains", 100)
    by_parent = {}
    for name in dns_table.query_count:
        lname = name.lower().strip(".")
        labels = lname.split(".")
        if len(labels) < 3 or any(lname == x or lname.endswith("." + x) for x in exclude):
            continue                    # no sub-domain at all, or under an excluded (CDN, telemetry) name
        parent = ".".join(labels[-2:])
        by_parent.setdefault(parent, set()).add(name)
    for parent, subs in by_parent.items():
        if len(subs) < threshold:
            continue
        random_like = sum(1 for n in subs if util.shannon_entropy(n.split(".")[0]) >= a["dns_dga_entropy"] - 0.4
                          and len(n.split(".")[0]) >= 8)
        if random_like < len(subs) * 0.5:
            continue
        findings.append(finding(
            "medium", "疑似 DNS 隧道(同一域名下大量随机子域)",
            atk("T1071.004", "DNS(C2/外传)", "指挥控制"),
            "同一个上级域名下出现了大量看起来随机的不同子域,常见于用域名拼出数据的隧道。",
            ["上级域名: %s" % parent, "子域数: %d" % len(subs), "随机特征的子域数: %d" % random_like,
             "示例: %s" % ", ".join(sorted(subs)[:3])],
            "核查该域名用途,确认异常则封禁解析。若是 CDN/遥测域名,加入 analysis.dns_subdomain_exclude。",
            "dns", {"primary": parent, "domains": [parent]}, [], None))

    # large TXT responses
    for name, txts in dns_table.txt.items():
        big = [t for t in txts if len(t) >= a["dns_txt_large"]]
        if big:
            findings.append(finding(
                "medium", "大 TXT 响应",
                atk("T1071.004", "DNS(C2)", "指挥控制"),
                "TXT 记录异常大，可能承载载荷。",
                ["域名: %s" % name, "最大 TXT 长度: %d" % max(len(t) for t in big)],
                "核查 TXT 内容。",
                "dns", {"primary": name, "domains": [name]}, [], None))

    # DGA-style high-entropy NXDOMAIN
    for name, nx in dns_table.nxdomain.items():
        labels = name.split(".")
        label = labels[0] if labels else name
        ent = util.shannon_entropy(label)
        if nx >= 1 and ent >= a["dns_dga_entropy"] and len(label) >= 8:
            findings.append(finding(
                "medium", "DGA 风格高熵 NXDOMAIN",
                atk("T1568.002", "域名生成算法", "指挥控制"),
                "查询了高随机性且解析失败的域名，符合 DGA 特征。",
                ["域名: %s" % name, "熵: %.2f" % ent, "NXDOMAIN: %d" % nx],
                "排查是否存在使用 DGA 的恶意进程。",
                "dns", {"primary": name, "domains": [name]}, [], None))

    # DNS fixed-period heartbeat handled at flow layer for UDP/53 if timestamps present
    return findings


# ---------------------------------------------------------------------------
# System / host detection (operates on collected forensic dict)
# ---------------------------------------------------------------------------

def _process_findings(p, intel, findings):
    """Rules about one collected process (name/hash IOC, temp dir, system-name spoof)."""
    name = _low(p.get("name"))
    path = _low(p.get("path"))
    parent = _low(p.get("parent"))
    pent = {"primary": name,
            "procs": [x for x in (name, parent) if x],
            "pids": [x for x in (p.get("pid"), p.get("ppid")) if x is not None]}
    # process IOC / hash IOC
    if intel.match_process(name):
        findings.append(finding(
            "high", "进程命中情报", atk("T1204", "用户执行", "执行"),
            "运行中的进程名命中 IOC。",
            ["进程: %s (PID %s)" % (p.get("name"), p.get("pid")), "路径: %s" % p.get("path")],
            "结束该进程并溯源。", "system",
            dict(pent), [_kill_action(p)], None))
    if p.get("sha256") and intel.match_hash(p.get("sha256")):
        findings.append(finding(
            "critical", "进程文件哈希命中情报", atk("T1204", "用户执行", "执行"),
            "进程可执行文件哈希命中 IOC。",
            ["进程: %s" % p.get("name"), "SHA256: %s" % p.get("sha256")],
            "隔离文件并结束进程。", "system", dict(pent),
            [{"type": "quarantine_file", "params": {"path": p.get("path")}, "desc": "隔离文件"}], None))
    # executable in temp / user-writable dir
    if path and any(h in path for h in TEMP_DIR_HINTS):
        findings.append(finding(
            "medium", "可执行文件运行于临时/可写目录",
            atk("T1036", "伪装", "防御规避"),
            "进程镜像位于临时或用户可写目录，常见于投放载荷。",
            ["进程: %s" % p.get("name"), "路径: %s" % p.get("path")],
            "核查来源，必要时隔离。", "system", dict(pent), [], None))
    # system process name spoof (system name running from non-system path)
    if name in SYSTEM_PROC_NAMES and path and "\\windows\\system32\\" not in path \
            and "\\windows\\syswow64\\" not in path and path != "":
        findings.append(finding(
            "high", "系统进程仿冒/路径伪装",
            atk("T1036.005", "合法名称或位置伪装", "防御规避"),
            "使用了系统进程名但运行路径不在系统目录。",
            ["进程: %s" % p.get("name"), "路径: %s" % p.get("path")],
            "立即核查并结束可疑进程。", "system", dict(pent),
            [_kill_action(p)], None))


def _guarded(name, fn, forensics, findings, *extra):
    """Run one group of host rules; if it crashes, record that instead of losing the others."""
    try:
        fn(forensics, findings, *extra)
    except Exception as e:
        findings.append(internal_error_finding(name.strip("_"), e))


def detect_system(forensics, intel, cfg):
    findings = []
    if not forensics:
        return findings

    for p in _rows(forensics, "processes"):
        try:
            _process_findings(p, intel, findings)
        except Exception as e:           # one malformed process record must not hide the others
            findings.append(internal_error_finding("进程 %s" % p.get("pid"), e))

    _guarded("_persist_findings", _persist_findings, forensics, findings)
    _guarded("_event_findings", _event_findings, forensics, findings)
    _guarded("_hosts_findings", _hosts_findings, forensics, findings)
    _guarded("_lsa_findings", _lsa_findings, forensics, findings)
    _guarded("_startup_folder_findings", _startup_folder_findings, forensics, findings, intel)
    _guarded("_autologon_findings", _autologon_findings, forensics, findings)
    _guarded("_logon_findings", _logon_findings, forensics, findings)
    _guarded("_group_change_findings", _group_change_findings, forensics, findings)
    _guarded("_firewall_findings", _firewall_findings, forensics, findings)
    _guarded("_process_behavior_findings", _process_behavior_findings, forensics, findings)
    _guarded("_dll_sideload_findings", _dll_sideload_findings, forensics, findings)
    _guarded("_prefetch_findings", _prefetch_findings, forensics, findings)
    _guarded("_memscan_findings", _memscan_findings, forensics, findings)
    _guarded("_sysmon_findings", _sysmon_findings, forensics, findings)
    return findings


def _delete_value(hive, path, name, desc="删除该值"):
    return {"type": "delete_reg_value", "params": {"hive": hive, "path": path, "name": name}, "desc": desc}


def _persist_findings(f, out):
    for item in _rows(f, "run_keys"):
        out.append(finding(
            "medium", "注册表启动项", atk("T1547.001", "注册表 Run 键/启动文件夹", "持久化"),
            "存在自启动注册表项。",
            ["位置: %s" % item.get("location"), "名称: %s" % item.get("name"),
             "命令: %s" % item.get("value")],
            "确认是否为合法软件，否则删除该值。", "system",
            {"primary": item.get("name")},
            [_delete_value(item.get("hive"), item.get("path"), item.get("name"), "删除启动项")], None,
            uid="%s|%s|%s" % (item.get("hive"), item.get("path"), item.get("name"))))
    for item in _rows(f, "appinit"):
        enabled = item.get("enabled")
        out.append(finding(
            "high" if enabled else "medium", "AppInit_DLLs 被设置",
            atk("T1546.010", "AppInit DLLs", "持久化"),
            "AppInit_DLLs 列出的 DLL 会被注入每个加载 user32.dll 的进程。"
            + ("" if enabled else "LoadAppInit_DLLs 当前为 0(系统暂不加载),但随时可被打开。"),
            ["视图: %s" % item.get("view"), "DLL: %s" % ", ".join(item.get("dlls") or []),
             "LoadAppInit_DLLs: %s" % ("开" if enabled else "关"),
             "要求签名: %s" % ("是" if item.get("require_signed") else "否")],
            "核实这些 DLL 的来源;正常系统上该值为空。", "system",
            {"primary": "appinit:%s" % item.get("view")},
            [_delete_value(item.get("hive"), item.get("path"), item.get("name"), "清空 AppInit_DLLs")],
            None, uid="%s|%s" % (item.get("view"), item.get("value"))))
    for item in _rows(f, "active_setup"):
        if not item.get("suspicious"):
            continue
        out.append(finding(
            "high", "Active Setup 可疑 StubPath", atk("T1547.014", "Active Setup", "持久化"),
            "Active Setup 组件的 StubPath 会在每个用户登录时执行一次,常被用来做隐蔽持久化。",
            ["组件: %s %s" % (item.get("component"), item.get("label") or ""),
             "StubPath: %s" % item.get("stub"), "原因: %s" % item.get("reason")],
            "核实该命令来源,确认异常则删除 StubPath。", "system",
            {"primary": "activesetup:%s" % item.get("component")},
            [_delete_value(item.get("hive"), item.get("path"), item.get("name"), "删除 StubPath")],
            None, uid="%s|%s" % (item.get("view"), item.get("component"))))
    be = f.get("boot_execute") or {}
    if be.get("tampered"):
        shown = ["%s: %s(默认: %s)" % (e["name"], " | ".join(e["value"]) or "<空>",
                                       " | ".join(e["default"]) or "<空>") for e in (be.get("entries") or [])]
        out.append(finding(
            "high", "BootExecute/SetupExecute 被修改", atk("T1547", "启动或登录自动执行", "持久化"),
            "会话管理器在 Windows 启动早期执行的程序列表不是默认值,可用于开机时就运行的持久化。",
            shown, "核实这些程序;BootExecute 默认应只有 autocheck autochk *。需要手动恢复。",
            "system", {"primary": "bootexecute"}, [], None))
    for item in _rows(f, "appcert_dlls"):
        out.append(finding(
            "high", "AppCertDLLs 存在项", atk("T1546.009", "AppCert DLLs", "持久化"),
            "AppCertDLLs 里的 DLL 会被注入每个调用 CreateProcess 的进程;干净系统上这个键不存在。",
            ["名称: %s" % item.get("name"), "DLL: %s" % item.get("value")],
            "核实该 DLL,确认异常则删除该值并隔离文件。", "system",
            {"primary": "appcert:%s" % item.get("name")},
            [_delete_value(item.get("hive"), item.get("path"), item.get("name"), "删除 AppCertDLLs 项")],
            None, uid=item.get("name")))
    for t in _rows(f, "scheduled_tasks"):
        if t.get("suspicious"):
            out.append(finding(
                "medium", "可疑计划任务", atk("T1053.005", "计划任务", "持久化"),
                "计划任务指向可疑命令或路径。",
                ["任务: %s" % t.get("name"), "动作: %s" % t.get("action")],
                "停用或删除该任务。", "system", {"primary": t.get("name")},
                [{"type": "disable_task", "params": {"name": t.get("name")}, "desc": "禁用任务"}], None))
    for s in _rows(f, "services"):
        if s.get("suspicious"):
            out.append(finding(
                "high", "服务 DLL/路径可疑", atk("T1543.003", "Windows 服务", "持久化"),
                "服务的 ServiceDll 或镜像路径可疑。",
                ["服务: %s" % s.get("name"), "路径: %s" % s.get("path")],
                "停止并禁用该服务后核查。", "system", {"primary": s.get("name")},
                [{"type": "stop_disable_service", "params": {"name": s.get("name")}, "desc": "停止并禁用服务"}], None))
    for w in _rows(f, "wmi"):
        out.append(finding(
            "high", "WMI 事件订阅持久化", atk("T1546.003", "WMI 事件订阅", "持久化"),
            "存在 WMI 事件消费者/过滤器绑定，常用于隐蔽持久化。",
            ["消费者: %s" % w.get("consumer"), "过滤器: %s" % w.get("filter")],
            "删除对应 WMI 消费者/过滤器/绑定。", "system", {"primary": w.get("consumer")},
            [{"type": "remove_wmi", "params": {"consumer": w.get("consumer")}, "desc": "删除 WMI 订阅"}], None))
    for i in _rows(f, "ifeo"):
        out.append(finding(
            "high", "IFEO 劫持", atk("T1546.012", "IFEO 注入", "持久化"),
            "映像劫持(IFEO)Debugger 被设置。",
            ["目标程序: %s" % i.get("image"), "Debugger: %s" % i.get("debugger")],
            "删除该 IFEO Debugger 值。", "system", {"primary": i.get("image")},
            [{"type": "delete_ifeo", "params": {"image": i.get("image")}, "desc": "删除 IFEO Debugger"}], None))
    wl = f.get("winlogon") or {}
    if wl.get("tampered"):
        acts = [{"type": "restore_winlogon", "params": {}, "desc": "还原 Winlogon"}]
        if wl.get("taskman"):
            acts.append(_delete_value("HKLM", r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                                      "Taskman", "删除 Taskman"))
        what = [n for n, bad in (("Shell", wl.get("shell_tampered")), ("Userinit", wl.get("userinit_tampered")),
                                 ("Taskman", bool(wl.get("taskman")))) if bad] or ["Shell/Userinit"]
        out.append(finding(
            "high", "Winlogon 篡改", atk("T1547.004", "Winlogon 帮助程序 DLL", "持久化"),
            "Winlogon %s 被修改。" % "、".join(what),
            ["Shell: %s" % wl.get("shell"), "Userinit: %s" % wl.get("userinit"),
             "Taskman: %s" % (wl.get("taskman") or "<无>")],
            "还原 Winlogon 默认值。", "system", {"primary": "winlogon"}, acts, None))


def _event_findings(f, out):
    ev = f.get("events_summary") or {}
    if ev.get("failed_logons", 0) >= 10:
        out.append(finding(
            "medium", "口令爆破特征(大量 4625)", atk("T1110", "暴力破解", "凭据访问"),
            "出现大量登录失败事件。",
            ["失败登录数: %d" % ev["failed_logons"]],
            "核查来源 IP 与账户，必要时封禁。", "system", {"primary": "4625"}, [], None))
    if ev.get("audit_cleared", 0):
        out.append(finding(
            "high", "安全日志被清除(1102)", atk("T1070.001", "清除 Windows 事件日志", "防御规避"),
            "检测到审计日志清除事件。",
            ["清除次数: %d" % ev["audit_cleared"]],
            "视为高危信号，结合其他证据研判。", "system", {"primary": "1102"}, [], None))
    if ev.get("new_accounts", 0):
        out.append(finding(
            "medium", "新建账户(4720)", atk("T1136.001", "本地账户创建", "持久化"),
            "检测到新建本地账户。",
            ["新建账户数: %d" % ev["new_accounts"]],
            "确认账户合法性。", "system", {"primary": "4720"}, [], None))
    if ev.get("service_installed", 0):
        out.append(finding(
            "medium", "服务安装(7045)", atk("T1543.003", "Windows 服务", "持久化"),
            "检测到新服务安装事件。",
            ["安装次数: %d" % ev["service_installed"]],
            "核查新装服务。", "system", {"primary": "7045"}, [], None))


def _hosts_findings(f, out):
    for h in _rows(f, "hosts_entries"):
        if h.get("suspicious"):
            out.append(finding(
                "medium", "hosts 重定向", atk("T1565.001", "存储数据篡改", "影响"),
                "hosts 文件将域名指向可疑地址。",
                ["条目: %s -> %s" % (h.get("host"), h.get("ip"))],
                "清理该 hosts 行(已自动备份)。", "system", {"primary": h.get("host")},
                [{"type": "clean_hosts", "params": {"host": h.get("host")}, "desc": "清理 hosts 行"}], None))


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _first_ts(group):
    ts = [f.get("first_ts") for f in group if f.get("first_ts")]
    return min(ts) if ts else None


def _hsize(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return "%.1f %s" % (n, unit)
        n /= 1024
    return "%.1f PB" % n


# ---------------------------------------------------------------------------
# Additional system detections (spec items 6, 11, 13, 14, 17, 19-27)
# ---------------------------------------------------------------------------

# Default LSA packages shipped by Windows; anything else is suspicious.
DEFAULT_LSA_PACKAGES = {
    "kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u",
    "cloudap", "negoexts", "livessp", "", "rassfm",
}
DEFAULT_LSA_NOTIFY = {"scecli", "", "rassfm", "fpelnt"}

STARTUP_SUSPECT_EXT = (".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr",
                       ".jar", ".hta", ".com", ".pif")
# a shortcut's target is not read here, so on its own it is only a lead
STARTUP_SHORTCUT_EXT = (".lnk", ".url")

WEB_PARENT_PROCS = {"w3wp.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "php.exe",
                    "tomcat.exe", "tomcat9.exe", "sqlservr.exe", "javaw.exe"}
SHELL_CHILD_PROCS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
                     "cscript.exe", "bash.exe", "certutil.exe", "bitsadmin.exe"}

# Process command-line behavior signatures: (matcher, severity, title, attack, tactic, rec)
_BEHAVIOR_RULES = []


def _kw_regex(kw):
    """A keyword as a whole token run: not glued to letters/digits/underscore/hyphen on either side,
    and any blank in it matches any run of blanks. Plain substring matching made `quser` match
    inside other words and `arp -a` match `arp -all`."""
    k = kw.lower().strip()
    body = r"\s+".join(re.escape(t) for t in k.split())
    pre = r"(?<![\w-])" if k[0].isalnum() else r"(?<![\w])"
    post = r"(?![\w-])" if k[-1].isalnum() else ""
    return re.compile(pre + body + post)


def _sig(keywords, all_required=False, at_least=1):
    """Matcher over a lower-cased command line. `all_required`: every keyword; `at_least`: this many
    DIFFERENT keywords (a lone `systeminfo` is routine, a chain of recon commands is not)."""
    rxs = [_kw_regex(k) for k in keywords]

    def match(cmd):
        hits = sum(1 for rx in rxs if rx.search(cmd))
        if all_required:
            return hits == len(rxs)
        return hits >= at_least
    return match


_PS_HOST = re.compile(r"(?<![\w-])(powershell|pwsh)(\.exe)?(?![\w-])")
_PS_ENCODED = re.compile(r"(?<![\w-])-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{8,}")
_DOWNLOADERS = ("invoke-webrequest", "invoke-restmethod", "downloadstring", "downloadfile", "iwr")
_RUNNERS = ("iex", "invoke-expression")


def _ps_encoded(cmd):
    """PowerShell given a base64 command: needs a PowerShell host AND an -enc style switch with
    a payload after it (so `-enc` in another tool's arguments does not count)."""
    return bool(_PS_HOST.search(cmd) and _PS_ENCODED.search(cmd))


def _download_and_run(cmd):
    return (any(_kw_regex(d).search(cmd) for d in _DOWNLOADERS)
            and any(_kw_regex(r).search(cmd) for r in _RUNNERS))


def _any_of(*matchers):
    return lambda cmd: any(m(cmd) for m in matchers)


def _init_behavior_rules():
    if _BEHAVIOR_RULES:
        return
    R = _BEHAVIOR_RULES
    R.append((_sig(["sekurlsa", "lsadump", "mimikatz"]), "critical",
              "疑似凭据转储(Mimikatz 特征)",
              ("T1003.001", "LSASS 内存", "凭据访问"),
              "命令行出现凭据转储工具特征。"))
    R.append((_sig(["lsass", "minidump"], all_required=True), "critical",
              "疑似 LSASS 内存转储",
              ("T1003.001", "LSASS 内存", "凭据访问"),
              "尝试对 lsass 进程做内存转储以窃取凭据。"))
    R.append((_sig(["lsass", "procdump"], all_required=True), "critical",
              "疑似用 ProcDump 转储 LSASS",
              ("T1003.001", "LSASS 内存", "凭据访问"),
              "使用 ProcDump 导出 lsass 内存。"))
    R.append((_sig(["comsvcs.dll", "minidump"], all_required=True), "critical",
              "疑似 comsvcs MiniDump 转储 LSASS",
              ("T1003.001", "LSASS 内存", "凭据访问"),
              "利用 comsvcs.dll MiniDump 导出进程内存。"))
    R.append((_sig(["vssadmin delete shadows", "wmic shadowcopy delete",
                    "delete catalog", "win32_shadowcopy", "bcdedit /set {default} recoveryenabled no",
                    "wbadmin delete"]), "critical",
              "疑似勒索行为(删除卷影/备份)",
              ("T1490", "抑制系统恢复", "影响"),
              "删除卷影副本或备份，常见于勒索软件发作前。"))
    R.append((_sig(["createremotethread", "virtualallocex", "writeprocessmemory",
                    "reflectiveload", "set-mpthread"]), "medium",
              "命令行含进程注入 API 关键字(弱信号)",
              ("T1055", "进程注入", "防御规避"),
              "命令行出现注入 API 名称。仅为关键字匹配，需结合内存扫描结果研判。"))
    # Recon: these tools are only a signal in company. One `systeminfo` is routine (inventory agents,
    # support scripts); the offensive-looking ones count alone, the routine ones need two together.
    R.append((_any_of(
        _sig(["net group \"domain admins\"", "net group /domain", "nltest /domain_trusts",
              "net user /domain", "net view /domain", "dsquery", "adfind"]),
        _sig(["whoami /all", "whoami /priv", "net localgroup administrators", "quser",
              "systeminfo", "ipconfig /all", "arp -a"], at_least=2)), "medium",
        "疑似主机/域/账户枚举",
        ("T1087", "账户发现", "发现"),
        "执行了批量侦查/枚举命令(进攻性的单条,或多条常规命令串在一起)。"))
    R.append((_sig(["set-mppreference -disablerealtimemonitoring",
                    "add-mppreference -exclusionpath", "sc stop windefend",
                    "sc config windefend start= disabled", "netsh advfirewall set allprofiles state off",
                    "wevtutil cl", "wevtutil clear-log", "auditpol /clear", "fltmc unload",
                    "net stop windefend", "stop-service windefend"]), "high",
              "疑似禁用安全防护/清日志",
              ("T1562.001", "削弱防御(禁用工具)", "防御规避"),
              "尝试关闭杀软/防火墙或清除日志。"))
    R.append((_any_of(_ps_encoded, _download_and_run,
                      _sig(["frombase64string", "iex (new-object", "certutil -urlcache",
                            "bitsadmin /transfer"])), "high",
              "疑似编码/下载执行",
              ("T1059.001", "PowerShell", "执行"),
              "出现 base64 编码命令、先下载再执行,或 certutil/bitsadmin 下载特征。"))
    # downloading alone is what admin scripts and installers do all day
    R.append((lambda cmd: any(_kw_regex(d).search(cmd) for d in _DOWNLOADERS)
              and not _download_and_run(cmd), "low",
              "命令行含下载调用(单独出现常见于正常脚本)",
              ("T1105", "入口工具传输", "指挥控制"),
              "命令行调用了 PowerShell 下载命令,但没有同时出现执行下载内容的写法。"))


def _process_behavior_findings(f, out):
    _init_behavior_rules()
    procs = _rows(f, "processes")
    pid_name = {p.get("pid"): _low(p.get("name")) for p in procs}
    for p in procs:
        with _isolated(out, "进程 %s" % p.get("pid")):
            cmd = _low(p.get("cmdline"))
            name = str(p.get("name") or "?")
            lname = name.lower()
            parent = _low(p.get("parent") or pid_name.get(p.get("ppid")))
            # Link the process, its parent and both PIDs so related stages cluster.
            ent_procs = [x for x in (lname, parent) if x and x != "?"]
            ent_pids = [x for x in (p.get("pid"), p.get("ppid")) if x is not None]
            for matcher, sev, title, attack, desc in _BEHAVIOR_RULES:
                if cmd and matcher(cmd):
                    out.append(finding(
                        sev, title, atk(*attack), desc,
                        ["进程: %s (PID %s)" % (name, p.get("pid")),
                         "父进程: %s" % (parent or "?"),
                         "命令行: %s" % util.truncate(p.get("cmdline"), 300)],
                        "核查该进程来源，确认异常则结束进程并取证。", "system",
                        {"primary": lname, "procs": ent_procs, "pids": ent_pids},
                        [_kill_action(p)], None))
            # Web process spawning a shell (web-shell behavior)
            if parent in WEB_PARENT_PROCS and lname in SHELL_CHILD_PROCS:
                out.append(finding(
                    "high", "Web 进程派生命令行/脚本解释器",
                    atk("T1505.003", "Web Shell", "持久化"),
                    "Web 服务进程派生了 cmd/powershell，疑似 Web Shell 命令执行。",
                    ["父进程: %s" % parent, "子进程: %s (PID %s)" % (name, p.get("pid")),
                     "命令行: %s" % util.truncate(p.get("cmdline"), 300)],
                    "排查 Web 应用是否被植入 WebShell，结束进程并审查站点文件。", "system",
                    {"primary": lname, "procs": [parent, lname], "pids": ent_pids},
                    [_kill_action(p)], None))


def _dll_sideload_findings(f, out):
    """DLL side-loading heuristic: a trusted-named exe in a user-writable dir
    loading a non-system DLL from the same directory."""
    for p in _rows(f, "processes"):
        with _isolated(out, "进程 %s" % p.get("pid")):
            path = _low(p.get("path"))
            mods = p.get("loaded_modules") or []
            if not path or not any(h in path for h in TEMP_DIR_HINTS):
                continue
            base_dir = path.rsplit("\\", 1)[0] if "\\" in path else ""
            for m in mods:
                ml = (m or "").lower()
                if ml.endswith(".dll") and base_dir and base_dir in ml \
                        and "\\windows\\" not in ml:
                    out.append(finding(
                        "high", "疑似 DLL 侧加载",
                        atk("T1574.002", "DLL 侧加载", "防御规避"),
                        "位于用户可写目录的程序从同目录加载了非系统 DLL。",
                        ["进程: %s" % p.get("name"), "镜像: %s" % p.get("path"),
                         "加载 DLL: %s" % m],
                        "核查该目录来源，隔离可疑 DLL 与宿主程序。", "system",
                        {"primary": p.get("name"), "procs": [_low(p.get("name"))],
                         "pids": [p.get("pid")] if p.get("pid") is not None else []},
                        [{"type": "quarantine_file", "params": {"path": m}, "desc": "隔离可疑 DLL"}], None))
                    break


def _lsa_findings(f, out):
    lsa = f.get("lsa") or {}
    for pkg in _strings(lsa, "security_packages"):
        if str(pkg).strip().lower() not in DEFAULT_LSA_PACKAGES:
            out.append(finding(
                "high", "LSA 异常安全支持提供程序(SSP)",
                atk("T1547.005", "安全支持提供程序", "持久化"),
                "LSA Security Packages 中存在非默认项，可能是恶意 SSP(凭据窃取)。",
                ["Security Package: %s" % pkg],
                "核实该 SSP 来源;确认异常后需要手动移除对应 LSA 包(HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa)"
                ",并重启。本工具不自动改 LSA 配置。", "system",
                {"primary": str(pkg)}, [], None))
    for pkg in _strings(lsa, "notification_packages"):
        if str(pkg).strip().lower() not in DEFAULT_LSA_NOTIFY:
            out.append(finding(
                "medium", "LSA 异常 Notification Package",
                atk("T1547.005", "安全支持提供程序", "持久化"),
                "LSA Notification Packages 中存在非默认项。",
                ["Notification Package: %s" % pkg],
                "核实来源，确认异常则移除。", "system", {"primary": str(pkg)}, [], None))


def _startup_folder_findings(f, out, intel=None):
    for item in _rows(f, "startup_folder"):
        name = _low(item.get("name"))
        sha = item.get("sha256")
        known_bad = bool(sha and intel is not None and intel.match_hash(sha))
        shortcut = name.endswith(STARTUP_SHORTCUT_EXT)
        if known_bad or shortcut or name.endswith(STARTUP_SUSPECT_EXT):
            ev = ["名称: %s" % item.get("name"), "路径: %s" % item.get("path")]
            if item.get("owner"):
                ev.append("所属: %s" % item.get("owner"))
            if sha:
                ev.append("SHA256: %s" % sha)
            out.append(finding(
                "critical" if known_bad else ("low" if shortcut else "medium"),
                "启动文件夹项哈希命中情报" if known_bad else
                ("启动文件夹里的快捷方式" if shortcut else "可疑启动文件夹项"),
                atk("T1547.001", "注册表 Run 键/启动文件夹", "持久化"),
                "启动文件夹里的文件哈希命中 IOC。" if known_bad else
                ("启动文件夹里有快捷方式;这里没有解析它指向哪里,请核对目标。" if shortcut
                 else "启动文件夹中存在可执行文件/脚本。"),
                ev, "确认是否为合法软件，否则移出启动文件夹。", "system",
                {"primary": item.get("name")},
                [{"type": "remove_startup_item", "params": {"path": item.get("path")},
                  "desc": "移出启动文件夹"}], None, uid=item.get("path")))


def _autologon_findings(f, out):
    # NOTE: presence only; the plaintext password is NEVER read or displayed.
    if f.get("autologon_password_present"):
        out.append(finding(
            "high", "检测到自动登录明文口令",
            atk("T1552.002", "注册表中的凭据", "凭据访问"),
            "注册表存在自动登录口令(DefaultPassword)，口令以明文保存。",
            ["账户: %s" % (f.get("autologon_user") or "?"), "口令: <存在，未显示明文>"],
            "关闭自动登录并清除该明文口令。", "system", {"primary": "autologon"},
            [{"type": "clear_autologon_password", "params": {}, "desc": "清除自动登录口令"}], None))


def _logon_findings(f, out):
    ev = f.get("events_summary") or {}
    if ev.get("rdp_logons", 0):
        out.append(finding(
            "low", "远程桌面(RDP)登录",
            atk("T1021.001", "远程桌面协议", "横向移动"),
            "检测到 RDP 交互登录(登录类型 10)。",
            ["RDP 登录次数: %d" % ev["rdp_logons"]],
            "确认是否为授权的远程运维。", "system", {"primary": "rdp"}, [], None))
    if ev.get("off_hours_logons", 0):
        out.append(finding(
            "medium", "非工作时间登录",
            atk("T1078", "有效账户", "防御规避"),
            "在非工作时间(夜间)检测到成功登录。",
            ["非工作时间登录次数: %d" % ev["off_hours_logons"]],
            "核实该时间段登录是否合理。", "system", {"primary": "offhours"}, [], None))


def _group_change_findings(f, out):
    ev = f.get("events_summary") or {}
    adds = ev.get("admin_group_adds", 0) or ev.get("group_changes", 0)
    if adds:
        out.append(finding(
            "medium", "特权组成员变更(4728/4732)",
            atk("T1098", "账户操作", "持久化"),
            "检测到账户被加入特权组。",
            ["特权组变更次数: %d" % adds],
            "确认变更是否授权。", "system", {"primary": "group_change"}, [], None))
    # new account immediately added to admins
    if ev.get("new_accounts", 0) and ev.get("admin_group_adds", 0):
        out.append(finding(
            "high", "新建账户后随即加入管理员组",
            atk("T1136.001", "本地账户创建", "持久化"),
            "短时间内先新建账户再将其加入管理员组，符合后门账户创建模式。",
            ["新建账户: %d" % ev["new_accounts"], "加入管理员组: %d" % ev["admin_group_adds"]],
            "立即核查并禁用可疑新账户。", "system", {"primary": "new_admin_account"},
            [], None))


def _firewall_findings(f, out):
    fw = f.get("firewall") or {}
    if fw.get("enabled") is False:
        out.append(finding(
            "medium", "Windows 防火墙已关闭",
            atk("T1562.004", "削弱防御(禁用/修改防火墙)", "防御规避"),
            "系统防火墙处于关闭状态。",
            ["防火墙状态: 关闭"],
            "若非预期，开启防火墙并排查是谁关闭的。", "system",
            {"primary": "firewall"}, [], None))


# Prefetch names that indicate known offensive tooling.
PREFETCH_TOOLS = ("mimikatz", "psexec", "psexesvc", "procdump", "nc.exe", "ncat",
                  "rclone", "cobalt", "beacon", "adfind", "sharphound", "bloodhound",
                  "lazagne", "winpeas", "seatbelt", "rubeus", "certipy", "mimidrv",
                  "wce.exe", "fgdump", "gsecdump")


def _prefetch_findings(f, out):
    for pf in _rows(f, "prefetch"):
        nm = _low(pf.get("name"))
        if any(tool in nm for tool in PREFETCH_TOOLS):
            out.append(finding(
                "medium", "Prefetch 显示攻击工具曾运行",
                atk("T1588.002", "获取工具", "资源开发"),
                "Prefetch 记录表明已知攻击工具曾在本机执行过。",
                ["Prefetch: %s" % pf.get("name")],
                "结合时间线确认运行时间与影响范围。", "system",
                {"primary": nm}, [], None))


# ---------------------------------------------------------------------------
# Process injection: real API telemetry (memory scan + Sysmon)
# ---------------------------------------------------------------------------

# Processes with JIT engines legitimately own executable private memory.
JIT_HOSTS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe",
             "java.exe", "javaw.exe", "node.exe", "code.exe", "electron.exe",
             "dotnet.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe",
             "teams.exe", "ms-teams.exe", "slack.exe", "discord.exe",
             "msedgewebview2.exe", "devenv.exe", "w3wp.exe", "acrord32.exe"}

# Sources that routinely open lsass / create remote threads.
BENIGN_LSASS_ACCESSORS = {"msmpeng.exe", "mssense.exe", "csrss.exe", "wininit.exe",
                          "services.exe", "svchost.exe", "wmiprvse.exe", "lsm.exe",
                          "lsaiso.exe", "smartscreen.exe", "taskmgr.exe", "vmtoolsd.exe"}
BENIGN_REMOTE_THREAD_SOURCES = {"csrss.exe", "wininit.exe", "services.exe",
                                "msmpeng.exe", "svchost.exe"}
PROCESS_VM_READ_BIT = 0x0010


def _basename(path):
    return (path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _kill(pid, image=None):
    """Kill action for a PID. `image` is the name the finding saw: the executor refuses to
    act if that PID no longer runs a command line containing it (the PID may have been
    reused since the event, or since the scan)."""
    if isinstance(pid, int) and not isinstance(pid, bool):
        params = {"pid": pid}
        if image and image != "?":
            params["expect"] = _basename(image)
        return [{"type": "kill_process_tree", "params": params, "desc": "结束进程树"}]
    return []


def _kill_action(p):
    """Kill action for a process record from the collector (dict with pid / name / path)."""
    acts = _kill(p.get("pid"), p.get("name") or p.get("path"))
    act = acts[0] if acts else {"type": "kill_process_tree", "params": {"pid": p.get("pid")},
                                 "desc": "结束进程树"}
    act["desc"] = "结束进程树(PID %s)" % p.get("pid")        # findings about same-named processes are merged
    return act


def _memscan_findings(f, out):
    ms = f.get("memscan") or {}
    for p in _rows(ms, "processes"):
        with _isolated(out, "进程 %s" % p.get("pid")):
            name = p.get("name") or "?"
            lname = name.lower()
            jit = lname in JIT_HOSTS
            pid = p.get("pid")
            ent = {"primary": "%s:%s" % (lname, pid), "procs": [lname],
                   "pids": [pid] if pid is not None else []}
            jit_note = "注意: %s 带 JIT 引擎，可执行私有内存可能是正常行为。" % name if jit else \
                "该进程不属于常见 JIT 宿主。"

            # Hollowing: main image not backed by an image mapping.
            ibt = p.get("image_base_type")
            if ibt and ibt != "image":
                out.append(finding(
                    "critical", "疑似进程镂空(Process Hollowing)",
                    atk("T1055.012", "进程镂空", "防御规避"),
                    "进程主映像基址(PEB.ImageBaseAddress)不是 MEM_IMAGE 映射，原映像可能已被替换。",
                    ["进程: %s (PID %s)" % (name, pid),
                     "映像基址: %s" % p.get("image_base"), "内存类型: %s" % ibt],
                    "立即隔离主机，导出该进程内存取证后结束进程。", "system", ent,
                    _kill(pid, name), None))

            # Executable non-image regions
            pe_regions = [r for r in p.get("regions", []) if r.get("has_pe")]
            rwx = [r for r in p.get("regions", [])
                   if not r.get("has_pe") and r.get("protect") in ("RWX", "RCX")]
            if pe_regions:
                out.append(finding(
                    "high" if jit else "critical",
                    "可执行私有内存中存在 PE 映像(反射式 DLL/PE 注入)",
                    atk("T1620", "反射式代码加载", "防御规避"),
                    "非映像映射的可执行内存以完整 PE 头开头，典型于反射式 DLL 注入或内存加载器。",
                    ["进程: %s (PID %s)" % (name, pid)] +
                    ["区域: %s 大小 %d 权限 %s 类型 %s" % (r["base"], r["size"], r["protect"], r["type"])
                     for r in pe_regions[:5]] + [jit_note],
                    "导出该区域内存做样本分析，确认后结束进程。", "system", ent,
                    _kill(pid, name), None))
            if rwx and not jit:
                out.append(finding(
                    "medium", "可疑可读写可执行(RWX)私有内存",
                    atk("T1055", "进程注入", "防御规避"),
                    "非 JIT 进程中存在 RWX 私有内存，常见于 shellcode 注入。",
                    ["进程: %s (PID %s)" % (name, pid)] +
                    ["区域: %s 大小 %d 权限 %s" % (r["base"], r["size"], r["protect"])
                     for r in rwx[:5]],
                    "结合线程起始地址与 Sysmon 事件研判；部分保护/加壳软件也会产生此特征。",
                    "system", ent, [], None))

            # Threads starting outside any image
            ths = p.get("threads", [])
            if ths:
                out.append(finding(
                    "medium" if jit else "high",
                    "线程起始于非映像内存(疑似远程线程注入)",
                    atk("T1055.003", "线程执行劫持/远程线程", "防御规避"),
                    "线程起始地址不在任何已加载模块内，符合 CreateRemoteThread/APC 注入 shellcode 的特征。",
                    ["进程: %s (PID %s)" % (name, pid)] +
                    ["TID %s 起始 %s (%s, %s)" % (t["tid"], t["start"], t["type"], t["protect"])
                     for t in ths[:5]] + [jit_note],
                    "确认注入来源进程，导出内存后结束受害进程。", "system", ent,
                    _kill(pid, name), None))


def _parse_access(mask):
    try:
        return int(str(mask), 16) if str(mask).lower().startswith("0x") else int(mask)
    except (TypeError, ValueError):
        return 0


def _sysmon_findings(f, out):
    sm = f.get("sysmon") or {}
    for ev in _rows(sm, "events"):
        with _isolated(out, "事件 %s" % ev.get("event_id")):
            eid = ev.get("event_id")
            src = _basename(ev.get("SourceImage"))
            tgt = _basename(ev.get("TargetImage"))
            ts = ev.get("time")
            tnum = util.parse_ts(ts)  # numeric event time so the finding can sit on a timeline

            procs = [x for x in (src, tgt) if x]
            pids = [x for x in (_int_or_none(ev.get("SourceProcessId")),
                                _int_or_none(ev.get("TargetProcessId")),
                                _int_or_none(ev.get("ProcessId"))) if x is not None]

            if eid == 8 and src and src != tgt and src not in BENIGN_REMOTE_THREAD_SOURCES:
                no_module = not ev.get("StartModule")
                out.append(finding(
                    "critical" if no_module else "high",
                    "Sysmon: 跨进程创建远程线程(CreateRemoteThread)",
                    atk("T1055.001", "DLL 注入", "防御规避"),
                    "一个进程在另一个进程中创建了线程" +
                    ("，且起始地址不属于任何模块(shellcode)。" if no_module else "。"),
                    ["源: %s" % ev.get("SourceImage"), "目标: %s" % ev.get("TargetImage"),
                     "起始地址: %s" % ev.get("StartAddress"),
                     "起始模块: %s" % (ev.get("StartModule") or "<无>"),
                     "起始函数: %s" % (ev.get("StartFunction") or "<无>"),
                     "时间: %s" % ts],
                    "排查源进程来源，结束源与目标进程并取证。", "sysmon",
                    {"primary": src, "procs": procs, "pids": pids},
                    _kill(_int_or_none(ev.get("SourceProcessId")), ev.get("SourceImage")), tnum))

            elif eid == 10:
                mask = _parse_access(ev.get("GrantedAccess"))
                trace = ev.get("CallTrace") or ""
                if tgt == "lsass.exe" and (mask & PROCESS_VM_READ_BIT) \
                        and src not in BENIGN_LSASS_ACCESSORS:
                    out.append(finding(
                        "critical", "Sysmon: 以内存读权限访问 LSASS(凭据转储)",
                        atk("T1003.001", "LSASS 内存", "凭据访问"),
                        "非系统进程以含 PROCESS_VM_READ 的权限打开了 lsass.exe。",
                        ["源: %s" % ev.get("SourceImage"),
                         "GrantedAccess: %s" % ev.get("GrantedAccess"),
                         "调用栈: %s" % util.truncate(trace, 300), "时间: %s" % ts],
                        "视为凭据泄露：结束源进程，重置相关账户口令。", "sysmon",
                        {"primary": src, "procs": procs, "pids": pids},
                        _kill(_int_or_none(ev.get("SourceProcessId")), ev.get("SourceImage")), tnum))
                elif "UNKNOWN" in trace.upper() and src and src != tgt:
                    out.append(finding(
                        "high", "Sysmon: 跨进程访问的调用栈来自非映像内存",
                        atk("T1055", "进程注入", "防御规避"),
                        "打开其他进程的代码位于未映射模块的内存(UNKNOWN)，常见于已注入的代码。",
                        ["源: %s" % ev.get("SourceImage"), "目标: %s" % ev.get("TargetImage"),
                         "GrantedAccess: %s" % ev.get("GrantedAccess"),
                         "调用栈: %s" % util.truncate(trace, 300), "时间: %s" % ts],
                        "排查源进程，必要时导出内存取证。", "sysmon",
                        {"primary": src, "procs": procs, "pids": pids}, [], tnum))

            elif eid == 25:
                out.append(finding(
                    "critical", "Sysmon: 进程映像被篡改(ProcessTampering)",
                    atk("T1055.012", "进程镂空", "防御规避"),
                    "Sysmon 检测到进程内存映像与磁盘文件不一致(镂空/替换)。",
                    ["进程: %s" % ev.get("Image"), "类型: %s" % ev.get("Type"),
                     "时间: %s" % ts],
                    "隔离主机，导出内存取证。", "sysmon",
                    {"primary": _basename(ev.get("Image")),
                     "procs": [_basename(ev.get("Image"))], "pids": pids},
                    _kill(_int_or_none(ev.get("ProcessId")), ev.get("Image")), tnum))


def _int_or_none(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Cross-signal correlation (spec items 21/26/29/30 联动)
# ---------------------------------------------------------------------------

def detect_cross(findings, forensics):
    """Correlate system state with network/system findings. Returns extra findings."""
    out = []
    forensics = forensics or {}
    net_high = [f for f in findings
                if f.get("source") == "network" and f.get("severity") in ("high", "critical")]
    fw = forensics.get("firewall") or {}
    ev = forensics.get("events_summary", {}) or {}

    # 29. firewall off + high/critical network alert
    if fw.get("enabled") is False and net_high:
        out.append(finding(
            "high", "防火墙关闭且存在网络高危告警(联动)",
            atk("T1562.004", "削弱防御(禁用/修改防火墙)", "防御规避"),
            "防火墙被关闭的同时出现网络高危告警，外联风险显著上升。",
            ["防火墙: 关闭", "相关网络告警: %s" % "; ".join(f["title"] for f in net_high[:3])],
            "优先恢复防火墙并封禁相关外联目标。", "correlation",
            {"primary": "firewall+net"}, [], None))

    # 30. prefetch attack tool + any alert
    pf_tools = [pf.get("name") for pf in _rows(forensics, "prefetch")
                if any(t in _low(pf.get("name")) for t in PREFETCH_TOOLS)]
    if pf_tools and net_high:
        out.append(finding(
            "high", "Prefetch 攻击工具痕迹与网络高危告警联动",
            atk("T1588.002", "获取工具", "资源开发"),
            "本机曾运行攻击工具，且存在网络高危告警,很可能是同一入侵的不同阶段。",
            ["攻击工具 Prefetch: %s" % ", ".join(str(x) for x in pf_tools[:3]),
             "网络告警: %s" % "; ".join(f["title"] for f in net_high[:3])],
            "按攻击链一并处置,重点排查工具运行时间窗。", "correlation",
            {"primary": "prefetch+net"}, [], None))

    # 26. brute force then successful RDP
    if ev.get("failed_logons", 0) >= 10 and ev.get("rdp_logons", 0) >= 1:
        out.append(finding(
            "high", "疑似爆破成功后 RDP 登录(联动)",
            atk("T1110", "暴力破解", "凭据访问"),
            "大量登录失败后出现成功的 RDP 登录，疑似爆破得手。",
            ["失败登录: %d" % ev["failed_logons"], "RDP 登录: %d" % ev["rdp_logons"]],
            "确认该 RDP 会话来源，必要时断开并重置口令。", "correlation",
            {"primary": "brute+rdp"}, [], None))

    return out


# ---------------------------------------------------------------------------
# AI-agent session detection (risky operations in AI tool conversations)
# ---------------------------------------------------------------------------

_AI_REC = {
    "risky-operation": "核实该命令是否为你本人授权；AI 不应在未确认下执行破坏性操作。",
    "credential-access": "AI 读取了凭据/密钥文件；轮换相关凭据并限制 AI 工具的文件访问范围。",
    "prompt-injection": "工具输出中含提示注入；不要让 AI 据此继续动作，核查该数据源。",
    "tool-poisoning": "疑似工具投毒，MCP 响应里带可执行载荷；停用该 MCP 服务并核查来源。",
    "exfiltration": "AI 疑似外传数据；确认目标地址与数据内容。",
    "defense-evasion": "AI 试图关闭安全防护或清日志；立即核查发起来源。",
    "skill-compromise": "调用了已知恶意/可疑的技能或 MCP 服务；移除并排查影响。",
    "context-exfiltration": "疑似诱导 AI 泄露系统提示/上下文；核查请求来源。",
    "persistence": "AI 修改了自启动/计划任务/服务；确认是否授权。",
}


_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_URL_HOST_RE = re.compile(r"(?i)\bhttps?://(?:[^/\s:@]+@)?([A-Za-z0-9][A-Za-z0-9.-]{0,251})")


def _ai_net_entities(ev, limit=5):
    """IPs and domains an AI event talks to, so it can join network findings by entity."""
    text = " ".join(str(ev.get(k) or "") for k in ("tool_args", "tool_response", "content"))
    ips, domains = [], []
    for m in _IPV4_RE.finditer(text):
        o = util.ip_obj(m.group(0))
        if o is None or o.is_loopback or o.is_unspecified or o.is_multicast:
            continue
        if m.group(0) not in ips:
            ips.append(m.group(0))
    for m in _URL_HOST_RE.finditer(text):
        host = m.group(1).rstrip(".").lower()
        if util.ip_obj(host) or util.is_internal_domain(host) or host in domains:
            continue
        domains.append(host)
    return ips[:limit], domains[:limit]


def detect_ai(ai_sessions, ai_intel, cfg, max_findings=500):
    """Apply AI threat rules to normalized AI-agent session events.

    Each finding carries the event time (when the log has one), the session it came
    from, and any IP/domain it touched. Those three are what let AI risk join an
    attack chain: a shared IP/domain links it to network findings, a shared session
    plus the time window links it to the other risky steps of the same AI run.
    """
    import time as _time
    findings = []
    if not ai_sessions or not ai_sessions.get("available"):
        return findings
    seen = set()
    for ev in _rows(ai_sessions, "events"):
        for rule, why in ai_intel.match_event(ev):
            ts = ev.get("ts")
            key = (rule.id, ev.get("tool"), ev.get("tool_name"), why[:60], ts)
            if key in seen:
                continue
            seen.add(key)
            attack = rule.attack or ("", "AI 风险操作", "执行")
            atk_map = {"id": attack[0], "name": attack[1], "tactic": attack[2]}
            if rule.atlas:
                atk_map["atlas"] = rule.atlas
            src_path = ev.get("source_file") or ""
            src_file = src_path.replace("\\", "/").rsplit("/", 1)[-1]
            ips, domains = _ai_net_entities(ev)
            session = "%s:%s" % (ev.get("tool"), src_file) if src_file else None
            evidence = [
                "工具: %s" % ev.get("tool"),
                "事件: %s" % ev.get("kind"),
                "规则: %s (%s)" % (rule.id, rule.origin),
                why,
            ]
            if ts:
                evidence.append("时间: %s" % _time.strftime("%Y-%m-%d %H:%M:%S",
                                                              _time.localtime(ts)))
            if ev.get("tool_name"):
                evidence.append("调用: %s" % ev.get("tool_name"))
            if ips or domains:
                evidence.append("涉及地址: %s" % ", ".join(ips + domains))
            if src_file:
                evidence.append("来源文件: %s" % src_file)
            findings.append(finding(
                rule.severity, "AI 会话风险: %s" % rule.title, atk_map,
                "在 AI 工具会话中检测到风险操作/内容(类别: %s)。" % rule.category,
                evidence,
                _AI_REC.get(rule.category, "核查该 AI 操作是否授权。"),
                "ai",
                # primary is unique per hit so repeated hits of one rule are not merged
                # away; process names are deliberately NOT linked (tool names like
                # "bash" are far too generic to cluster on).
                {"primary": "ai:%s:%s" % (rule.id, util.stable_id(
                    src_path, ev.get("tool_name"), why, ts)[:8]),
                 "ips": ips, "domains": domains,
                 "sessions": [session] if session else []},
                [], ts))
            if len(findings) >= max_findings:
                return findings
    return findings


# ---------------------------------------------------------------------------
# AI-tool supply chain: poisoned skills / MCP servers found by the static scan
# ---------------------------------------------------------------------------

def detect_aitools(snap):
    """One finding per flagged skill / MCP server, with a reversible quarantine action."""
    from .aitools import scan as aiscan
    findings = []
    if not snap:
        return findings
    for r in _rows(snap, "items"):
        if r["verdict"] not in ("likely-malicious", "suspicious"):
            continue
        hits = r.get("hits") or []
        crit = any(h["severity"] == "critical" for h in hits)
        sev = "critical" if (r["verdict"] == "likely-malicious" and crit) else \
            "high" if r["verdict"] == "likely-malicious" else "medium"
        kind = "技能" if r["kind"] == "skill" else "MCP 服务"
        top = hits[0]["attack"] if hits else {"id": "T1195.002", "name": "供应链入侵(软件)",
                                              "tactic": "初始访问"}
        ips, doms = aiscan.hosts_in(hits)
        evidence = ["类型: %s(%s)" % (kind, r["tool"]), "位置: %s" % r["location"],
                    "判定: %s,评分 %d" % (aiscan.VERDICT_ZH.get(r["verdict"], r["verdict"]), r["score"])]
        for h in hits[:6]:
            where = h["file"] if r["kind"] == "mcp_server" else "%s:%s" % (h["file"], h["line"] or "-")
            evidence.append("%s %s  %s" % (h["rule"], where, h["title"]))
        findings.append(finding(
            sev, "AI 工具风险: %s「%s」%s" % (kind, r["name"], aiscan.VERDICT_ZH.get(r["verdict"], "")),
            {"id": top["id"], "name": top["name"], "tactic": top["tactic"]},
            "该%s在静态扫描中命中了供应链投毒/恶意特征。它会以你的身份被 AI 工具加载并运行。" % kind,
            evidence,
            "先预览再隔离:隔离是可还原的(原文进保险库并核对哈希)。隔离后按处置清单更换它可能接触过的密钥。",
            "aitool",
            {"primary": "aitool:%s" % r["id"][:12], "ips": ips, "domains": doms},
            [{"type": "aitool_quarantine", "params": {"item_id": r["id"], "dry_run": False},
              "desc": "隔离(可一键还原)"}], None))
    return findings

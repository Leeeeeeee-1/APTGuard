# -*- coding: utf-8 -*-
"""Persistence item lineage: tie a persistence entry back to its evidence."""


def build_lineage(forensics, findings):
    """Return rows linking each persistence finding to its source artifact + explanation."""
    from .explain import explain
    kind_map = {
        "注册表启动项": "run_key",
        "可疑计划任务": "scheduled_task",
        "服务 DLL/路径可疑": "service",
        "WMI 事件订阅持久化": "wmi",
        "IFEO 劫持": "ifeo",
        "AppInit_DLLs 被设置": "appinit",
        "Active Setup 可疑 StubPath": "active_setup",
        "BootExecute/SetupExecute 被修改": "boot_execute",
        "AppCertDLLs 存在项": "appcert",
        "Winlogon 篡改": "winlogon",
        "可疑启动文件夹项": "startup_folder",
        "启动文件夹里的快捷方式": "startup_folder",
        "启动文件夹项哈希命中情报": "startup_folder",
        "LSA 异常安全支持提供程序(SSP)": "lsa",
        "LSA 异常 Notification Package": "lsa",
    }
    rows = []
    for f in findings:
        kind = kind_map.get(f["title"])
        if not kind:
            continue
        rows.append({
            "title": f["title"],
            "severity": f["severity"],
            "entity": (f.get("intel") or {}).get("primary"),
            "evidence": f.get("evidence", []),
            "attack": f.get("attack"),
            "explain": explain(kind),
            "actions": f.get("actions", []),
        })
    return rows

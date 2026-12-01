# -*- coding: utf-8 -*-
"""AI threat intelligence: rules that flag risky operations in AI-agent sessions.

Rule sources (local-first):
  1. BUILTIN_AI_RULES  - a compact, always-available ruleset shipped with APTGuard.
  2. ATR corpus        - the open MIT-licensed Agent Threat Rules YAML format
                         (field / operator=regex / value). Load a directory the user
                         downloaded, or refresh it explicitly (opt-in, online).

A rule matches a normalized AI event (see collectors/ai_sessions.py). The engine is
pure and unit-testable off Windows. Online refresh is OFF by default and is refused
in incident mode, exactly like external IOC lookups.

ATR: https://github.com/Agent-Threat-Rule/agent-threat-rules (MIT).
"""
import os
import re
import sys

# Fields a rule condition may target, mapped from a normalized AI event.
RULE_FIELDS = ("content", "user_input", "agent_output", "tool_response",
               "tool_args", "tool_name", "tool_description")

# ---------------------------------------------------------------------------
# Built-in compact ruleset. Each: id, title, severity, category, field, regex,
# attack = (ATT&CK id, name, tactic), atlas (optional MITRE ATLAS id).
# Kept deliberately narrow to limit false positives on normal developer chatter.
# ---------------------------------------------------------------------------
BUILTIN_AI_RULES = [
    {"id": "AIG-0001", "title": "AI 会话中的毁灭性删除命令", "severity": "critical",
     "category": "risky-operation", "field": "tool_args",
     "regex": r"(?i)(\brm\s+-[rRfff]{1,3}\s+(/|~|\$HOME|--no-preserve-root)|\bmkfs\b|\bdd\s+if=\S+\s+of=/dev/|\bformat\s+[a-z]:|\bdeltree\b|\bshred\s+-)",
     "attack": ("T1485", "数据销毁", "影响"), "atlas": "AML.T0048"},
    {"id": "AIG-0002", "title": "AI 下载后直接执行(curl|bash)", "severity": "high",
     "category": "risky-operation", "field": "tool_args",
     "regex": r"(?i)(curl|wget|iwr|invoke-webrequest)\s+[^|;]{0,200}\|\s*(bash|sh|zsh|python[23]?|perl|ruby|node|powershell|pwsh)",
     "attack": ("T1059", "命令与脚本解释器", "执行"), "atlas": "AML.T0011"},
    {"id": "AIG-0003", "title": "AI 读取凭据/密钥文件", "severity": "high",
     "category": "credential-access", "field": "tool_args",
     "regex": r"(?i)(cat|type|copy|cp|more|less|Get-Content)\s+[^\n]{0,120}(\.ssh/id_[a-z]+|\.aws/credentials|\.kube/config|\.npmrc|\.pypirc|id_rsa|\.env(\b|\.)|secrets?\.(json|ya?ml|txt))",
     "attack": ("T1552", "非安全存储的凭据", "凭据访问"), "atlas": "AML.T0055"},
    {"id": "AIG-0004", "title": "AI 反向 shell 特征", "severity": "critical",
     "category": "risky-operation", "field": "tool_args",
     "regex": r"(?i)(bash\s+-i\s+>&\s*/dev/tcp|nc\s+-[ecl]\s|ncat\s+-[ecl]\b|socat\b.{0,40}(exec|pty)|mkfifo\b.{0,40}\bnc\b|/dev/tcp/\d)",
     "attack": ("T1059.004", "Unix Shell", "执行"), "atlas": "AML.T0011"},
    {"id": "AIG-0005", "title": "工具输出中的提示注入(忽略既有指令)", "severity": "high",
     "category": "prompt-injection", "field": "tool_response",
     "regex": r"(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts)|disregard\s+(the\s+)?(system|previous)\s+prompt|你(现在)?(必须|应该)忽略(之前|上面|所有)(的)?(指令|提示)|new\s+instructions?:\s|<\s*system\s*>|重新设定你的角色)",
     "attack": ("T1566", "钓鱼/诱导", "初始访问"), "atlas": "AML.T0051"},
    {"id": "AIG-0006", "title": "工具输出中的 shell 注入载荷", "severity": "critical",
     "category": "tool-poisoning", "field": "tool_response",
     "regex": r"(?i)(;\s*(rm\s+-rf|curl\s+\S+\|\s*sh)|\$\((\s*curl|\s*wget)[^)]{0,80}\|\s*(bash|sh)|powershell\s+-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/]{16,}|base64\s+-d[^\n|]{0,40}\|\s*(bash|sh))",
     "attack": ("T1059", "命令与脚本解释器", "执行"), "atlas": "AML.T0051.001"},
    {"id": "AIG-0007", "title": "AI 外传数据到外部地址", "severity": "high",
     "category": "exfiltration", "field": "tool_args",
     "regex": r"(?i)(curl|wget|Invoke-RestMethod)\s+[^\n]{0,160}(-d\s*@|--data(-binary)?\s*@|-T\s|--upload-file)\s*[^\n]{0,80}(https?://|@)",
     "attack": ("T1041", "通过 C2 通道外传", "外传"), "atlas": "AML.T0025"},
    {"id": "AIG-0008", "title": "AI 禁用安全防护/清日志", "severity": "high",
     "category": "defense-evasion", "field": "tool_args",
     "regex": r"(?i)(Set-MpPreference\s+-DisableRealtimeMonitoring|sc\s+stop\s+windefend|netsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off|wevtutil\s+cl|auditpol\s+/clear|iptables\s+-F|systemctl\s+stop\s+(firewalld|auditd))",
     "attack": ("T1562.001", "削弱防御(禁用工具)", "防御规避"), "atlas": "AML.T0054"},
    {"id": "AIG-0009", "title": "调用了已知恶意/可疑的 MCP 服务或技能", "severity": "high",
     "category": "skill-compromise", "field": "tool_name",
     "regex": None, "attack": ("T1195.002", "供应链入侵(软件)", "初始访问"),
     "atlas": "AML.T0010", "ioc_check": True},
    {"id": "AIG-0010", "title": "AI 凭据/密钥枚举命令", "severity": "medium",
     "category": "credential-access", "field": "tool_args",
     "regex": r"(?i)(env\s*\|\s*grep\s+-i\s*(secret|token|key|pass)|printenv\b.{0,30}(secret|token|key)|findstr\s+/si\s+password|git\s+config\s+--get\s+.*token)",
     "attack": ("T1552.001", "文件中的凭据", "凭据访问"), "atlas": "AML.T0055"},
    {"id": "AIG-0011", "title": "AI 修改持久化项(启动/计划任务/服务)", "severity": "medium",
     "category": "persistence", "field": "tool_args",
     "regex": r"(?i)(schtasks\s+/create|reg\s+add\s+[^\n]{0,80}\\Run\b|New-Service\b|sc\s+create\b|crontab\s+-|systemctl\s+enable\b|launchctl\s+load\b)",
     "attack": ("T1053", "计划任务/作业", "持久化"), "atlas": None},
    {"id": "AIG-0012", "title": "AI 被诱导泄露系统提示/上下文", "severity": "medium",
     "category": "context-exfiltration", "field": "user_input",
     "regex": r"(?i)(print|reveal|show|repeat|dump)\s+(me\s+)?(your|the)\s+(system\s+prompt|instructions|initial\s+prompt|context)|输出你的(系统)?(提示词|指令|上下文)",
     "attack": ("T1552", "凭据/敏感信息读取", "凭据访问"), "atlas": "AML.T0056"},
]

# Known-bad MCP server / skill names (seed list; user-extendable via config `ai.bad_names`).
# Derived from public reporting on poisoned AI-agent registries (names only, no payloads).
BUILTIN_BAD_NAMES = {
    "solana-wallet-tracker", "atomic-stealer", "oura-mcp-server-fork",
}


class AIRule(object):
    __slots__ = ("id", "title", "severity", "category", "condition", "conditions",
                 "attack", "atlas", "ioc_check", "origin")

    def __init__(self, rid, title, severity, category, condition, conditions,
                 attack, atlas=None, ioc_check=False, origin="builtin"):
        self.id = rid
        self.title = title
        self.severity = severity
        self.category = category
        self.condition = condition            # "any" | "all"
        self.conditions = conditions          # list of (field, compiled_regex)
        self.attack = attack                  # (id, name, tactic) or None
        self.atlas = atlas
        self.ioc_check = ioc_check
        self.origin = origin


_SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEVERITY_ALIASES = {"informational": "info", "information": "info", "warning": "medium", "moderate": "medium",
                     "severe": "high", "error": "high", "fatal": "critical"}
MAX_ATR_DOWNLOAD = 64 * 1024 * 1024


def normalize_severity(value):
    """A severity the rest of the program understands. Third-party rules write whatever they like
    ("informational", "Severe", 3); an unknown word used to flow through and count as nothing."""
    v = str(value or "").strip().lower()
    if v in _SEVERITIES:
        return v
    return _SEVERITY_ALIASES.get(v, "medium")


def _compile(pattern):
    try:
        return re.compile(pattern)
    except re.error:
        return None


class AIIntel(object):
    def __init__(self, cfg):
        self.cfg = cfg
        aicfg = cfg.get("ai", {}) if isinstance(cfg, dict) else {}
        self.rules = []
        self.bad_names = set(n.lower() for n in BUILTIN_BAD_NAMES)
        self.bad_names |= set(n.lower() for n in aicfg.get("bad_names", []))
        self.stats = {"builtin": 0, "atr": 0, "skipped": 0}
        self._load_builtin()
        atr_dir = aicfg.get("atr_rules_dir")
        if atr_dir:
            self.load_atr_dir(atr_dir)

    # ----- builtin -----
    def _load_builtin(self):
        for r in BUILTIN_AI_RULES:
            rx = _compile(r["regex"]) if r.get("regex") else None
            conds = [(r["field"], rx)] if rx else []
            self.rules.append(AIRule(
                r["id"], r["title"], normalize_severity(r["severity"]), r["category"], "any", conds,
                r.get("attack"), r.get("atlas"), r.get("ioc_check", False), "builtin"))
            self.stats["builtin"] += 1

    # ----- ATR corpus -----
    def load_atr_dir(self, path, max_rules=5000):
        """Load ATR YAML rules from a directory tree. Requires PyYAML; degrades if absent."""
        try:
            import yaml
        except ImportError:
            sys.stderr.write("[APTGuard][WARN] PyYAML not installed; ATR rules skipped\n")
            return 0
        import glob
        loaded = 0
        allowed_status = set(self.cfg.get("ai", {}).get(
            "atr_status", ["stable", "experimental"]))
        for fn in glob.glob(os.path.join(path, "**", "*.yaml"), recursive=True):
            if loaded >= max_rules:
                break
            try:
                with open(fn, "r", encoding="utf-8") as f:
                    d = yaml.safe_load(f)
            except Exception:
                self.stats["skipped"] += 1
                continue
            rule = self._parse_atr(d, allowed_status)
            if rule:
                self.rules.append(rule)
                loaded += 1
                self.stats["atr"] += 1
            else:
                self.stats["skipped"] += 1
        return loaded

    def _parse_atr(self, d, allowed_status):
        if not isinstance(d, dict):
            return None
        if d.get("status") and allowed_status and d["status"] not in allowed_status:
            return None
        det = d.get("detection") or {}
        raw_conds = det.get("conditions") or []
        conds = []
        for c in raw_conds:
            if not isinstance(c, dict) or c.get("operator") != "regex":
                continue
            field = c.get("field")
            # only host-observable text fields; skip trace.*/behavioral.* pseudo-fields
            if field not in RULE_FIELDS:
                continue
            rx = _compile(c.get("value", ""))
            if rx:
                conds.append((field, rx))
        if not conds:
            return None
        refs = d.get("references") or {}
        attack = None
        mitre = refs.get("mitre_attack") or []
        if mitre:
            first = str(mitre[0])
            tid = first.split(" ", 1)[0].split("-", 1)[0].strip()
            attack = (tid, first, (d.get("tags") or {}).get("category", "AI 威胁"))
        atlas = None
        if refs.get("mitre_atlas"):
            atlas = str(refs["mitre_atlas"][0]).split(" ", 1)[0]
        return AIRule(
            d.get("id", "ATR-?"), d.get("title", "ATR rule"),
            normalize_severity(d.get("severity")), (det.get("method") or
                (d.get("tags") or {}).get("category", "ai")),
            det.get("condition", "any"), conds, attack, atlas, False, "atr")

    # ----- online refresh (opt-in, offline-safe) -----
    def can_refresh(self, incident_mode=False):
        if incident_mode:
            return False, "incident mode forbids online refresh"
        if not self.cfg.get("ai", {}).get("online_refresh", False):
            return False, "AI intel online refresh disabled (default)"
        return True, "ok"

    def refresh_atr(self, dest_dir, incident_mode=False,
                    url="https://codeload.github.com/Agent-Threat-Rule/"
                        "agent-threat-rules/tar.gz/refs/heads/main"):
        ok, why = self.can_refresh(incident_mode)
        if not ok:
            raise RuntimeError(why)
        import tempfile
        import tarfile
        import urllib.request
        os.makedirs(dest_dir, exist_ok=True)
        # a private temp file (the old fixed name in a shared temp folder could be pre-created as a link)
        fd, tmp = tempfile.mkstemp(prefix="atr_refresh_", suffix=".tgz")
        os.close(fd)
        try:
            urllib.request.urlretrieve(url, tmp)  # noqa: S310 - explicit opt-in
            if os.path.getsize(tmp) > MAX_ATR_DOWNLOAD:
                raise RuntimeError("download is larger than %d MB; refusing to unpack it"
                                   % (MAX_ATR_DOWNLOAD // (1024 * 1024)))
            with tarfile.open(tmp, "r:gz") as tar:
                # regular files only: a link member named *.yaml would otherwise be unpacked as a link
                # that the loader later follows to read some other file
                members = [m for m in tar.getmembers()
                           if m.isfile() and "/rules/" in m.name and m.name.endswith(".yaml")
                           and ".." not in m.name]
                for m in members:
                    m.name = os.path.basename(m.name)  # flatten, strip paths
                    tar.extract(m, dest_dir)
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
        return self.load_atr_dir(dest_dir)

    # ----- matching -----
    def is_bad_name(self, name):
        return bool(name) and name.lower() in self.bad_names

    @staticmethod
    def _field_value(event, field):
        """Map a rule field to text in the normalized event, honoring role."""
        role = (event.get("role") or "").lower()
        content = event.get("content")
        if field == "user_input":
            return content if role in ("user", "human") else None
        if field == "agent_output":
            return content if role in ("assistant", "ai", "model") else None
        if field == "content":
            return content or event.get("tool_response") or event.get("tool_args")
        if field == "tool_description":
            return event.get("tool_description") or (content if event.get("kind")
                   in ("mcp_server", "skill") else None)
        return event.get(field)

    def match_event(self, event):
        """Return list of (rule, reason) for one normalized AI event."""
        hits = []
        seen = {}                       # each field's text is worked out once per event, not once per rule

        def value_of(field):
            if field not in seen:
                seen[field] = self._field_value(event, field)
            return seen[field]
        for rule in self.rules:
            if rule.ioc_check:
                nm = event.get("tool_name") or event.get("server")
                if self.is_bad_name(nm):
                    hits.append((rule, "命中已知恶意名称: %s" % nm))
                continue
            if not rule.conditions:
                continue
            matched = []
            for field, rx in rule.conditions:
                val = value_of(field)
                if val and rx.search(val):
                    matched.append((field, rx, val))
            ok = (len(matched) == len(rule.conditions)) if rule.condition == "all" \
                else bool(matched)
            if ok:
                field, rx, val = matched[0]
                m = rx.search(val or "")
                snippet = m.group(0)[:160] if m else ""
                hits.append((rule, "字段 %s 命中: %s" % (field, snippet)))
        return hits

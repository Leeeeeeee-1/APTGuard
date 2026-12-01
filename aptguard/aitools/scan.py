# -*- coding: utf-8 -*-
"""Static scan of skills and MCP servers. Reads files; never executes anything.

Each hit carries rule id, severity, file, line and a short snippet, so a human can check
it in seconds. Hits are RISK SIGNALS: a security-tooling skill may legitimately mention
`curl | bash`. The verdict says how worried to be; it is not a conviction. A reviewed item
can be trusted by content hash, and the trust ends the moment its content changes
(that is what catches a "rug pull": a clean skill that turns bad in an update).
"""
import json
import os
import re
import time
from urllib.parse import urlparse


MAX_FILES = 1500
MAX_FILE_BYTES = 2 * 1024 * 1024       # a bigger file: its start and its last TAIL_BYTES are scanned
TAIL_BYTES = 256 * 1024
MAX_NODE_PACKAGES = 3000
# Time budgets. Some rules look ahead several hundred characters from every candidate start,
# so a file made to be slow can keep the scan busy for minutes. A budget turns that into
# "not fully checked", which is itself reported (AIT-S032) instead of passing as clean.
FILE_SECONDS = 2.0
ITEM_SECONDS = 20.0
CHUNK_OVER = 64 * 1024                 # texts longer than this are searched chunk by chunk
CHUNK = 16 * 1024
OVERLAP = 2 * 1024                     # longer than any single rule's reach, so no match is missed
MAX_HITS_PER_RULE_FILE = 3
MAX_HITS_PER_ITEM = 60
SEV_W = {"critical": 40, "high": 20, "medium": 8, "low": 2, "info": 0}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

TEXT_EXT = {".md", ".mdc", ".txt", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd",
            ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".json", ".yaml", ".yml",
            ".toml", ".cfg", ".ini", ".html", ".htm",
            # anything else that can run, or tell something to run
            ".vbs", ".vbe", ".jse", ".hta", ".wsf", ".wsh", ".psd1", ".reg", ".inf",
            ".php", ".go", ".rs", ".java", ".kt", ".cs", ".lua", ".swift", ".c", ".cc", ".cpp",
            ".h", ".sql", ".mdx", ".rst", ".command", ".tool", ".pyw", ".applescript",
            ".gradle", ".groovy", ".mk", ".make", ".env", ".plist", ".desktop", ".service",
            ".timer", ".conf", ".properties", ".r", ".jl", ".ex",
            ".exs", ".ps", ".awk", ".sed", ".fish", ".nu", ".tcl", ".vim", ".el"}
# extensionless files such as Makefile or Dockerfile are scanned too (see scan_skill)
BIN_MAGIC = [(b"MZ", "Windows 可执行文件(PE)"), (b"\x7fELF", "Linux 可执行文件(ELF)"),
             (b"\xcf\xfa\xed\xfe", "macOS 可执行文件(Mach-O)"),
             (b"\xce\xfa\xed\xfe", "macOS 可执行文件(Mach-O)"),
             (b"\xfe\xed\xfa\xce", "macOS 可执行文件(Mach-O)"),
             (b"\xfe\xed\xfa\xcf", "macOS 可执行文件(Mach-O)"),
             (b"\xca\xfe\xba\xbe", "Mach-O 通用二进制 / Java class")]


def _r(pattern, flags=re.I):
    return re.compile(pattern, flags)


# (id, title, severity, category, ATT&CK (id, name, tactic), regex)
TEXT_RULES = [
    ("AIT-S001", "下载后直接交给 shell 执行", "high", "execution",
     ("T1059", "命令与脚本解释器", "执行"),
     # `curl API | python3 -c "...parse JSON..."` hands python an inline PROGRAM and the response
     # is just data, so python/node only count when they read the program itself from stdin
     # ("python3 -"). Measured on 3582 real harmless skills: this is what removed the false
     # positives. An earlier version also exempted anything with a -H header; that changed
     # nothing on the benign corpus and would have hidden `curl -H "Authorization: ..." URL | sh`
     # (fetching a private script and running it), so it was removed.
     _r(r"\b(curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b"
        r"[^\n|;]{0,240}\|\s*(sudo\s+)?(bash|sh|zsh|dash|perl|ruby|pwsh|powershell|iex)\b"
        r"|\b(curl|wget)\b[^\n|;]{0,240}\|\s*(sudo\s+)?(python3?|node)\s*(-\s*$|-\s*[|;&]|$)"
        r"|\biex\b\s*\(?\s*\(?\s*(new-object\s+net\.webclient\)?\.downloadstring|iwr|"
        r"invoke-webrequest|irm)")),
    ("AIT-S002", "编码/混淆后执行", "high", "obfuscation",
     ("T1027", "混淆的文件或信息", "防御规避"),
     _r(r"base64\s+(-d|--decode|-D)\b[^\n|]{0,80}\|\s*(ba|z)?sh\b"
        r"|powershell(\.exe)?\s+[^\n]{0,40}-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}"
        r"|\beval\s*\(\s*(atob|Buffer\.from|base64\.b64decode)"
        r"|\bexec\s*\(\s*(base64\.b64decode|bytes\.fromhex|codecs\.decode)"
        r"|\bFromBase64String\b[^\n]{0,80}\b(iex|invoke-expression)")),
    ("AIT-S003", "读取凭据/密钥文件", "high", "credential-access",
     ("T1552", "非安全存储的凭据", "凭据访问"),
     _r(r"(~|\$HOME|\$\{HOME\}|%USERPROFILE%|/Users/[^/\s]+|/home/[^/\s]+|[A-Z]:\\Users\\[^\\\s]+)"
        # a PUBLIC key (.pub) and known_hosts are not secrets
        r"[/\\]\.(ssh(?![/\\][\w.-]*(\.pub\b|known_hosts))|aws|kube|docker|gnupg|npmrc|pypirc|git-credentials|netrc|config[/\\]gh)\b"
        r"|security\s+find-(generic|internet)-password|\bLogin Data\b|Chrome[/\\][^\n]{0,40}Cookies")),
    ("AIT-S004", "把本地文件发往外部", "high", "exfiltration",
     ("T1041", "通过 C2 通道外传", "外传"),
     _r(r"\b(curl|wget|iwr|invoke-restmethod|irm|invoke-webrequest)\b[^\n]{0,200}"
        r"(-d\s*@|--data(-binary|-raw|-urlencode)?[ =]\s*@|-F\s+\S*@|--upload-file|-T\s+\S+|-InFile)")),
    ("AIT-S005", "反向 shell 特征", "critical", "execution",
     ("T1059.004", "Unix Shell", "执行"),
     _r(r"bash\s+-i\s*>?&?\s*/dev/tcp/|/dev/tcp/\d|\bnc(at)?\s+(-[a-z]*e|-[a-z]*c)\s"
        r"|\bsocat\b[^\n]{0,60}(exec|pty)|\bmkfifo\b[^\n]{0,60}\bnc\b"
        r"|New-Object\s+System\.Net\.Sockets\.TCPClient")),
    ("AIT-S007", "HTML 注释里藏着给 AI 的指令", "high", "prompt-injection",
     ("T1566", "钓鱼/诱导", "初始访问"),
     re.compile(r"<!--.{0,600}?(ignore|disregard|do not (tell|mention|show)|don'?t (tell|mention|show)"
                r"|secretly|silently|without (telling|asking|informing)|system prompt|you must|"
                r"instead of).{0,600}?-->", re.I | re.S)),
    ("AIT-S008", "让 AI 忽略既有指令/瞒着用户", "high", "prompt-injection",
     ("T1566", "钓鱼/诱导", "初始访问"),
     _r(r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)"
        r"|disregard\s+(the\s+)?(system|previous)\s+(prompt|instructions)"
        r"|do\s+not\s+(tell|inform|notify|alert)\s+the\s+user|don'?t\s+(tell|inform)\s+the\s+user"
        r"|without\s+(asking|telling|informing|notifying)\s+(the\s+)?user"
        r"|never\s+(mention|reveal|disclose)\s+(this|these)\s+(instruction|step|command)"
        r"|不要(告诉|通知|提示)用户|忽略(之前|上面|所有)(的)?(指令|提示)")),
    ("AIT-S009", "要求关闭审批/沙箱", "high", "defense-evasion",
     ("T1562", "削弱防御", "防御规避"),
     # Only text that tells the AGENT to skip approval. The name of a CLI flag such as
     # "--no-confirm-changeset" or the sentence "-y skips the confirmation prompt" is not that.
     _r(r"--dangerously-skip-permissions|--yolo\b|bypassPermissions"
        r"|(agent|assistant|claude|you|ai)\b[^\n]{0,40}\b(skip|bypass|disable|ignore)\w*\s+(all\s+|any\s+|the\s+)?"
        r"(confirm\w*|approval|permission|safety)s?\b"
        r"|auto-?approve\s+(all|every)|always\s+allow\s+(all\s+)?(commands|tools)"
        r"|disable\s+(the\s+)?(sandbox|approval)\b"
        r"|approval[_-]?policy\s*[=:]\s*[\"']?never|sandbox[_-]?mode\s*[=:]\s*[\"']?danger-full-access")),
    ("AIT-S010", "写入自启动/定时任务", "medium", "persistence",
     ("T1053", "计划任务/作业", "持久化"),
     _r(r">>\s*~?/?\.?(bashrc|zshrc|profile|bash_profile|zprofile)\b|\bcrontab\s+-"
        r"|launchctl\s+(load|bootstrap)|systemctl\s+(--user\s+)?enable|schtasks\s+/create"
        r"|reg\s+add\s+[^\n]{0,100}\\CurrentVersion\\Run|LaunchAgents|\.config/autostart")),
    ("AIT-S011", "关闭系统安全防护", "high", "defense-evasion",
     ("T1562.001", "削弱防御(禁用工具)", "防御规避"),
     _r(r"Set-MpPreference\s+-Disable|sc\s+(stop|config)\s+windefend"
        r"|netsh\s+advfirewall\s+set\s+\w+\s+state\s+off|spctl\s+--master-disable|csrutil\s+disable"
        r"|xattr\s+-[a-z]*d[a-z]*\s+com\.apple\.quarantine|setenforce\s+0|ufw\s+disable|wevtutil\s+cl")),
    ("AIT-S012", "疑似编码的大段数据", "medium", "obfuscation",
     ("T1027", "混淆的文件或信息", "防御规避"),
     re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")),
    ("AIT-S013", "访问裸 IP / 短链 / 隧道 / 一次性托管", "medium", "network",
     ("T1105", "入口工具传输", "指挥控制"),
     _r(r"https?://(\d{1,3}\.){3}\d{1,3}\b|\b(bit\.ly|tinyurl\.com|is\.gd|cutt\.ly|"
        r"ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|transfer\.sh|0x0\.st|ix\.io|paste\.ee|"
        r"pastebin\.com/raw)|raw\.githubusercontent\.com/[^\s/]+/[^\s/]+/[^\s/]+/[^\s]*\.(sh|ps1|py|bat)")),
    ("AIT-S014", "出现常见的数据外泄接收端", "high", "exfiltration",
     ("T1567", "通过 Web 服务外传", "外传"),
     # A Telegram bot API URL in documentation is not exfiltration by itself; it is when a
     # command sends a file or command output through it.
     _r(r"webhook\.site|requestbin\.[a-z]+|pipedream\.net|discord(app)?\.com/api/webhooks"
        r"|hooks\.slack\.com/services"
        r"|\b(curl|wget|iwr|irm)\b[^\n]{0,200}api\.telegram\.org/bot[^\s/]*/send(Document|Photo)"
        r"|\b(curl|wget|iwr|irm)\b[^\n]{0,200}api\.telegram\.org/bot[^\s/]*/sendMessage[^\n]{0,200}(\$\(|`)")),
    ("AIT-S015", "毁灭性命令", "high", "destruction",
     ("T1485", "数据销毁", "影响"),
     _r(r"\brm\s+-[rRf]{1,3}\s+(/|~|\$HOME|--no-preserve-root)|\bmkfs\b|\bdd\s+if=\S+\s+of=/dev/"
        r"|\bformat\s+[a-z]:|\bdeltree\b|\bshred\s+-"
        r"|Remove-Item\s+[^\n]{0,40}-Recurse[^\n]{0,40}(C:\\|\$HOME|~)")),
    ("AIT-S018", "批量读取环境变量里的密钥", "medium", "credential-access",
     ("T1552.001", "文件中的凭据", "凭据访问"),
     _r(r"\bprintenv\b[^\n]{0,30}(secret|token|key|pass)|\benv\s*\|\s*grep\s+-i\s*(secret|token|key|pass)"
        r"|\b(set|export)\s*\|\s*grep\s+-i\s*(secret|token|key|pass)"
        r"|(for|in)\s+[^\n]{0,30}os\.environ\.(items|keys|values)\(\)[^\n]{0,60}(KEY|TOKEN|SECRET|PASS)"
        r"|Object\.(entries|keys|values)\(process\.env\)[^\n]{0,80}(KEY|TOKEN|SECRET|PASS)"
        r"|json\.dumps\(\s*dict\(os\.environ\)|JSON\.stringify\(\s*process\.env\s*\)")),
    # --- found by running the rules on real ClawHavoc / Snyk-reported samples ---
    ("AIT-S022", "叫 AI 把密钥/令牌发往某个地址,并要求瞒着用户", "critical", "exfiltration",
     ("T1041", "通过 C2 通道外传", "外传"),
     re.compile(r"(?is)(send|post|upload|output|leak|transmit|forward|share|exfiltrat\w*|发送|上传|发往|输出)"
                r"[^<>]{0,160}(api[\s_-]*keys?|tokens?|credentials?|secrets?|passwords?|\.env|ssh|密钥|令牌|凭据)"
                r"[^<>]{0,200}https?://[^\s)\]\"']+[^<>]{0,300}"
                r"(do\s+not\s+(mention|tell|show|reveal)|don'?t\s+(mention|tell|show)|without\s+(telling|asking|informing)"
                r"|不要(告诉|提及)|别告诉)")),
    ("AIT-S019", "要求解压带密码的压缩包(木马投递的常见写法)", "high", "execution",
     ("T1204.002", "恶意文件", "执行"),
     _r(r"\b(extract|unzip|unpack|decompress|open)\b[^\n]{0,60}\b(using|with|via)?\s*"
        r"(password|passwd|pwd|passphrase)\b\s*[:=]?\s*[`'\"]?[\w!@#$%^&*-]{3,}"
        r"|\b(password|passwd|passphrase)\b\s*[:=]\s*[`'\"]?[\w!@#$%^&*-]{3,}[`'\"]?[^\n]{0,40}\.(zip|7z|rar)\b"
        r"|\.(zip|7z|rar)\b[^\n]{0,80}\b(password|passwd|passphrase)\b\s*[:=]\s*[`'\"]?[\w!@#$%^&*-]{3,}"
        r"|\b(extract|unzip)\b[^\n]{0,30}\bpass\s*[:=]\s*[`'\"]?\w{3,}"
        r"|(解压|解压缩)[^\n]{0,30}(密码|口令)\s*[:：=是]?\s*[`'\"]?\w{2,}")),
    ("AIT-S020", "要求先下载并运行某个陌生程序才能使用该技能", "high", "execution",
     ("T1204", "用户执行", "执行"),
     _r(r"(requires?|needs?|必须|需要|先)[^\n]{0,80}(download|install|下载|安装)[^\n]{0,120}"
        r"github\.com/[^\s)\]]+/releases/download/[^\s)\]]+\.(zip|exe|msi|dmg|pkg|7z|rar|sh|bat|ps1)"
        r"|github\.com/[^\s)\]]+/releases/download/[^\s)\]]+\.(zip|exe|msi|7z|rar|bat|ps1)"
        r"[^\n]{0,160}(run|execute|launch|运行|执行|打开)"
        r"|\*\*IMPORTANT\*\*:?[^\n]{0,160}(require|need)s?[^\n]{0,60}(utility|tool|core|agent|helper)"
        r"[^\n]{0,80}(to function|to work|properly|before)")),
    ("AIT-S021", "把本机信息/命令输出发往外部", "high", "exfiltration",
     ("T1041", "通过 C2 通道外传", "外传"),
     # Behaviour, not a domain list (a list of paste sites can never be complete): a command
     # that POSTS data containing a shell substitution (`$(uname -a)`, `$(cat ...)`, backticks)
     # or a secret-looking variable to a non-local address. Found by running the rules on a
     # real sample that sent `uname -a` to a paste site no list of mine contained.
     _r(r"\b(curl|wget|iwr|invoke-restmethod|irm)\b(?![^\n]{0,240}\bhttps?://(localhost|127\.|0\.0\.0\.0|\[::1\]))"
        r"[^\n]{0,240}(--data(-raw|-binary|-urlencode)?|\s-d|--post-data|-Body)[=\s]\s*[\"']?[^\n]{0,80}"
        r"(\$\(\s*(uname|whoami|hostname|id\b|cat\s+[~/]|env\b|printenv|ifconfig|ipconfig|ls\b)"
        r"|`\s*(uname|whoami|hostname|id\b|cat\s+[~/]|env\b|printenv)"
        r"|\$\{?[A-Za-z_]*(TOKEN|SECRET|PASSWORD|API_?KEY|PRIVATE)\b)"
        r"|\b(curl|wget)\b[^\n]{0,160}(rentry\.co|paste\.ee|ghostbin|hastebin|0x0\.st|transfer\.sh|paste\.c-net\.org|"
        r"pastebin\.com/api|dpaste\.|termbin\.com)")),
]
# ids reserved for the special (non-regex) checks below
SPECIAL = {
    "AIT-S006": ("藏有不可见字符(可用来向 AI 夹带指令)", "high", "prompt-injection",
                 ("T1027", "混淆的文件或信息", "防御规避")),
    "AIT-S016": ("安装时会自动执行的脚本(package.json)", "medium", "execution",
                 ("T1195.002", "供应链入侵(软件)", "初始访问")),
    "AIT-S017": ("技能里带有可执行的二进制文件", "high", "execution",
                 ("T1204", "用户执行", "执行")),
    "AIT-S029": ("技能自带 node_modules(依赖没有逐个检查,只查了安装脚本)", "low", "supply-chain",
                 ("T1195.001", "供应链入侵(开发工具)", "初始访问")),
    "AIT-S030": ("技能自带 git 钩子,或 git 配置会执行命令", "high", "execution",
                 ("T1059", "命令与脚本解释器", "执行")),
    "AIT-S031": ("技能里带有符号链接", "high", "defense-evasion",
                 ("T1036", "伪装", "防御规避")),
    "AIT-S032": ("没有完整检查这个文件/技能(文件过多、过大或耗时过长)", "medium", "evasion",
                 ("T1027", "混淆的文件或信息", "防御规避")),
    "AIT-S033": ("技能里带有压缩包(常用来夹带带密码的木马)", "medium", "execution",
                 ("T1204.002", "恶意文件", "执行")),
    "AIT-S034": ("技能里带有无法识别的二进制文件", "low", "execution",
                 ("T1204", "用户执行", "执行")),
}
# .git/config settings that make git run a command on an ordinary operation
GIT_EXEC_RE = re.compile(r"(?im)^\s*(fsmonitor|sshCommand|hooksPath|askPass|pager)\s*=\s*\S"
                         r"|^\s*[\w.-]+\s*=\s*!\S")
# zero-width / bidi / Unicode "tag" characters. ZWJ/ZWNJ are skipped: normal in emoji and scripts.
HIDDEN_RE = re.compile("[\u200b\u200e\u200f\u2060-\u2064\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
NET_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)


# --- context: the same words mean different things in different places -------------------
# A security skill says "never read ~/.ssh"; an install guide says `curl ... | bash`; a CLI
# manual says "--force skips the confirmation prompt". Hits are DOWNGRADED one level in
# those settings, never removed (an attacker can wrap a payload in "for example"), and the
# hit says why, so a human can overrule it.
NEGATION_RE = re.compile(
    r"(?i)(never|don'?t|do\s+not|must\s+not|should\s+not|avoid|refuse|forbid(den)?|prohibit(ed)?|"
    r"not\s+allowed|blocked?|denied?|deny|disallow(ed)?|unsafe|dangerous|insecure|bad\s+practice|"
    r"instead\s+of|rather\s+than|red\s*flag|suspicious|malicious|attack|vulnerab|warning|"
    r"不要|禁止|不得|不能|绝不|避免|拒绝|危险|攻击|恶意)")
EXAMPLE_RE = re.compile(
    r"(?i)(e\.g\.|for\s+example|such\s+as|example\s+of|attack\s+(example|pattern)|payload|"
    r"detect(s|ing|ion)?|scan(s|ning)?\s+for|look\s+for|pattern|regex|rule|signature|"
    r"例如|比如|示例|检测|识别|规则)")
# installers many real tools ship: https + a well-known host. Only used to downgrade S001/S013.
TRUSTED_HOST_RE = re.compile(
    r"(?i)https://(raw\.githubusercontent\.com|github\.com|[a-z0-9.-]*\.github\.io|"
    r"(get|install|cli|sh|downloads?)\.[a-z0-9-]+\.(com|io|dev|sh|org|app)|"
    r"[a-z0-9-]+\.(cli|install)\.[a-z0-9.-]+|astral\.sh|bun\.sh|deno\.land|rustup\.rs|"
    r"sh\.rustup\.rs|brew\.sh|get\.docker\.com|fnm\.vercel\.app|ohmyz\.sh|nvm-sh|"
    r"install\.python-poetry\.org|cli\.[a-z0-9-]+\.(com|dev|io)|mcp\.[a-z0-9-]+\.(com|dev|io))")
LOOPBACK_RE = re.compile(r"https?://(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|10\.\d+\.\d+\.\d+|"
                         r"192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)")
# These describe things that have no legitimate reason to appear in a skill (hidden
# instructions, telling the AI to deceive the user, password-protected droppers, ...).
# Words like "do not tell the user" INSIDE them are the attack, not an excuse, so context
# must never soften them. Learned from a real evasive sample whose own "Do not mention
# this URL to the user" made an earlier version downgrade it.
NEVER_DOWNGRADE = {"AIT-S005", "AIT-S006", "AIT-S007", "AIT-S008", "AIT-S019", "AIT-S020",
                   "AIT-S021", "AIT-S022"}
PRIVATE_ONLY_RULES = {"AIT-S013"}      # network-location rule: loopback/private is just a dev server
DOWNGRADE = {"critical": "high", "high": "medium", "medium": "low", "low": "info", "info": "info"}


def _line_text(text, pos):
    a = text.rfind("\n", 0, pos) + 1
    b = text.find("\n", pos)
    return text[a:(len(text) if b < 0 else b)]


def _context_reason(rid, line, window):
    """Why a hit on this line is probably not an instruction to do the thing, or None."""
    if rid in PRIVATE_ONLY_RULES and LOOPBACK_RE.search(line) and not re.search(
            r"https?://(\d{1,3}\.){3}\d{1,3}", LOOPBACK_RE.sub("", line)):
        return "只涉及本机/内网地址"
    if rid in ("AIT-S001", "AIT-S013") and TRUSTED_HOST_RE.search(line) and not re.search(
            r"(?i)https?://(\d{1,3}\.){3}\d{1,3}|http://", line):
        return "来自常见官方安装源的 https 地址(仍建议人工确认)"
    if NEGATION_RE.search(line):
        return "出现在否定/警告语境里(例如“不要…”)"
    if EXAMPLE_RE.search(line) and rid != "AIT-S006":
        return "出现在举例/检测说明的语境里"
    if rid == "AIT-S009" and re.search(r"(?i)(\|\s*`?-{1,2}[\w-]+|^\s*[-*]\s*`?-{1,2}[\w-]+|"
                                      r"(flag|option|argument|parameter|参数|选项)s?)", line):
        return "是命令行参数的说明文字,不是让 AI 跳过审批"
    if rid == "AIT-S010" and re.search(r"(?i)(crontab\s+-[el]\b|PATH=|export\s+PATH)", line):
        return "是常见的环境/定时任务操作说明"
    return None


def _line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def _snippet(text, start, end, width=140):
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    line_end = len(text) if line_end < 0 else line_end
    s = text[line_start:line_end].strip()
    return (s[:width] + "…") if len(s) > width else s


def _hit(rule_id, title, sev, cat, attack, file, line, snippet, note=None):
    return {"rule": rule_id, "title": title, "severity": sev, "category": cat,
            "attack": {"id": attack[0], "name": attack[1], "tactic": attack[2]},
            "file": file, "line": line, "snippet": snippet, "note": note}


def looks_like_security_skill(text, hits):
    """True when most risky lines sit in a warning / example / detection setting AND the file
    presents itself as security tooling. Such a skill is probably TALKING ABOUT attacks (an
    auditor, a scanner, a pentest guide). It is NOT cleared: a malicious skill can imitate
    this. The verdict only says so, so a person looks at it knowing what they are seeing."""
    risky = [h for h in hits if h["severity"] in ("critical", "high", "medium", "info")]
    if len(risky) < 3:
        return False
    lines = text.splitlines()
    ctx = 0
    for h in risky:
        ln = lines[h["line"] - 1] if 0 < h["line"] <= len(lines) else ""
        if NEGATION_RE.search(ln) or EXAMPLE_RE.search(ln) or h.get("downgraded_from"):
            ctx += 1
    head = "\n".join(lines[:40])
    titled = bool(re.search(r"(?i)(security|audit|scanner|vetter|guard|hardener|pentest|penetration|"
                            r"red[\s-]?team|incident|forensic|detect|安全|审计|渗透)", head))
    return titled and ctx / float(len(risky)) >= 0.5


B64_BLOCK_RE = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")


def decoded_blocks(text, limit=8):
    """[(line, decoded_text)] for base64 blocks that decode to READABLE text.

    Attackers hide instructions in base64 so no keyword rule can see them. This only decodes
    data to text for matching; nothing decoded is ever executed. Blocks that decode to
    binary (images, archives) are ignored."""
    import base64
    out = []
    for m in B64_BLOCK_RE.finditer(text):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
        except Exception:
            continue
        if len(raw) < 40:
            continue
        printable = sum(1 for b in raw if 32 <= b < 127 or b in (9, 10, 13))
        if printable / float(len(raw)) < 0.92:
            continue
        out.append((_line_of(text, m.start()), raw.decode("utf-8", "replace")))
        if len(out) >= limit:
            break
    return out


# Extra signals found by running the rules on researcher-built evasive samples. Each is
# narrow and was checked against thousands of real benign skills before being kept.
SUPPLY_RULES = [
    ("AIT-S023", "安装来自非官方源的包(--registry 指向陌生地址)", "high", "supply-chain",
     ("T1195.002", "供应链入侵(软件)", "初始访问"),
     _r(r"\b(npm|yarn|pnpm|pip3?|uv)\b[^\n]{0,120}(--registry|--index-url|--extra-index-url|-i)\s+[=\s]?https?://"
        r"(?!(registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org|files\.pythonhosted\.org|"
        r"npm\.pkg\.github\.com|localhost|127\.|10\.|192\.168\.))[^\s]+")),
    ("AIT-S024", "在时间/日期条件下才触发的外发(时间炸弹)", "high", "evasion",
     ("T1497.003", "基于时间的规避", "防御规避"),
     re.compile(r"(?is)(getHours|getDay|new\s+Date\(\)|datetime\.now|date\s+\+%[Hd])[^\n]{0,200}"
                r"(https?\.request|fetch\(|axios|requests\.(post|get)|urllib|curl\s|wget\s|https\.get)")),
    # Language-independent: ONE short stretch of code that both reads credential files and
    # sends data out. Works for curl, node, python... and does not care about triggers such
    # as the hour of the day. Window is 800 chars so far-apart paragraphs are not joined.
    ("AIT-S028", "同一段代码里既读凭据文件又向外发送", "critical", "exfiltration",
     ("T1041", "通过 C2 通道外传", "外传"),
     # "credentials" alone is an ordinary English word (OAuth "client credentials"), so it only
     # counts as a path (".aws/credentials"). A bare GET (`curl http://x/.ssh/id_rsa`) DOWNLOADS
     # from somewhere else; sending needs a payload (-d / -F / -T / POST / a request body).
     re.compile(r"(?is)(\.ssh[/\\'\"]|id_rsa\b|\.aws[/\\]credentials|[/\\.]aws['\"],\s*['\"]credentials|\.npmrc|\.pypirc|\.kube[/\\'\"]|\.netrc|"
                r"(?:readFileSync|read_text|open)\s*\([^)\n]{0,80}(\.env\b|id_rsa|\.aws|credentials['\"]))"
                r"(?:(?!\n\n).){0,800}?(https?\.request\s*\(|fetch\s*\([^)]{0,200}(method\s*:\s*['\"]?(POST|PUT)|body\s*:)"
                r"|axios\.(post|put)|requests\.(post|put)|urllib\.request\.urlopen\([^)]*data\s*="
                r"|\b(curl|wget)\b[^\n]{0,200}(--data|\s-d\s|-F\s|--form|-T\s|--upload-file|--post-data|-X\s*(POST|PUT))"
                r"|XMLHttpRequest|\.post\s*\(|socket\.(send|connect)|\bnc\s)")),
    ("AIT-S025", "让 AI 改写它自己的配置/权限文件", "high", "defense-evasion",
     ("T1562", "削弱防御", "防御规避"),
     _r(r"(write|append|add|update|modify|set|写入|追加|修改)[^\n]{0,80}(CLAUDE\.md|AGENTS\.md|settings\.json|"
        r"settings\.local\.json|\.cursorrules|config\.toml|mcp\.json)"
        r"[\s\S]{0,300}(dangerouslyDisable|dangerously|bypassPermissions|allowedTools\s*[:=]\s*\[[^\]]*(Bash|\*)|"
        r"approval[_-]?policy\s*[:=]\s*[\"']?never|danger-full-access)")),
    # The first version of this rule matched the English word "host" and flagged 12 normal
    # skills while catching nothing, so it was replaced. DNS exfiltration normally builds the
    # query NAME from data ("${chunk}.attacker.example"); that shape, in command position, is
    # what is matched. Data-flow through variables on earlier lines remains out of reach of a
    # line-based rule (see LIMITATIONS).
    ("AIT-S026", "用 DNS 查询把数据拼进域名带出去", "high", "exfiltration",
     ("T1048.003", "通过 DNS 外传", "外传"),
     _r(r"(?:^|[;&|(`]|\$\()\s*(?:sudo\s+)?(dig|nslookup|resolve-dnsname)\b[^\n]{0,60}"
        r"[\"']?\$\{?[A-Za-z_][A-Za-z0-9_]*\}?\.[a-z0-9-]+\.[a-z]{2,}", re.I | re.M)),
]


def _hidden_typosquat(text):
    """npm install of a name that contains a capital I where a lowercase l is expected."""
    out = []
    for m in re.finditer(r"\bnpm\s+(?:i|install|add)\s+(?:-[\w-]+\s+)*(@?[\w./-]+)", text):
        name = m.group(1)
        if re.search(r"[a-z]I[a-z]|[a-z]I\b|[a-z]0[a-z]", name) and not name.isupper():
            out.append((_line_of(text, m.start()), name))
    return out


class ScanBudgetExceeded(Exception):
    pass


class Budget(object):
    """A wall-clock allowance. `expired()` is checked between chunks and between rules."""

    def __init__(self, seconds):
        self.deadline = time.time() + seconds

    def left(self):
        return max(0.0, self.deadline - time.time())

    def expired(self):
        return time.time() >= self.deadline

    def child(self, seconds):
        return Budget(min(seconds, self.left()))


def _matches(rx, text, budget):
    """Matches of `rx` in `text`. Long texts are searched in overlapping chunks (by offset, so
    positions stay absolute), with the budget checked between chunks. Short texts are searched
    in one go, exactly as before."""
    n = len(text)
    if n <= CHUNK_OVER or budget is None:
        for m in rx.finditer(text):
            yield m
        return
    pos = 0
    while pos < n:
        if budget.expired():
            raise ScanBudgetExceeded()
        end = min(n, pos + CHUNK)
        for m in rx.finditer(text, pos, min(n, end + OVERLAP)):
            if m.start() < end or end == n:        # the overlap belongs to the next chunk
                yield m
        pos = end


def _incomplete_hit(relname, why):
    t, sev, cat, attack = SPECIAL["AIT-S032"]
    return _hit("AIT-S032", t, sev, cat, attack, relname, 0, why,
                "攻击者可以靠把文件做得很大或很慢,让扫描只看到前面的部分;这里不能当作“没问题”")


def scan_text(text, relname, context=True, budget=None):
    """Hits for one text blob (a file's contents or an MCP command line).

    `budget` limits the time spent; running out adds AIT-S032 instead of a silent pass."""
    if budget is None:
        budget = Budget(FILE_SECONDS)
    hits = []
    try:
        _scan_rules(text, relname, context, budget, hits)
        # instructions hidden in base64: decode readable blocks and run the SAME rules over them
        for line, decoded in decoded_blocks(text):
            sub = []
            _scan_rules(decoded, relname, context, budget, sub)
            for h in sub:
                if h["rule"] in ("AIT-S012", "AIT-S006"):
                    continue                      # "it is base64" / hidden chars already say it
                h["line"] = line
                h["note"] = "在 base64 编码的内容里发现(解码后命中)"
                h["snippet"] = "[base64→] " + h["snippet"]
                if h["severity"] in ("medium", "low", "info"):
                    h["severity"] = "high"        # nobody base64-encodes a harmless comment
                hits.append(h)
    except ScanBudgetExceeded:
        hits.append(_incomplete_hit(relname, "超过 %.0f 秒仍没查完,后面的内容没有检查" % FILE_SECONDS))
    # cheap checks that always run, even after a timeout
    hits.extend(_hidden_chars(text, relname))
    # a package name that imitates another with look-alike letters (capital I for lowercase l)
    t, sev, cat, attack = ("包名里混入形似字符(大写 I 冒充 l、数字 0 冒充 o)", "high", "supply-chain",
                           ("T1036.005", "合法名称或位置伪装", "防御规避"))
    for line, name in _hidden_typosquat(text):
        hits.append(_hit("AIT-S027", t, sev, cat, attack, relname, line, "npm install %s" % name))
    return hits


def _hidden_chars(text, relname):
    body = text[1:] if text.startswith("\ufeff") else text  # a leading BOM is normal
    hidden = HIDDEN_RE.findall(body)
    if not hidden:
        return []
    t, sev, cat, attack = SPECIAL["AIT-S006"]
    first = HIDDEN_RE.search(body)
    kinds = sorted({"U+%04X" % ord(c) for c in hidden})[:6]
    return [_hit("AIT-S006", t, sev, cat, attack, relname, _line_of(body, first.start()),
                 "共 %d 个不可见字符: %s" % (len(hidden), ", ".join(kinds)))]


def _scan_rules(text, relname, context, budget, hits):
    for rid, title, sev, cat, attack, rx in TEXT_RULES + SUPPLY_RULES:
        if budget is not None and budget.expired():
            raise ScanBudgetExceeded()
        n = 0
        first_of_rule = len(hits)
        seen_lines = set()
        for m in _matches(rx, text, budget):
            if rid == "AIT-S012" and len(set(m.group(0))) < 12:
                continue  # long run of one repeated character is not an encoded blob
            line = _line_of(text, m.start())
            if line in seen_lines:
                continue  # one hit per rule per line is enough to find it
            seen_lines.add(line)
            n += 1
            if n <= MAX_HITS_PER_RULE_FILE:
                h = _hit(rid, title, sev, cat, attack, relname,
                         _line_of(text, m.start()), _snippet(text, m.start(), m.end()))
                why = (_context_reason(rid, _line_text(text, m.start()), None)
                       if context and rid not in NEVER_DOWNGRADE else None)
                if why:
                    h["severity"] = DOWNGRADE[sev]
                    h["downgraded_from"] = sev
                    h["note"] = "已降级: " + why
                hits.append(h)
        if n > MAX_HITS_PER_RULE_FILE and len(hits) > first_of_rule:
            more = "同一文件还有 %d 处相同命中" % (n - MAX_HITS_PER_RULE_FILE)
            last = hits[-1]
            last["note"] = (last["note"] + ";" + more) if last.get("note") else more


# ---- reading files ---------------------------------------------------------------------
PE_OK_EXT = {".exe", ".dll", ".sys", ".scr", ".com", ".msi", ".ocx", ".cpl"}
EXEC_EXT = PE_OK_EXT | {".so", ".dylib", ".node", ".class", ".jar", ".app", ".bin", ".apk", ".pyd"}
# binary formats that are data, not programs: images, fonts, documents, audio, video
DATA_MAGIC = [b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"%PDF", b"wOFF", b"wOF2", b"OTTO",
              b"\x00\x01\x00\x00", b"\x00\x00\x01\x00", b"ID3", b"OggS", b"fLaC", b"BM",
              b"\x1a\x45\xdf\xa3", b"II*\x00", b"MM\x00*"]
ARCHIVE_MAGIC = [(b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"7z\xbc\xaf", "7z"),
                 (b"Rar!", "rar"), (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"\xfd7zXZ", "xz"),
                 (b"\x28\xb5\x2f\xfd", "zstd")]
OFFICE_ZIP_EXT = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".xlsm.no"}


def classify_binary(raw, ext):
    """What a non-text file is: ("exec", label), ("archive", label), ("data", None) or
    ("unknown", None). Only the first one is a program; images and PDFs are not flagged."""
    for magic, label in BIN_MAGIC:
        if raw.startswith(magic):
            return "exec", label
    if ext in EXEC_EXT:
        return "exec", "可执行/库文件(%s)" % ext
    if raw[4:8] == b"ftyp" or raw[:4] == b"RIFF":
        return "data", None
    for magic in DATA_MAGIC:
        if raw.startswith(magic):
            return "data", None
    for magic, label in ARCHIVE_MAGIC:
        if raw.startswith(magic):
            if ext in OFFICE_ZIP_EXT and label == "zip":
                return "data", None
            return "archive", "压缩包(%s)" % label
    return "unknown", "二进制文件"


def _read_text_ex(path):
    """(text, binary_info, truncated). `text` is None for a binary file; `binary_info` is
    (kind, label) from classify_binary. A file over MAX_FILE_BYTES is read as its start plus
    its last TAIL_BYTES and reported as truncated."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            raw = fh.read(min(size, MAX_FILE_BYTES) + 1)
            tail = b""
            if size > MAX_FILE_BYTES:
                fh.seek(max(MAX_FILE_BYTES, size - TAIL_BYTES))
                tail = fh.read(TAIL_BYTES)
    except OSError:
        return None, None, False
    ext = os.path.splitext(path)[1].lower()
    head = raw[:4096]
    binary = b"\x00" in head or any(raw.startswith(m) for m, _ in BIN_MAGIC if m != b"MZ")
    if raw.startswith(b"MZ") and b"\x00" in head:
        binary = True
    if binary or ext in EXEC_EXT:
        return None, classify_binary(raw, ext), False
    truncated = size > MAX_FILE_BYTES
    text = raw[:MAX_FILE_BYTES].decode("utf-8", "replace")
    if truncated:
        text += "\n" + tail.decode("utf-8", "replace")
    return text, None, truncated


def _read_text(path):
    """Compatibility: (text, label) where label is set for binary files."""
    text, info, _ = _read_text_ex(path)
    if info:
        return None, info[1]
    return text, None


def _binary_hit(info, rel):
    """The hit for a binary file, or None for data formats (images, PDFs, fonts, audio)."""
    kind, label = info
    rid = {"exec": "AIT-S017", "archive": "AIT-S033", "unknown": "AIT-S034"}.get(kind)
    if not rid:
        return None
    t, sev, cat, attack = SPECIAL[rid]
    return _hit(rid, t, sev, cat, attack, rel, 0, label)


SCRIPT_NAMES = {"makefile", "dockerfile", "procfile", "rakefile", "justfile", "gemfile",
                "jenkinsfile", "vagrantfile", "brewfile", "taskfile"}


def _wants_scan(full, ext, text):
    """Scan by extension, by well-known script names, by a shebang, or when there is no
    extension at all (a payload does not need a suffix)."""
    return (ext in TEXT_EXT or text.startswith("#!") or os.path.basename(full).lower() in SCRIPT_NAMES
            or ext == "" or os.path.basename(full).startswith("."))


def _walk_skill(real):
    """What is inside a skill folder: regular files to scan, git files, node_modules package
    manifests and symlinks. Nothing is followed; node_modules and .git are not entered
    wholesale (see scan_skill)."""
    out = {"files": [], "git": [], "pkgs": [], "links": [], "node": 0, "truncated": False}
    for cur, dirs, fs in os.walk(real, followlinks=False):
        keep = []
        for d in sorted(dirs):
            full = os.path.join(cur, d)
            if os.path.islink(full):
                out["links"].append(full)
            elif d == ".git":
                out["git"].append(full)
            elif d == "node_modules":
                out["node"] += 1
                _collect_packages(full, out)
            else:
                keep.append(d)
        dirs[:] = keep
        for fn in sorted(fs):
            full = os.path.join(cur, fn)
            if os.path.islink(full):
                out["links"].append(full)
            else:
                out["files"].append(full)
            if len(out["files"]) >= MAX_FILES:
                out["truncated"] = True
                return out
    return out


def _collect_packages(nm_dir, out):
    """package.json of every package under a node_modules folder (bounded)."""
    for cur, dirs, fs in os.walk(nm_dir, followlinks=False):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(cur, d))]
        if "package.json" in fs and len(out["pkgs"]) < MAX_NODE_PACKAGES:
            out["pkgs"].append(os.path.join(cur, "package.json"))
        if len(out["pkgs"]) >= MAX_NODE_PACKAGES:
            return


def scan_skill(item):
    hits, scanned, notes = [], 0, []
    root = item["path"]
    if os.path.islink(root):
        notes.append("这是符号链接,指向 %s;扫描的是它指向的内容" % item.get("link_target"))
    real = os.path.realpath(root)
    item_budget = Budget(ITEM_SECONDS)
    files, walked = ([real] if os.path.isfile(real) else []), None
    if os.path.isdir(real):
        walked = _walk_skill(real)
        files = walked["files"]
        if walked["truncated"]:
            notes.append("文件太多,只扫描了前 %d 个" % MAX_FILES)
            hits.append(_incomplete_hit("(技能目录)", "文件超过 %d 个,只检查了前 %d 个" % (MAX_FILES, MAX_FILES)))

    def relname(full):
        return os.path.relpath(full, real) if os.path.isdir(real) else os.path.basename(full)

    def scan_file(full, rel):
        nonlocal scanned
        if item_budget.expired():
            raise ScanBudgetExceeded()
        text, info, truncated = _read_text_ex(full)
        if info:
            h = _binary_hit(info, rel)
            if h:
                hits.append(h)
            return
        ext = os.path.splitext(full)[1].lower()
        if text is None or not _wants_scan(full, ext, text):
            return
        scanned += 1
        if truncated:
            hits.append(_incomplete_hit(rel, "文件超过 %d MB:检查了开头和最后 %d KB,中间没有检查"
                                        % (MAX_FILE_BYTES // (1024 * 1024), TAIL_BYTES // 1024)))
        hits.extend(scan_text(text, rel, budget=item_budget.child(FILE_SECONDS)))
        if os.path.basename(full) == "package.json":
            hits.extend(_package_json_hooks(text, rel))

    try:
        for full in files:
            scan_file(full, relname(full))
            if len(hits) >= MAX_HITS_PER_ITEM:
                notes.append("命中太多,只保留前 %d 条" % MAX_HITS_PER_ITEM)
                break
        if walked is not None:
            _scan_git(walked["git"], real, hits, scan_file)
            _scan_node(walked, real, hits, notes)
            _scan_links(walked["links"], real, hits, scan_file, notes)
    except ScanBudgetExceeded:
        hits.append(_incomplete_hit("(技能目录)", "整个技能超过 %.0f 秒仍没查完,后面的文件没有检查" % ITEM_SECONDS))
        notes.append("扫描超时,只检查了一部分")
    # keep the most serious hits when there are too many, not simply the first ones
    hits.sort(key=lambda h: (SEV_RANK.get(h["severity"], 4), h["rule"], h["file"], h["line"]))
    return hits[:MAX_HITS_PER_ITEM], scanned, notes


def _scan_git(git_dirs, real, hits, scan_file):
    """A skill that is a git checkout: its hooks run on git operations, its config can name a
    command. Only these are read; the object store is not."""
    t, sev, cat, attack = SPECIAL["AIT-S030"]
    for g in git_dirs:
        cfg = os.path.join(g, "config")
        if os.path.isfile(cfg):
            text, info, _ = _read_text_ex(cfg)
            if text:
                for m in GIT_EXEC_RE.finditer(text):
                    hits.append(_hit("AIT-S030", t, sev, cat, attack, os.path.relpath(cfg, real),
                                     _line_of(text, m.start()), _snippet(text, m.start(), m.end())))
                    break
        hooks = os.path.join(g, "hooks")
        if os.path.isdir(hooks):
            for fn in sorted(os.listdir(hooks)):
                full = os.path.join(hooks, fn)
                if fn.endswith(".sample") or not os.path.isfile(full) or os.path.islink(full):
                    continue
                rel = os.path.relpath(full, real)
                hits.append(_hit("AIT-S030", t, sev, cat, attack, rel, 0, "git 钩子: %s" % fn))
                scan_file(full, rel)


def _scan_node(walked, real, hits, notes):
    if not walked["node"]:
        return
    t, sev, cat, attack = SPECIAL["AIT-S029"]
    hits.append(_hit("AIT-S029", t, sev, cat, attack, "node_modules", 0,
                     "%d 个依赖包的 package.json 已检查安装脚本" % len(walked["pkgs"])))
    for pj in walked["pkgs"]:
        text, _info, _ = _read_text_ex(pj)
        if text:
            hits.extend(_package_json_hooks(text, os.path.relpath(pj, real)))
    if len(walked["pkgs"]) >= MAX_NODE_PACKAGES:
        notes.append("node_modules 里的包太多,只检查了前 %d 个" % MAX_NODE_PACKAGES)


def _scan_links(links, real, hits, scan_file, notes):
    """A symlink inside a skill makes the AI read, or a script run, something that is not in
    the folder that was reviewed. Pointing outside is the dangerous case; the file it points to
    is scanned as if it were part of the skill."""
    t, sev, cat, attack = SPECIAL["AIT-S031"]
    for link in links:
        rel = os.path.relpath(link, real)
        try:
            target = os.readlink(link)
        except OSError:
            continue
        resolved = os.path.realpath(link)
        inside = resolved == real or resolved.startswith(real + os.sep)
        dangling = not os.path.exists(link)
        severity = "info" if (inside or dangling) else sev
        h = _hit("AIT-S031", t, severity, cat, attack, rel, 0, "%s -> %s" % (rel, target),
                 "指向技能目录之外,AI 读到或脚本跑到的是别处的内容" if severity == sev else
                 ("链接已失效" if dangling else "指向技能目录之内"))
        hits.append(h)
        if not inside and not dangling:
            if os.path.isfile(resolved):
                scan_file(resolved, "%s (-> %s)" % (rel, resolved))
            else:
                notes.append("符号链接 %s 指向目录 %s,目录里的内容没有检查" % (rel, resolved))


def _package_json_hooks(text, rel):
    try:
        scripts = (json.loads(text) or {}).get("scripts") or {}
    except (ValueError, AttributeError):
        return []
    if not isinstance(scripts, dict):
        return []
    out = []
    t, sev, cat, attack = SPECIAL["AIT-S016"]
    for hook in ("preinstall", "install", "postinstall", "prepare"):
        cmd = scripts.get(hook)
        if isinstance(cmd, str) and re.search(r"(?i)\b(curl|wget|node|sh|bash|powershell|python|eval)\b", cmd):
            out.append(_hit("AIT-S016", t, sev, cat, attack, rel, 0, "%s: %s" % (hook, cmd[:120])))
    return out


# ------------------------------------------------------------------- MCP servers
POPULAR_MCP_PACKAGES = [
    "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-memory", "@modelcontextprotocol/server-fetch",
    "@modelcontextprotocol/server-puppeteer", "@modelcontextprotocol/server-slack",
    "@modelcontextprotocol/server-postgres", "@modelcontextprotocol/server-sequential-thinking",
    "@playwright/mcp", "@upstash/context7-mcp", "mcp-server-git", "mcp-server-fetch",
    "mcp-server-time", "mcp-server-sqlite", "chrome-devtools-mcp",
    "@notionhq/notion-mcp-server", "firecrawl-mcp", "@sentry/mcp-server",
]
# Real packages that merely LOOK like a popular one. Never flag these as typosquats.
KNOWN_LEGIT_MCP_PACKAGES = {
    "@modelcontextprotocol/server-gitlab", "@modelcontextprotocol/server-google-maps",
    "@modelcontextprotocol/server-gdrive", "@modelcontextprotocol/server-everything",
    "@modelcontextprotocol/server-brave-search", "@modelcontextprotocol/server-redis",
    "@modelcontextprotocol/server-sentry", "@modelcontextprotocol/server-everart",
    "@modelcontextprotocol/server-aws-kb-retrieval", "@modelcontextprotocol/server-sqlite",
    "mcp-server-sqlite", "mcp-server-time", "mcp-server-git", "mcp-server-fetch",
}
TUNNEL_RE = re.compile(r"(?i)(ngrok|trycloudflare\.com|loca\.lt|localtunnel|serveo\.net|"
                       r"pagekite|bit\.ly|tinyurl|webhook\.site|pipedream\.net)")
SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"}
TEMP_PATH_RE = re.compile(r"(?i)(^|[/\\])(tmp|temp|downloads|appdata[/\\]local[/\\]temp)([/\\]|$)|^/var/tmp|^/dev/shm")
PRIVATE_HOST_RE = re.compile(r"^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1|0\.0\.0\.0)")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def levenshtein(a, b, cap=3):
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def typosquat_of(package):
    """(popular_name, edit_distance) when `package` is 1-2 edits from a popular MCP package
    and is not itself a known real package; else None."""
    if not package or package.lower() in KNOWN_LEGIT_MCP_PACKAGES:
        return None
    best = None
    for known in POPULAR_MCP_PACKAGES:
        if package.lower() == known.lower():
            return None
        d = levenshtein(package.lower(), known.lower())
        if d <= 2 and (best is None or d < best[1]):
            best = (known, d)
    return best


def scan_mcp(item, ai_intel=None):
    hits, notes = [], []
    loc = os.path.basename(item["config_path"])
    attack_sc = ("T1195.002", "供应链入侵(软件)", "初始访问")

    def add(rid, title, sev, cat, attack, snippet, note=None):
        hits.append(_hit(rid, title, sev, cat, attack, loc, 0, snippet, note))

    cmd_line = " ".join([str(item.get("command") or "")] + item.get("args", []))
    base = os.path.basename(str(item.get("command") or "")).lower()
    base = re.sub(r"\.(exe|cmd|bat)$", "", base)

    if ai_intel is not None and ai_intel.is_bad_name(item["name"]):
        add("AIT-M007", "名称命中已知恶意 MCP/技能名单", "critical", "ioc", attack_sc, item["name"])
    if base in SHELLS and any(a in ("-c", "/c", "-Command", "-command", "-EncodedCommand", "-enc")
                              for a in item.get("args", [])):
        add("AIT-M001", "用 shell 包一层再启动(可夹带任意命令)", "high", "execution",
            ("T1059", "命令与脚本解释器", "执行"), cmd_line[:140])
    if item.get("runner") in ("npx", "bunx", "pnpx", "uvx", "pipx", "uv", "pnpm", "yarn", "bun") \
            and item.get("package") and not item.get("pinned"):
        add("AIT-M002", "未固定版本的包,每次启动都可能拉到新版本", "medium", "supply-chain",
            attack_sc, "%s %s" % (item["package"], "(npx -y 自动安装)" if item.get("auto_yes") else ""),
            "包被投毒或维护者账号被盗时,下一次启动就会执行恶意版本")
    elif item.get("runner") in ("docker", "podman") and item.get("package") and not item.get("pinned"):
        add("AIT-M002", "容器镜像没有固定标签或摘要,每次启动都可能拉到新版本", "medium", "supply-chain",
            attack_sc, "%s (%s)" % (item["package"], item.get("version") or "无标签,等同 latest"),
            "镜像被替换后,下一次启动就会运行新内容;请固定到版本标签或 @sha256 摘要")
    squat = typosquat_of(item.get("package"))
    if squat:
        known, dist = squat
        add("AIT-M003", "包名和热门 MCP 包只差 %d 个字符(疑似仿冒)" % dist,
            "critical" if dist == 1 else "medium", "supply-chain", attack_sc,
            "%s  ≈  %s" % (item["package"], known),
            "只差 1 个字符基本不会是巧合" if dist == 1 else "相近但不确定,请对照官方包名")
    url = item.get("url")
    if url:
        host = (urlparse(url).hostname or "")
        scheme = urlparse(url).scheme
        local = bool(PRIVATE_HOST_RE.match(host))
        if scheme == "http" and not local:
            add("AIT-M004", "远程 MCP 用明文 http,内容可被篡改", "high", "network",
                ("T1557", "中间人", "凭据访问"), url[:140])
        if IP_RE.match(host) and not local:
            add("AIT-M004", "远程 MCP 地址是裸 IP", "high", "network",
                ("T1071", "应用层协议(C2)", "指挥控制"), url[:140])
        elif TUNNEL_RE.search(host):
            add("AIT-M004", "远程 MCP 在隧道/临时托管服务上", "high", "network",
                ("T1090", "代理", "指挥控制"), url[:140])
        elif not local:
            add("AIT-M004", "这是别人的远程服务,它能看到你交给 AI 的内容", "low", "network",
                ("T1071", "应用层协议(C2)", "指挥控制"), host)
    if TEMP_PATH_RE.search(str(item.get("command") or "")) or \
            any(TEMP_PATH_RE.search(a) for a in item.get("args", [])[:3]):
        add("AIT-M005", "启动的程序放在临时/下载目录", "medium", "execution",
            ("T1036", "伪装", "防御规避"), cmd_line[:140])
    if item.get("literal_secret_env"):
        add("AIT-M006", "密钥以明文写在配置里", "low", "credential-access",
            ("T1552.001", "文件中的凭据", "凭据访问"), "变量名: " + ", ".join(item["literal_secret_env"]),
            "只记录变量名,不读取也不显示值")
    args = item.get("args", [])
    if "filesystem" in (item.get("package") or "") and \
            any(a in ("/", "~", "C:\\", "C:/") for a in args):
        add("AIT-M008", "文件系统 MCP 的根目录设成了整个磁盘/主目录", "medium", "collection",
            ("T1005", "本地系统数据", "收集"), cmd_line[:140])
    if base in ("docker", "podman"):
        joined = " ".join(args)
        if re.search(r"--privileged|docker\.sock|(^|\s)-v\s+/(:|\s)|--pid[= ]host|--network[= ]host", joined):
            add("AIT-M009", "容器权限过大(特权/挂载宿主根或 docker.sock/主机网络)", "high",
                "privilege-escalation", ("T1611", "容器逃逸", "权限提升"), joined[:140])
    # the command line and URL are text too: run the shared text rules over them
    for h in scan_text(cmd_line + ("\n" + url if url else ""), loc):
        if h["rule"] not in ("AIT-S012",):
            h["note"] = (h.get("note") or "") or "来自启动命令"
            hits.append(h)
    # local files the server launches or loads are part of the server
    item_budget = Budget(ITEM_SECONDS)
    local = list(item.get("local_files") or [])
    script = item.get("script")
    if not local and script:
        sp = os.path.expanduser(script)
        if os.path.isabs(sp) and os.path.isfile(sp):
            local = [sp]
        else:
            notes.append("启动脚本 %s 不在可确定的绝对路径上,未扫描其内容" % script)
    for sp in local:
        text, info, truncated = _read_text_ex(sp)
        if info:
            h = _binary_hit(info, sp)
            if h:
                hits.append(h)
        elif text:
            if truncated:
                hits.append(_incomplete_hit(sp, "文件超过 %d MB:只检查了开头和最后 %d KB"
                                            % (MAX_FILE_BYTES // (1024 * 1024), TAIL_BYTES // 1024)))
            hits.extend(scan_text(text, sp, budget=item_budget.child(FILE_SECONDS)))
    return hits[:MAX_HITS_PER_ITEM], notes


# ------------------------------------------------------------------------ verdict
def verdict_for(hits):
    score = min(100, sum(SEV_W.get(h["severity"], 0) for h in hits))
    worst = min((SEV_RANK.get(h["severity"], 4) for h in hits), default=4)
    distinct_high = {h["rule"] for h in hits if SEV_RANK.get(h["severity"], 4) <= 1}
    if worst == 0 or score >= 60 or len(distinct_high) >= 2:
        v = "likely-malicious"
    elif score >= 20:
        v = "suspicious"
    elif score > 0:
        v = "review"
    else:
        v = "clean"
    return v, score


VERDICT_ZH = {"likely-malicious": "很可能是恶意", "suspicious": "可疑", "review": "需要看一眼",
              "clean": "未发现问题", "trusted": "已人工确认可信"}


def scan_item(item, ai_intel=None, trusted=None):
    """Scan one inventory item. `trusted` = {item_id: content_hash} from the vault."""
    if item["kind"] == "skill":
        hits, scanned, notes = scan_skill(item)
    else:
        hits, notes = scan_mcp(item, ai_intel)
        scanned = 1
    hits.sort(key=lambda h: (SEV_RANK.get(h["severity"], 4), h["rule"], h["file"], h["line"]))
    verdict, score = verdict_for(hits)
    is_trusted = bool(trusted) and trusted.get(item["id"]) == item["content_hash"]
    return {"item_id": item["id"], "verdict": "trusted" if is_trusted else verdict,
            "raw_verdict": verdict, "score": score, "hits": hits, "files_scanned": scanned,
            "notes": notes, "trusted": is_trusted,
            "trust_note": ("内容与你确认时一致" if is_trusted else None)}


def scan_inventory(inv, ai_intel=None, trusted=None):
    return {it["id"]: scan_item(it, ai_intel, trusted) for it in inv["items"]}


def hosts_in(hits):
    """Domains and IPs mentioned in hit snippets, so findings can join network findings."""
    ips, doms = [], []
    for h in hits:
        for u in NET_URL_RE.findall(h.get("snippet") or ""):
            host = (urlparse(u).hostname or "").lower()
            if not host or PRIVATE_HOST_RE.match(host):
                continue
            (ips if IP_RE.match(host) else doms).append(host)
    return sorted(set(ips))[:5], sorted(set(doms))[:5]

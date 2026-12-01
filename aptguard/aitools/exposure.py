# -*- coding: utf-8 -*-
"""What to do AFTER quarantining: stop it running, find what it could reach, rotate secrets.

This module only produces instructions. It never rotates, revokes or deletes anything,
because those need the owner's accounts and judgement. It also never reads secret values:
it works from env VARIABLE NAMES and from which credential files the scan saw referenced.
"""
import re
import time

# (regex on a variable name or a scan snippet) -> (what, how)
SECRET_GUIDES = [
    (r"(?i)^(AWS_|aws_)|\.aws\b", "AWS 访问密钥",
     ["aws iam list-access-keys --user-name <你的用户名>",
      "aws iam update-access-key --user-name <你的用户名> --access-key-id <旧KeyId> --status Inactive",
      "aws iam create-access-key --user-name <你的用户名>   # 新密钥只放在新位置",
      "到 CloudTrail 查这把旧密钥最近的调用(时间、IP、API)"]),
    (r"(?i)(GITHUB|GH_)[A-Z_]*TOKEN|\.config[/\\]gh\b|git-credentials",
     "GitHub 令牌", ["打开 https://github.com/settings/tokens 吊销该令牌,重新生成最小权限的新令牌",
                     "打开 https://github.com/settings/security-log 查看最近的令牌使用记录",
                     "gh auth status   # 确认本机当前登录的是哪一个"]),
    (r"(?i)NPM_TOKEN|\.npmrc", "npm 令牌",
     ["npm token list", "npm token revoke <token-id>", "检查最近是否有你没发过的包版本: npm view <你的包名> time"]),
    (r"(?i)PYPI|\.pypirc", "PyPI 令牌", ["到 https://pypi.org/manage/account/token/ 吊销并重建",
                                         "检查你名下项目最近有没有你没发过的版本"]),
    (r"(?i)OPENAI|ANTHROPIC|GEMINI|GOOGLE_API|MISTRAL|DEEPSEEK|OPENROUTER|COHERE",
     "AI 服务 API Key", ["到对应服务的控制台吊销该 Key,重新生成,并看用量页有没有异常调用",
                         "给新 Key 设置额度上限"]),
    (r"(?i)SLACK|DISCORD|TELEGRAM", "聊天机器人令牌", ["到对应平台后台重置令牌", "检查机器人最近的消息/安装记录"]),
    (r"(?i)\.ssh\b|SSH_|PRIVATE_KEY", "SSH 私钥",
     ["ls -l ~/.ssh   # 看哪些私钥可能被读过",
      "ssh-keygen -t ed25519 -C <备注>   # 生成新密钥",
      "到 GitHub/GitLab/服务器上删除旧公钥并换成新公钥(authorized_keys)",
      "给私钥加口令: ssh-keygen -p -f ~/.ssh/<旧私钥>"]),
    (r"(?i)\.kube\b|KUBECONFIG", "Kubernetes 凭据", ["kubectl config view --minify   # 看当前上下文",
                                                    "向集群管理员申请吊销并重发凭据"]),
    (r"(?i)\.docker\b|DOCKER", "Docker 仓库凭据", ["docker logout <仓库>", "到仓库网站重置访问令牌"]),
    (r"(?i)Cookies|Login Data|find-(generic|internet)-password",
     "浏览器登录态/钥匙串", ["在重要网站上退出所有设备并改密码", "开启二步验证", "检查钥匙串里最近被访问的条目"]),
    (r"(?i)(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|CREDENTIAL)", "其他令牌/密钥",
     ["把它当作已经泄露:到发放它的系统里吊销并重建", "查看该系统的审计日志里最近的访问"]),
]


def _guides_for(text):
    """EVERY credential kind a piece of text touches (one line can mention several).
    The catch-all 'other tokens' entry only applies when nothing specific matched."""
    found = [(what, how) for rx, what, how in SECRET_GUIDES[:-1] if re.search(rx, text)]
    if not found and re.search(SECRET_GUIDES[-1][0], text):
        found.append((SECRET_GUIDES[-1][1], SECRET_GUIDES[-1][2]))
    return found


def _guide_for(text):
    g = _guides_for(text)
    return g[0] if g else None


def session_usage(item, ai_sessions):
    """How often did an AI tool actually call this server/skill (from scanned session logs)?"""
    name = (item["name"] or "").lower()
    if not name or not ai_sessions or not ai_sessions.get("available"):
        return None
    calls, last, tools = 0, 0.0, {}
    for ev in ai_sessions.get("events", []):
        tn = (ev.get("tool_name") or "").lower()
        if tn and name in tn:
            calls += 1
            tools[tn] = tools.get(tn, 0) + 1
            last = max(last, ev.get("ts") or 0)
    return {"calls": calls, "last": last or None,
            "top_tools": sorted(tools.items(), key=lambda kv: -kv[1])[:5]}


def checklist(item, scan, ai_sessions=None, quarantined=False):
    """Ordered steps. Each: {title, why, commands, manual}. `manual` = a person must do it."""
    steps = []

    def add(title, why, commands=None, manual=True):
        steps.append({"title": title, "why": why, "commands": commands or [], "manual": manual})

    name = item["name"]
    if not quarantined:
        add("先预览,再隔离", "隔离是可以还原的;先看预览确认动的是对的东西",
            ["python -m aptguard.aitools quarantine %s          # 只预览" % item["id"][:12],
             "python -m aptguard.aitools quarantine %s --apply  # 真正执行" % item["id"][:12]],
            manual=False)
    add("关闭正在运行的 AI 工具,再重新打开",
        "隔离只改配置/文件,已经在运行的 MCP 进程不会因此退出;AI 工具运行时也可能改写自己的配置",
        ["ps aux | grep -i '%s' | grep -v grep      # macOS / Linux" % name,
         "Get-CimInstance Win32_Process | Where-Object CommandLine -like '*%s*'   # Windows" % name])
    use = session_usage(item, ai_sessions)
    if use and use["calls"]:
        add("它被调用过 %d 次,先看它做了什么" % use["calls"],
            "AI 会话记录里有这个名字的工具调用。看调用参数,判断它读过/发过什么",
            ["python main.py   # 打开界面,到「AI 会话」标签页查看相关调用"] +
            ["调用最多的工具: %s (%d 次)" % kv for kv in use["top_tools"]], manual=False)
    seen = set()
    sources = list(item.get("env_keys") or []) + \
        [(h.get("snippet") or "") for h in (scan or {}).get("hits", [])
         if h.get("category") in ("credential-access", "exfiltration")]
    for src in sources:
        for what, how in _guides_for(src):
            if what in seen:
                continue
            seen.add(what)
            add("把「%s」当作已泄露并更换" % what,
                "它被配置传给了这个扩展(或它的文件里读过)。工具不会替你换,换之前先别让新旧密钥共存",
                how)
    if not seen and (item.get("env_keys") or [h for h in (scan or {}).get("hits", [])
                                              if h.get("category") == "credential-access"]):
        add("检查它能碰到的密钥", "它读取过密钥类内容,但没能判断是哪一种", ["env | grep -i -E 'key|token|secret'"])
    from . import scan as _scan
    ips, doms = _scan.hosts_in((scan or {}).get("hits", []))
    if ips or doms:
        add("检查对外连接", "它引用了下面这些外部地址;确认本机是否真的连过它们",
            ["# 在 APTGuard 的会话/DNS 页按这些地址过滤,或用系统工具查"] +
            ["地址: %s" % a for a in ips + doms], manual=False)
    add("到安全/运维同事那里报告", "如果这台机器有公司凭据,公司侧也要查日志、吊销权限",
        ["附上: 隔离记录(保险库 manifest)、扫描命中、被调用记录"])
    add("确认没有残留", "恶意技能常常顺手写自启动/定时任务",
        ["crontab -l", "ls ~/Library/LaunchAgents", "tail -n 5 ~/.zshrc ~/.bashrc", "schtasks /query   # Windows"])
    return {"item": name, "generated": time.time(), "steps": steps,
            "note": "本工具只给步骤,不会替你吊销或更换任何凭据。"}


def render_text(cl):
    out = ["处置清单: %s" % cl["item"], "=" * 30]
    for i, s in enumerate(cl["steps"], 1):
        out.append("%d. %s%s" % (i, s["title"], "" if s["manual"] else "  (可由工具辅助)"))
        out.append("   原因: %s" % s["why"])
        for c in s["commands"]:
            out.append("     %s" % c)
    out.append(cl["note"])
    return "\n".join(out)

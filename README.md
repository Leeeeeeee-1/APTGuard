# APTGuard

[简体中文](./README.md) | [English](./README.en.md)

**AI 工具供应链的检测与处置**,外加本地优先的终端 APT 检测与可视化。

黑客越来越多地通过**技能(skills)、MCP 服务、开源工具**向开发者投毒:这些东西被 AI 工具加载后,以开发者自己的权限运行。APTGuard 帮你**发现是哪一个、判断多严重,并安全、可还原地处置掉它**。重点是处置:研发机上不能随便删、不能重装、不能一刀切吊销凭据,所以所有处置都是**先预览、可还原、范围收窄**。

```bash
python main.py --demo                              # 用合成的假主目录演示全流程,不碰你的真实目录
python -m aptguard.aitools scan                    # 扫描本机已装的技能和 MCP 服务(只读)
python -m aptguard.aitools quarantine <id>         # 预览隔离(什么都不改)
python -m aptguard.aitools quarantine <id> --apply # 真正隔离(可还原)
python -m aptguard.aitools stop <id>               # 预览:它的 MCP 进程是否还在运行(只看,不动)
python -m aptguard.aitools stop <id> --apply       # 结束那些进程(温和;无响应才需要 --force)
python -m aptguard.aitools restore all --apply     # 原样还原
```

详见 [`docs/PLAN_AI_TOOL_IR.md`](docs/PLAN_AI_TOOL_IR.md)(定位、已做、没做、没验证的)。

单个 Python 进程 + 本地 Web 界面。默认不联网、不上传任何主机数据。抓包、解析、规则匹配、攻击链关联、处置执行与报告生成全部在本地完成。

---

## 0. AI 工具:清点、扫描、隔离与还原

| 做什么 | 怎么做 |
|---|---|
| **清点** | 找出 Claude Code / Claude Desktop / Cursor / Windsurf / Gemini / Kiro / VS Code / Codex / Cline / Roo Code / Zed / Continue 的 MCP 服务(JSON 与 TOML),以及各工具的技能目录。MCP 的环境变量**只记名字,不存值**。 |
| **扫描** | 只读文件,**不运行任何东西**。技能文件、MCP 配置、MCP 启动的本地脚本都按规则查:下载即执行、读凭据、外传文件、反向 shell、藏在 HTML 注释里的指令、不可见字符、仿冒包名、未固定版本、明文 http / 裸 IP 的远程服务、技能里的二进制…每个命中带文件、行号、片段。 |
| **隔离** | 技能整体移进保险库并去掉可执行权限;MCP 条目从配置里摘掉,原文存进保险库。**不删除**。 |
| **还原** | 核对 SHA-256 后原样放回;配置**逐字节一致**。原位置已有东西就拒绝,绝不覆盖。 |
| **结束进程** | 隔离只改配置和文件,已经在运行的 MCP 服务还在内存里。`stop` 按从该条目导出的特征(包名/脚本路径)精确找出它的进程并**先预览**。`server-githb` 不会连累真正的 `server-github`;不碰本工具、AI 工具本身、其他用户的进程。 |
| **处置清单** | 按它碰过的凭据(AWS / SSH / GitHub / npm / AI 服务 Key…)列出该换什么、命令是什么。**工具不会替你更换任何凭据。** |
| **信任** | 确认可信后,只对**当前这份内容**有效;内容一变就重新报警(防"先好后坏")。 |

安全边界:只能处理清点里找到的项目,**没有任何接口接受调用方传入的路径**;所有动作默认是预览,必须明确要求才执行;执行走带确认框、CSRF 保护和审计日志的同一条路径。网页里的入口是「AI 工具」标签页。

保险库默认在 `~/.aptguard/vault`,里面有被摘掉的配置条目原文(可能含密钥,目录权限 0700,未加密)。

### `.kiro/` 目录

给 Kiro 用的项目配置,都是真实在用的内容:

| 路径 | 内容 |
|---|---|
| `.kiro/steering/` | 项目定位、处置安全规则、测试纪律 |
| `.kiro/specs/ai-tool-ir/` | 需求、设计、任务(未完成项如实标出) |
| `.kiro/hooks/unit-tests-on-save.json` | 保存 `.py` 文件时跑单元测试 |

---

## 1. 它能做什么

- 实时抓包或离线导入 pcap，聚合双向会话。
- DNS 请求/响应分析(查询与响应分开计数)。
- 主机取证:进程、注册表启动项、服务、计划任务、WMI、IFEO、hosts、安全事件日志等。各项的读法和限制见 `LIMITATIONS.md`「主机取证采集的边界」。
- 网络与系统威胁检测,每条告警可解释(命中什么规则、依据、实体、建议)。
- MITRE ATT&CK 映射 + 多阶段攻击链关联。
- 浏览器可视化:拓扑、时间线、协议、端口、严重度、ATT&CK 热力图、攻击链。
- 可审计的一键处置(人工确认,证据链优先)。
- 单文件 HTML + JSON 应急报告。

它是终端侧轻量工具,**不是** SIEM / SOC / XDR,也不替代专业分析平台。"境外 IP""常见端口""固定周期"只是风险信号,不等于恶意。

---

## 2. 环境要求

- Python 3.8+(Windows 7 用 3.8)。
- 依赖:`pip install -r requirements.txt`(含 `psutil`,用来找到并结束被隔离 MCP 服务的进程)。
- 配置文件存在但读不出来时,程序拒绝启动(不会悄悄退回默认值)。类型错的单项会退回默认并提示。相对路径的输出目录放在配置文件所在目录;没有配置时放程序目录,所以以管理员身份从快捷方式启动也不会写进 System32。
- 实时抓包没能启动时(没装 Npcap、不是管理员),页面会提示原因。
- 实时抓包需要 [Npcap](https://npcap.com/)(Windows)和管理员权限。
- 主机取证与处置需要管理员,顽固项需要 SYSTEM。
- macOS / Linux 仅支持 pcap 分析,不支持 Windows 采集与处置(可作开发测试平台)。

---

## 3. 快速开始

```bat
pip install -r requirements.txt
copy config.example.json config.json
copy iocs.example.json iocs.json

python main.py --demo          :: 合成数据演示,不抓包、不执行真实处置
python main.py                 :: 实时抓包 + 浏览器界面 (127.0.0.1:5000)
python main.py --pcap cap.pcap :: 离线分析
run.bat                        :: Windows 一键启动
incident.bat                   :: 应急一键模式(离线,生成报告后退出)
```

浏览器打开 `http://127.0.0.1:5000/`。

### 命令行参数

| 参数 | 说明 |
|---|---|
| `--demo` | 合成多阶段攻击数据集,隔离真实配置与 IOC |
| `--pcap FILE` | 导入 pcap/pcapng |
| `--incident` / `--rapid` | 快采 + 定时抓包 + 本地分析 + 报告 + 退出,强制离线 |
| `--collect-only` | 仅主机取证,不抓包 |
| `--no-capture` | 起界面但不抓包 |
| `--duration N` | 抓包 N 秒后停止 |
| `--iface` / `--bpf` | 指定网卡 / BPF 过滤器 |
| `--host` / `--port` | 监听地址(默认 127.0.0.1:5000) |
| `--no-browser` | 不自动打开浏览器 |
| `--add-ioc type=value` | 添加 IOC(ip/domain/process/hash) |
| `--import-intel FILE` | 导入情报 feed(plain/urlhaus/otx/misp/stix) |
| `--cleanup` | 清除 APTGuard 创建的防火墙规则与临时文件 |
| `--no-ai` | 跳过 AI 工具会话扫描 |
| `--refresh-ai-intel` | 下载开放的 ATR AI 威胁规则库(需显式触发,应急模式禁止) |

---

## 4. 打包单文件 EXE

```bat
build.bat            :: 先跑打包前检查,全过才用 PyInstaller 生成 dist\APTGuard.exe
build.bat skipui     :: 没有浏览器时才用:跳过界面测试(结果会明确标成"未被检查")
```

**打包前检查**(`python scripts/prebuild_check.py`,任何一项不过都不会出 EXE):必需文件齐全、示例配置是合法 JSON、全部源码能编译、ECharts 已内置且哈希与固定版本一致(否则离线 EXE 的图表会去连 CDN)、默认单元测试、真实浏览器界面测试。**严格模式下界面测试被"跳过"也算失败**,因为没找到浏览器就放行,等于什么都没检查。ECharts 缺失时运行 `python scripts/fetch_echarts.py` 取回固定版本(Apache-2.0,SHA-256 校验)。

可选 `installer.iss`(Inno Setup)生成安装包。首次启动需解压,略慢;请在 Windows 实机验证。

---

## 5. 安全设计

- 默认仅监听回环地址;非回环绑定必须配置 `server.access_token`,没配置时程序拒绝启动。浏览器第一次访问用 `/?token=<令牌>`,之后用 Cookie。
- 校验 Host / Origin,防 DNS rebinding。
- 所有写接口需要 CSRF token。
- 外部命令一律用参数数组,禁止 `shell=True`;进入 PowerShell 的值做白名单。
- 内置账户(Administrator/Guest/krbtgt 等)按名保护,拒绝删除当前登录账户。
- IFEO / 注册表路径拒绝 `..` 穿越,文件路径拒绝命令展开字符。
- SYSTEM 提权仅白名单动作,用手动启动的临时服务执行,按真实退出码判成功,服务停止不等于成功,无论成败都清理。
- 处置默认需 `confirm=true`;成功 / 失败 / 降级 / 提权全部写审计日志(原子写入、限条数)。
- 在线情报查询默认关闭;私网 / 回环 / 保留地址 / 内网域名不外发;应急模式强制拒绝所有外发查询。
- 演示模式 IOC 不写入真实配置。

详见 `LIMITATIONS.md`。

---

## 6. 攻击链关联边界

告警按共享实体聚成攻击链:IP、域名、**非通用进程名**、PID。进程名让"注入源 ↔ 受害进程"及该进程的网络活动跨数据源连成一条链(如 `updater.exe` 的 C2 回连、注入 `notepad.exe`、转储 LSASS 会通过 `proc:updater.exe` 聚到一起)。

边界与可调项:

- **通用进程名不按名字连链**,否则 `cmd.exe`、`svchost.exe`、`powershell.exe`、`rundll32.exe`、`notepad.exe` 这类到处都有的名字会把不相关活动并到一起。它们仍按**精确 PID** 连。名单在 `config.json` 的 `analysis.correlation_generic_procs`,可增删;设为空列表则恢复"按任意名字连"的旧行为。
- 受害进程即便是通用名,只要另一条告警带它的 PID(如 Sysmon 事件 8 的 `TargetProcessId`),仍能靠 `pid:` 连回链里。
- 注入源若**伪装成通用名**(如假 `svchost.exe`),按名的跨工具关联会失效,只能靠 PID 或父子关系连。
- **PID 在进程重启后会被复用**,可能误连;10 分钟时间窗拆分可降低但不能完全消除。
- 只有达到**两个及以上 ATT&CK 阶段**的簇才输出为攻击链。
- 聚类只在本次快照内进行,不做跨会话、跨主机的长期关联。

完整限制见 `LIMITATIONS.md`。

---

## 7. AI 会话风险检测

APTGuard 读取本机常见 AI 编码工具的会话记录与 MCP 配置,检测其中的风险操作(如 AI 执行破坏性命令、读取凭据、下载后直接执行、反向 shell、外传数据、工具输出里的提示注入/投毒、调用已知恶意技能)。

- **数据源(只读、本地)**:Codex CLI(`~/.codex/sessions`)、Claude Code(`~/.claude/projects`)、Gemini CLI(`~/.gemini`)、Cursor(`state.vscdb`),以及各工具的 MCP 配置文件。全部本地处理,**不上传**。读取有上限(文件数 / 事件数 / 单文件字节),按最近优先。
- **规则情报**:内置一组精简规则(开箱即用、离线);可加载开放的 [Agent Threat Rules (ATR)](https://github.com/Agent-Threat-Rule/agent-threat-rules) 语料(MIT,YAML 格式,`field/regex` 条件,映射 MITRE ATT&CK 与 ATLAS)。
- **离线优先**:联网刷新 ATR 默认关闭,`--refresh-ai-intel` 显式触发;应急模式强制禁止。平时用内置规则 + 本地已下载的语料。
- 用法:

```bat
python main.py                      :: 默认即扫描本机 AI 会话
python main.py --no-ai              :: 关闭 AI 扫描
python main.py --refresh-ai-intel   :: 下载 ATR 规则到 ai_rules/(需联网)
```

配置见 `config.json` 的 `ai` 段(`scan_sessions` / `atr_rules_dir` / `online_refresh` / `bad_names` / 各项上限)。

### AI 风险进入攻击链与时间线

- **时间**:采集器读取各工具日志里的时间戳(Codex/Claude 的 `timestamp`、Gemini 消息时间、Cursor `createdAt`),AI 告警按事件真实发生时间落点;Sysmon 告警同理。
- **如何并入攻击链**:AI 告警记录它访问的 **IP / 域名**(从命令与工具输出中提取)和所在**会话**。与网络告警共享同一 IP/域名即并入同一条链;同一会话在 10 分钟时间窗内的多个风险步骤聚成一条纯 AI 链。**不按工具名(如 `bash`)聚类**,避免误并。
- **时间线**:Web 概览页「攻击链时间线」可选择任一攻击链,纵轴为 ATT&CK 阶段(含「初始访问」),横轴为时间;**菱形 = AI 会话风险,圆点 = 其他来源**,颜色表示严重度。HTML 报告内嵌同样的 SVG 时间线(单文件、无外部依赖)并附带编号对照表。
- **空心虚线点** = 该告警自身没有时间戳(如 MCP 配置项、多数主机取证项),按所在攻击链最早时间推定位置,不当作真实时间。整条链都没有时间戳时只计数、不绘图。

> 边界:会话记录含敏感信息,APTGuard 仅在本地匹配并只在告警里保留截断后的命中片段;检出的是**风险信号**,不等于恶意,需人工研判。各工具日志格式会变,解析为尽力而为。

---

## 8. 测试

```bash
python -W error::ResourceWarning -m unittest discover -s tests   # 全部单元测试(688 个)
APTGUARD_UI_NO_SANDBOX=1 python scripts/prebuild_check.py       # 打包前检查,含 68 个真实浏览器测试
```

### Windows 实机验证页

控制台右上角的“Windows 验证清单”(`/wincheck.html`)列出 34 项要在 Windows 上做的检查。每项可标通过、失败、跳过,可写备注,可导出 Markdown。结果只存在浏览器里,不上传。题目来自 `WINDOWS_TEST.md`,两边一致由测试保证。

当前状态见 `docs/REVIEW_STATUS.md`。

### 真实浏览器交互测试(可选)

`tests/ui/test_timeline_ui.py` 用无头 Chrome/Edge/Chromium(经 DevTools 协议)对攻击链时间线做真实的鼠标悬停、滚轮缩放、拖拽平移,并检查自动刷新不会重置缩放。浏览器用一次性临时用户目录,不碰你自己的浏览器资料;页面只访问本机 `127.0.0.1` 的演示服务。

```bash
pip install -r requirements-dev.txt
python -m unittest tests.ui.test_timeline_ui tests.ui.test_tabs_ui -v
```

| 文件 | 覆盖 |
|---|---|
| `tests/ui/test_timeline_ui.py` | 攻击链时间线:悬停提示、滚轮缩放、拖拽平移、自动刷新不重置缩放、无时间戳的链 |
| `tests/ui/test_tabs_ui.py` | 顶部状态栏、概览卡片与 6 张图、8 个标签页切换、告警列表与处置按钮(确认框、成功/降级/失败提示)、拓扑图尺寸、DNS 表、会话分页、系统取证、AI 会话、处置日志、生成报告、pcap 上传 |

**界面测试永远不会真的执行处置。** 它们给服务端装了一个只记录、不执行的假执行器,所以在 Windows 上点"封禁 IP"也不会改防火墙。报告和上传文件写进临时目录,不会弄脏仓库。各处的恶意内容(DNS 名、进程名、审计日志里的 HTML)各用一个独立的标志,漏转义时只会让对应的那一个测试失败。

找不到浏览器、`websockets` 或 ECharts 时,这些测试会**跳过并说明原因**,不影响上面的默认测试。可用环境变量:`APTGUARD_CHROME`(浏览器路径)、`APTGUARD_UI_NO_SANDBOX=1`(浏览器沙箱起不来时,如嵌套沙箱/部分 CI)、`APTGUARD_ECHARTS`(`echarts.min.js` 路径,`aptguard/web` 里没有时用)、`APTGUARD_UI_SHOTS`(截图输出目录)、`APTGUARD_UI_SLOW=1`(再跑等真实 15 秒定时器的慢测试)。完整说明见该文件开头的注释。

覆盖:参数校验与脚本注入、IFEO 路径穿越、内置账户、REG_MULTI_SZ、DNS 请求/响应分离、
DNS 心跳/DGA、SYN 扫描、外传方向、演示 IOC 隔离、过期 IOC 保留、情报隐私、CSRF、
SYSTEM 白名单完整性、GeoIP 性能与 IPv6、报告脚本编码、内存扫描 PE 头判定、Sysmon XML 解析、
进程注入告警入链、通用进程名聚类白名单等。

---

## 9. 目录结构

```
APTGuard/
├── main.py              入口与命令行
├── aptguard/            核心包
│   ├── config.py util.py flows.py dns.py capture.py geoip.py
│   ├── intel.py ai_intel.py threat.py correlation.py analyzer.py
│   ├── execute.py elevate.py audit.py report.py explain.py lineage.py
│   ├── server.py demo.py
│   ├── collectors/      主机取证 + AI 会话(只读,平台守卫):
│   │                    system / registry / memscan(内存注入扫描)
│   │                    / sysmon(注入遥测) / ai_sessions(AI 工具会话)
│   └── web/             前端 index.html / app.js / style.css / echarts.min.js(可选)
├── tests/               单元测试
├── config.example.json iocs.example.json requirements.txt
├── run.bat incident.bat clean.bat build.bat APTGuard.spec installer.iss
└── README.md LIMITATIONS.md WINDOWS_TEST.md
```

### 离线 ECharts

前端优先加载本地 `aptguard/web/echarts.min.js`;没有该文件时回退到 CDN。真正离线部署时,
请把 ECharts 5 的 `echarts.min.js` 放到 `aptguard/web/` 目录下。表格与告警不依赖 ECharts,始终可用。

---

## 10. 许可证

MIT,见 `LICENSE`。

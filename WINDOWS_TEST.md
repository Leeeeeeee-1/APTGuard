# Windows 实机测试记录(模板)

在真实 Windows 主机上验证后填写。开发环境为 macOS / Linux 时,只能验证 pcap 分析、
规则逻辑与安全约束(见 `tests/`),Windows 采集与处置必须在实机确认。

| 项目 | 平台 | 结果 | 备注 |
|---|---|---|---|
| 源码运行 `python main.py --demo` | Win10 | 待填 | |
| 实时抓包(需 Npcap + 管理员) | Win10 | 待填 | 网卡、BPF |
| 离线 `--pcap` 导入 | Win10 | 待填 | |
| 主机取证(进程/注册表/服务/任务/事件) | Win10 | 待填 | |
| 报告 HTML/JSON 生成 | Win10 | 待填 | |
| 处置:封禁 IP(netsh) | Win10 | 待填 | 确认 + 审计 |
| 处置:结束进程树 | Win10 | 待填 | |
| 处置:删除注册表值 + 降级置空 | Win10 | 待填 | |
| SYSTEM 提权(临时服务) | Win10 | 待填 | 退出码判定 |
| 单文件 EXE(PyInstaller) | Win10 | 待填 | 首启解压耗时 |
| Windows 7 + PowerShell 2.0 兼容 | Win7 | 待填 | Python 3.8 |
| `--cleanup` 清理防火墙规则 | Win10 | 待填 | |
| 内存扫描:耗时、扫描/跳过进程数 | Win10/11 | 待填 | 管理员运行;看 memscan.stats |
| 内存扫描:用测试注入器验证 RWX/PE/远程线程 | Win10 | 待填 | 只在隔离测试机上做 |
| 内存扫描:正常桌面误报数 | Win10/11 | 待填 | 浏览器、Office、IDE 打开时 |
| Sysmon 8/10/25 读取 | Win10 | 待填 | 需先装 Sysmon |
| Sysmon 未安装时的提示 | Win10 | 待填 | 应显示"不可用" |
| 进程列表:没有 wmic 的系统(Win11 新装)走 PowerShell | Win11 | 待填 | `system_error_processes` 应为空 |
| 计划任务:中文/日文 Windows 上任务名和动作不为空 | 中文 Win10/11 | 待填 | 看"可疑计划任务"能否出现 |
| 安全事件统计:管理员 vs 非管理员 | Win10/11 | 待填 | 非管理员应显示"事件日志统计不完整" |
| 事件统计:中文 Windows 上登录失败/RDP 计数非 0 | 中文 Win10/11 | 待填 | 造几次失败登录后核对 |
| 服务:从注册表读出 ServiceDll,可疑判断的误报 | Win10/11 | 待填 | 干净机器上"服务 DLL/路径可疑"应很少 |
| WMI 事件订阅:读取与桌面机上的出厂项 | Win10/11 | 待填 | 只应剩 SCM Event Log Consumer(已排除) |
| WMI:建一个测试订阅后能被列出并被 `remove_wmi` 删除 | 隔离测试机 | 待填 | |
| 自启动项:WOW6432Node\Run 与 Policies\Explorer\Run | Win10 x64 | 待填 | 往里写一个测试值,应出现在告警里 |
| Sysmon:大量事件 10 时事件 8/25 仍被读到 | Win10 | 待填 | `sysmon.truncated` 和 `note` |
| hosts 文件:一行多个主机名 | Win10 | 待填 | |
| DLL 侧加载:从临时目录运行的程序,已加载模块能被列出 | Win10/11 | 待填 | 看进程里的 `loaded_modules`;保护进程跳过 |
| 总评分:一台正常机器(几十个启动项)不应是"严重" | Win10/11 | 待填 | |
| 命令行规则:日常运维脚本(systeminfo、Invoke-WebRequest)的误报 | Win10/11 | 待填 | |
| AppInit_DLLs:写入测试值后出现在告警里,并带 LoadAppInit_DLLs 状态 | 隔离测试机 | 待填 | 测完清空 |
| Active Setup:干净机器上"可疑 StubPath"应很少 | Win10/11 | 待填 | 看 Edge/Chrome/Office 的自带项有没有被误报 |
| 其他用户的 Run 键:另一个已登录用户的启动项出现在告警里 | Win10/11 | 待填 | 快速用户切换后 |
| BootExecute 默认值:各 Windows 版本上都等于 `autocheck autochk *` | Win7/10/11 | 待填 | 否则会误报 |
| Winlogon Userinit 默认值的写法(带/不带逗号) | Win7/10/11 | 待填 | |
| 每个用户的启动文件夹与哈希 | Win10/11 | 待填 | |
| AI 会话:`aitools.home` 指向另一个用户目录 | Win10 | 待填 | 报告只含那个目录的会话 |

## AI 工具与新增功能(Windows 清单)

做法:在**隔离测试机**上做。每项做完在“结果”列填 通过/失败/备注。

| # | 项目 | 做法 | 预期 | 结果 |
|---|---|---|---|---|
| 1 | 源码启动 | `python main.py --demo` | 页面打开,有告警 | |
| 2 | 打包 EXE 启动 | 运行 `dist\APTGuard.exe`;跑 `python scripts\smoke_frozen.py dist\APTGuard.exe` | 输出 `smoke test passed` | |
| 3 | 清单发现 | 放一个测试 skill 到 `%USERPROFILE%\.claude\skills\x` | “AI 工具”页能看到 | |
| 4 | 隔离 skill | 页面点“隔离” | 原目录消失,保险库里有,哈希对 | |
| 5 | 还原 skill | 点“还原” | 目录回来,内容逐字节相同 | |
| 6 | 隔离 MCP | 在 `.claude.json` 加一个测试 MCP,点隔离 | 配置里条目消失,文件其余不变 | |
| 7 | 还原 MCP | 点还原 | 配置与隔离前逐字节相同 | |
| 8 | 结束 MCP 进程 | 启动测试 MCP(node),点结束 | 进程树都消失 | |
| 9 | 含中文路径 | 用户名或目录带中文、空格 | 步骤 3 到 8 仍正常 | |
| 10 | 被占用的文件 | skill 里某文件被另一进程打开,点隔离 | 给出清楚错误,不留半成品 | |
| 11 | 长路径 | 目录深度超过 260 字符 | 能隔离和还原,或给明确错误 | |
| 12 | 符号链接/联接点 | 用 `mklink /J` 建一个指向别处的 skill | 不跟出目录;保险库里不多复制 | |
| 13 | 清空保险库 | 点 purge | 备份与密钥文本被删,环境变量名保留 | |
| 14 | SYSTEM 回退 | 用普通管理员处置一个只有 SYSTEM 能删的计划任务 | 先失败,再带 `elevated: true` 成功 | |
| 15 | SYSTEM 回退被关 | 配置 `allow_system_elevation=false` 重试 | 不提权,返回拒绝访问 | |
| 16 | 提权后清理 | 提权后查 `schtasks` 与服务列表 | 没有残留的临时任务/服务 | |
| 17 | 非英文系统的拒绝访问 | 中文/日文 Windows 重做 14 | 仍能识别“拒绝访问”并回退 | |
| 18 | netstat UDP 归属 | 开一个 UDP 监听(如 `python -m socket` 脚本),抓包 | 流里有进程名 | |
| 19 | 抓包计数 | 页面“capture”区/`/api/snapshot` | `flows_evicted`、`parse_errors` 合理 | |
| 20 | `--pcap` 不扫 AI | `python main.py --pcap x.pcap` | 没有 AI 工具扫描,没有本机采集 | |
| 21 | `--no-aitools` | 带此开关启动 | “AI 工具”页显示未启用 | |
| 22 | 绑定非本机地址 | `server.host=0.0.0.0` 且无 token | 启动被拒绝并提示 | |
| 23 | 带 token 访问 | 另一台机器打开 `/?token=...` | 种下 cookie,再跳转到 `/` | |
| 24 | 防火墙提示 | 非本机绑定首次启动 | 弹出的 Windows 防火墙提示可理解 | |
| 25 | 报告 | 点“生成报告” | HTML 能离线打开,原始 JSON 视图可切换 | |
| 26 | 杀软干扰 | Defender 开启时运行 EXE | 记下是否被拦或误报 | |
| 27 | 误报率 | 正常开发机(VS Code、Cursor、Claude)跑一次 | 记下误报条数,不应有“严重” | |
| 28 | 从快捷方式“以管理员身份运行”启动 | 工作目录是 System32;config.json 放在 EXE 旁 | 读到 config.json;reports、audit 写在 EXE 旁,System32 里没有新文件 | |
| 29 | 带 BOM 的配置 | 用记事本另存 config.json 为“带 BOM 的 UTF-8” | 正常读取 | |
| 30 | 坏配置 | 删掉 config.json 最后一个 `}` 后启动 | 报“cannot read config”并退出,不进入页面 | |
| 31 | `--cleanup` | 先封禁一个 IP,再在中文系统上运行 `--cleanup` | 规则被找到并删除,数量正确 | |
| 32 | 没装 Npcap 时的实时抓包 | 卸载或不装 Npcap,以管理员运行 | 页面弹出“实时抓包没有启动”和原因,不显示已启动 | |
| 33 | 非管理员的实时抓包 | 普通用户运行(已装 Npcap) | 同上,原因里有权限提示 | |
| 34 | 截断的 pcap | 用 `--pcap` 导入被截掉末尾的文件 | 读到的报文保留,`pcap_truncated` 为真 | |

规则的检出率与误报率**没有**在 Windows 上测过。第 27 项是第一份数据。
Python 3.8 或 Windows 7 的结果另记。

## 已在开发平台(非 Windows)验证

- 604 个单元测试和 59 个界面测试通过(`scripts/prebuild_check.py`)。
- macOS 上打包的冻结应用通过 `scripts/smoke_frozen.py`。

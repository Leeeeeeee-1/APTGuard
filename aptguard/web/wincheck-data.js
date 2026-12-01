/* Generated from WINDOWS_TEST.md by tests (parity is checked). Do not edit by hand. */
window.WINCHECK = [
 {
  "id": 1,
  "title": "源码启动",
  "how": "`python main.py --demo`",
  "expect": "页面打开,有告警",
  "group": "启动与打包"
 },
 {
  "id": 2,
  "title": "打包 EXE 启动",
  "how": "运行 `dist\\APTGuard.exe`;跑 `python scripts\\smoke_frozen.py dist\\APTGuard.exe`",
  "expect": "输出 `smoke test passed`",
  "group": "启动与打包"
 },
 {
  "id": 3,
  "title": "清单发现",
  "how": "放一个测试 skill 到 `%USERPROFILE%\\.claude\\skills\\x`",
  "expect": "“AI 工具”页能看到",
  "group": "AI 工具:发现、隔离、还原"
 },
 {
  "id": 4,
  "title": "隔离 skill",
  "how": "页面点“隔离”",
  "expect": "原目录消失,保险库里有,哈希对",
  "group": "AI 工具:发现、隔离、还原"
 },
 {
  "id": 5,
  "title": "还原 skill",
  "how": "点“还原”",
  "expect": "目录回来,内容逐字节相同",
  "group": "AI 工具:发现、隔离、还原"
 },
 {
  "id": 6,
  "title": "隔离 MCP",
  "how": "在 `.claude.json` 加一个测试 MCP,点隔离",
  "expect": "配置里条目消失,文件其余不变",
  "group": "AI 工具:发现、隔离、还原"
 },
 {
  "id": 7,
  "title": "还原 MCP",
  "how": "点还原",
  "expect": "配置与隔离前逐字节相同",
  "group": "AI 工具:发现、隔离、还原"
 },
 {
  "id": 8,
  "title": "结束 MCP 进程",
  "how": "启动测试 MCP(node),点结束",
  "expect": "进程树都消失",
  "group": "AI 工具:发现、隔离、还原"
 },
 {
  "id": 9,
  "title": "含中文路径",
  "how": "用户名或目录带中文、空格",
  "expect": "步骤 3 到 8 仍正常",
  "group": "AI 工具:发现、隔离、还原"
 },
 {
  "id": 10,
  "title": "被占用的文件",
  "how": "skill 里某文件被另一进程打开,点隔离",
  "expect": "给出清楚错误,不留半成品",
  "group": "AI 工具:发现、隔离、还原"
 },
 {
  "id": 11,
  "title": "长路径",
  "how": "目录深度超过 260 字符",
  "expect": "能隔离和还原,或给明确错误",
  "group": "AI 工具:发现、隔离、还原"
 },
 {
  "id": 12,
  "title": "符号链接/联接点",
  "how": "用 `mklink /J` 建一个指向别处的 skill",
  "expect": "不跟出目录;保险库里不多复制",
  "group": "AI 工具:发现、隔离、还原"
 },
 {
  "id": 13,
  "title": "清空保险库",
  "how": "点 purge",
  "expect": "备份与密钥文本被删,环境变量名保留",
  "group": "AI 工具:发现、隔离、还原"
 },
 {
  "id": 14,
  "title": "SYSTEM 回退",
  "how": "用普通管理员处置一个只有 SYSTEM 能删的计划任务",
  "expect": "先失败,再带 `elevated: true` 成功",
  "group": "SYSTEM 提权回退"
 },
 {
  "id": 15,
  "title": "SYSTEM 回退被关",
  "how": "配置 `allow_system_elevation=false` 重试",
  "expect": "不提权,返回拒绝访问",
  "group": "SYSTEM 提权回退"
 },
 {
  "id": 16,
  "title": "提权后清理",
  "how": "提权后查 `schtasks` 与服务列表",
  "expect": "没有残留的临时任务/服务",
  "group": "SYSTEM 提权回退"
 },
 {
  "id": 17,
  "title": "非英文系统的拒绝访问",
  "how": "中文/日文 Windows 重做 14",
  "expect": "仍能识别“拒绝访问”并回退",
  "group": "SYSTEM 提权回退"
 },
 {
  "id": 18,
  "title": "netstat UDP 归属",
  "how": "开一个 UDP 监听(如 `python -m socket` 脚本),抓包",
  "expect": "流里有进程名",
  "group": "抓包与启动开关"
 },
 {
  "id": 19,
  "title": "抓包计数",
  "how": "页面“capture”区/`/api/snapshot`",
  "expect": "`flows_evicted`、`parse_errors` 合理",
  "group": "抓包与启动开关"
 },
 {
  "id": 20,
  "title": "`--pcap` 不扫 AI",
  "how": "`python main.py --pcap x.pcap`",
  "expect": "没有 AI 工具扫描,没有本机采集",
  "group": "抓包与启动开关"
 },
 {
  "id": 21,
  "title": "`--no-aitools`",
  "how": "带此开关启动",
  "expect": "“AI 工具”页显示未启用",
  "group": "抓包与启动开关"
 },
 {
  "id": 22,
  "title": "绑定非本机地址",
  "how": "`server.host=0.0.0.0` 且无 token",
  "expect": "启动被拒绝并提示",
  "group": "网络访问与 token"
 },
 {
  "id": 23,
  "title": "带 token 访问",
  "how": "另一台机器打开 `/?token=...`",
  "expect": "种下 cookie,再跳转到 `/`",
  "group": "网络访问与 token"
 },
 {
  "id": 24,
  "title": "防火墙提示",
  "how": "非本机绑定首次启动",
  "expect": "弹出的 Windows 防火墙提示可理解",
  "group": "网络访问与 token"
 },
 {
  "id": 25,
  "title": "报告",
  "how": "点“生成报告”",
  "expect": "HTML 能离线打开,原始 JSON 视图可切换",
  "group": "报告与误报"
 },
 {
  "id": 26,
  "title": "杀软干扰",
  "how": "Defender 开启时运行 EXE",
  "expect": "记下是否被拦或误报",
  "group": "报告与误报"
 },
 {
  "id": 27,
  "title": "误报率",
  "how": "正常开发机(VS Code、Cursor、Claude)跑一次",
  "expect": "记下误报条数,不应有“严重”",
  "group": "报告与误报"
 },
 {
  "id": 28,
  "title": "从快捷方式“以管理员身份运行”启动",
  "how": "工作目录是 System32;config.json 放在 EXE 旁",
  "expect": "读到 config.json;reports、audit 写在 EXE 旁,System32 里没有新文件",
  "group": "启动目录、配置、清理"
 },
 {
  "id": 29,
  "title": "带 BOM 的配置",
  "how": "用记事本另存 config.json 为“带 BOM 的 UTF-8”",
  "expect": "正常读取",
  "group": "启动目录、配置、清理"
 },
 {
  "id": 30,
  "title": "坏配置",
  "how": "删掉 config.json 最后一个 `}` 后启动",
  "expect": "报“cannot read config”并退出,不进入页面",
  "group": "启动目录、配置、清理"
 },
 {
  "id": 31,
  "title": "`--cleanup`",
  "how": "先封禁一个 IP,再在中文系统上运行 `--cleanup`",
  "expect": "规则被找到并删除,数量正确",
  "group": "启动目录、配置、清理"
 },
 {
  "id": 32,
  "title": "没装 Npcap 时的实时抓包",
  "how": "卸载或不装 Npcap,以管理员运行",
  "expect": "页面弹出“实时抓包没有启动”和原因,不显示已启动",
  "group": "抓包"
 },
 {
  "id": 33,
  "title": "非管理员的实时抓包",
  "how": "普通用户运行(已装 Npcap)",
  "expect": "同上,原因里有权限提示",
  "group": "抓包"
 },
 {
  "id": 34,
  "title": "截断的 pcap",
  "how": "用 `--pcap` 导入被截掉末尾的文件",
  "expect": "读到的报文保留,`pcap_truncated` 为真",
  "group": "抓包"
 }
];

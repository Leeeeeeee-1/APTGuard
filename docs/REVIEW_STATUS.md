# 审查现状与收尾方案

日期:2026-11-30。依据:覆盖率(单元测试,含分支)、pyflakes、bandit、CLI 实跑、逐模块审查的历史。

## 1. 现状

| 指标 | 结果 |
|---|---|
| 测试(执行前) | 655 单元 + 68 界面,预构建检查全绿 |
| 单元测试覆盖率(含分支) | 总体 85%(6231 条语句) |
| pyflakes | 无未定义名。只有未使用的导入和变量(约 30 处) |
| bandit(中危以上) | 5 条,逐条看过,均不是漏洞(见 3) |
| 已逐模块审查 | 全部 38 个模块至少一轮。collectors 里 memscan、registry、sysmon、ai_sessions 只在更早一轮审过 |

## 2. 覆盖率低的地方(按风险排)

| 模块 | 覆盖率 | 没覆盖的是什么 | 能不能在 macOS 补 |
|---|---|---|---|
| `collectors/memscan.py` | 17% | Windows 内存扫描(ctypes) | 不能。只能在 Windows 实机 |
| `aitools/procs.py` | 80% | 没有 psutil 时的备用路径(PowerShell/taskkill/ps) | 部分能(模拟) |
| `execute.py` | 74% | netsh、注册表、计划任务、服务的 Windows 分支 | 部分能(模拟已有) |
| `collectors/registry.py` | 76% | Windows 注册表读取 | 不能 |
| `aitools/cli.py` | 57% | 命令行子命令(无浏览器时的处置入口) | 能 |
| `aitools/vault.py` | 84% | 失败回滚、YAML/TOML 边界、完整性校验失败路径 | 能,风险最高(会丢数据) |
| `server.py` | 84% | AI 和 AI 工具的几个接口(界面测试已覆盖) | 能 |

## 3. 问题清单

**A. 要改(我能直接做,不用你决定)**

| # | 问题 | 影响 |
|---|---|---|
| A1 | `psutil` 不在 `requirements.txt`。源码安装的 Windows 用户会走备用路径:PowerShell `Get-CimInstance`,Win7/PowerShell 2.0 上没有这个命令 | “结束 MCP 进程”是主打功能,默认路径却是测得最少的那条 |
| A2 | `aitools` 命令行在报错(找不到条目)后仍打印“这只是预览”的提示 | 误导,小问题 |
| A3 | 约 30 处未使用的导入和变量 | 噪音 |
| A4 | `docs/PLAN_AI_TOOL_IR.md` 里测试数还是 202,`.kiro/specs` 的任务清单没跟上 `test_core.py` 等新文件 | 文档过期 |
| A5 | vault 的失败路径(完整性校验失败、回滚)覆盖不全 | 数据丢失风险最高的代码,值得补 |
| A6 | README 没提 Windows 勾选页、配置校验、抓包失败提示 | 文档缺 |

**B. 看过,不改(附理由)**

| # | bandit 报告 | 结论 |
|---|---|---|
| B1 | `main.py:235` 绑定 0.0.0.0 | 判断用的字符串,不是绑定;非本机绑定必须有 token(已测) |
| B2 | `capture.py:241` | 同上,是 `0.0.0.0` 过滤 |
| B3 | `ai_intel.py` urlretrieve | 默认关闭,需用户主动刷新,地址固定为 https,应急模式禁止 |
| B4 | `sysmon.py` 用 `ElementTree` 解析 | 输入是 `wevtutil` 输出的事件日志 XML,不含 DTD。风险低。要改就换 `defusedxml`,多一个依赖,**不建议** |
| B5 | `util.py` 用 SHA1 | 只做 Sysmon 哈希字段的识别,不是安全用途 |

**C. 只有 Windows 实机能关掉(不是代码问题,是证据缺口)**

| # | 缺口 | 怎么关 |
|---|---|---|
| C1 | 所有 Windows 采集与处置只用模拟测过 | 勾选页 34 项 |
| C2 | SYSTEM 提权回退、Npcap 路径、内存扫描 | 勾选页 + 隔离测试机 |
| C3 | 规则检出率与误报率:用真实样本调过,没有留出集,改规则后没重新测 | 跑 `scripts/eval_aitool_rules.py`;误报率要在真实开发机上测(勾选页第 27 项) |
| C4 | 阈值(心跳、扫描、外传)没在真实网络上调过 | 需要真实流量 |

**D. 需要你决定**

| # | 决定 | 我的建议 |
|---|---|---|
| D1 | `psutil` 做必装依赖,还是继续可选 | **必装**。Windows 有现成安装包;主路径变成测过的那条 |
| D2 | 现在提交吗 | 你配好 git 身份后用下面的命令。我不改你的 git 配置 |
| D3 | 还要不要再按模块重审 | **不要**。已覆盖全部模块。继续按模块读,边际收益很低;剩下的风险在 C 类 |

## 4. 方案(已执行,见 6)

一次做完,不再分轮。

| 步骤 | 内容 | 对应 |
|---|---|---|
| 1 | `psutil` 写进 `requirements.txt`(Windows 必装),`THIRD_PARTY_NOTICES` 改措辞 | A1 |
| 2 | 命令行错误后不再打印预览提示;补命令行端到端测试(隔离→还原→清空) | A2 |
| 3 | 补 vault 失败路径测试(完整性校验失败、回滚、YAML/TOML 边界),做变异检查 | A5 |
| 4 | 清理未使用的导入和变量 | A3 |
| 5 | 更新 README、`PLAN_AI_TOOL_IR.md`、`.kiro` 任务清单和测试数 | A4 A6 |
| 6 | 预构建检查 → 重建冻结包 → 冒烟 → 暂存 | 收尾 |
| 7 | 交给你:Windows 勾选页(34 项)、提交命令 | C、D2 |

停止条件:步骤 6 全绿,且清单里 A 类全部关闭。之后不再做纯代码复查,除非勾选页测出新问题。

## 5. 提交命令(你自己配身份后执行)

    cd APTGuard
    git config user.name  "你的名字"
    git config user.email "你的邮箱"
    git commit -m "APTGuard: AI-tool supply-chain detection and reversible disposition"

## 6. 执行结果

| 步骤 | 结果 |
|---|---|
| 1 psutil | 写入 `requirements.txt`、`APTGuard.spec` 的隐式导入和 `THIRD_PARTY_NOTICES.md`;`tests/test_packaging.py` 检查三处一致 |
| 2 命令行 | 报错后不再打印预览提示;`restore all` 没有可还原项时给出说明;配置路径支持程序目录;新增 9 个端到端测试 |
| 3 vault | 新增 22 个失败路径测试,变异检查 13 处全部被抓住 |
| 4 清理 | aptguard、scripts 里的未使用导入和变量清完;pyflakes 对这两处无输出 |
| 5 文档 | README、PLAN、`.kiro` 已更新 |
| 6 收尾 | 预构建检查:688 单元 + 68 界面全绿 |

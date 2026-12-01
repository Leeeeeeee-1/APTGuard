# APTGuard

English | [简体中文](./README.md)

**Detection and reversible disposition of AI-tool supply-chain compromise**, plus local-first endpoint APT detection with visualization.

Attackers increasingly poison developers through **skills, MCP servers, and open-source tools**: once an AI tool loads them, they run with the developer's own privileges. APTGuard helps you **find which one it was, judge how bad it is, and dispose of it safely and reversibly**. Disposition is the whole point: on a developer workstation you cannot simply delete, reinstall, or blanket-revoke credentials, so every action is **preview-first, reversible, and narrowly scoped**.

```bash
python main.py --demo                              # full walkthrough on a synthetic fake home dir; touches nothing real
python -m aptguard.aitools scan                    # scan installed skills and MCP servers (read-only)
python -m aptguard.aitools quarantine <id>         # preview quarantine (changes nothing)
python -m aptguard.aitools quarantine <id> --apply # actually quarantine (reversible)
python -m aptguard.aitools stop <id>               # preview: is its MCP process still running? (look only)
python -m aptguard.aitools stop <id> --apply       # terminate those processes (gentle; --force only if unresponsive)
python -m aptguard.aitools restore all --apply     # restore everything byte-for-byte
```

See [`docs/PLAN_AI_TOOL_IR.md`](docs/PLAN_AI_TOOL_IR.md) for positioning, what is done, what is not, and what is unverified.

A single Python process with a local web UI. Offline by default; no host data is ever uploaded. Packet capture, parsing, rule matching, attack-chain correlation, disposition execution and report generation all happen locally.

---

## 0. AI tools: inventory, scan, quarantine, restore

| What | How |
|---|---|
| **Inventory** | Discover MCP services (JSON and TOML) for Claude Code / Claude Desktop / Cursor / Windsurf / Gemini / Kiro / VS Code / Codex / Cline / Roo Code / Zed / Continue, plus each tool's skills directories. MCP environment variables are recorded **by name only, never by value**. |
| **Scan** | Read-only; **nothing is executed**. Skill files, MCP configs and local scripts launched by MCP are checked by rule: download-then-execute, credential access, data exfiltration, reverse shells, instructions hidden in HTML comments, invisible characters, typosquatted package names, unpinned versions, plaintext HTTP or bare-IP remote services, binaries inside skills… Every hit carries file, line number and excerpt. |
| **Quarantine** | Move the whole skill into a vault and strip executable permission; remove MCP entries from config, keeping the original text in the vault. **Nothing is deleted.** |
| **Restore** | Verify SHA-256, then put it back exactly as it was; config is **byte-identical**. If something already occupies the original location, refuse — never overwrite. |
| **Stop processes** | Quarantine only changes config and files; already-running MCP services stay in memory. `stop` derives signatures (package name / script path) from that entry, finds precisely its processes and **previews first**. `server-githb` will not drag in a real `server-github`; the tool itself, the AI tools themselves, and other users' processes are never touched. |
| **Disposition checklist** | Per credential the entry touched (AWS / SSH / GitHub / npm / AI service keys…), list what to rotate and the exact commands. **APTGuard never rotates credentials for you.** |
| **Trust** | Trusting an item covers **only that exact content**; any change re-alerts (defence against "good first, malicious later"). |

Security boundary: only items found by inventory are actionable — **no interface accepts a caller-supplied path**; every action defaults to preview and must be explicitly confirmed; execution goes through one path with a confirmation dialog, CSRF protection and audit logging. The web entry point is the "AI Tools" tab.

The vault lives at `~/.aptguard/vault` by default and holds the original removed config entries (which may contain keys; directory mode 0700, not encrypted).

### The `.kiro/` directory

Project config for Kiro — the real thing, in active use:

| Path | Contents |
|---|---|
| `.kiro/steering/` | Project positioning, disposition safety rules, testing discipline |
| `.kiro/specs/ai-tool-ir/` | Requirements, design, tasks (unfinished items honestly marked) |
| `.kiro/hooks/unit-tests-on-save.json` | Run unit tests when a `.py` file is saved |

---

## 1. What it does

- Live packet capture or offline pcap import, aggregating bidirectional sessions.
- DNS request/response analysis (queries and responses counted separately).
- Host forensics: processes, registry autoruns, services, scheduled tasks, WMI, IFEO, hosts, security event logs and more. Collection semantics and limits are documented in `LIMITATIONS.md` under "host forensics collection boundaries".
- Network and system threat detection, with every alert explainable (which rule fired, on what evidence, which entities, what to do).
- MITRE ATT&CK mapping plus multi-stage attack-chain correlation.
- Browser visualization: topology, timeline, protocols, ports, severity, ATT&CK heatmap, attack chains.
- Auditable one-click disposition (human confirmation, evidence chain first).
- Single-file HTML + JSON incident report.

It is a lightweight endpoint tool — **not** a SIEM / SOC / XDR, and not a replacement for a professional analysis platform. "Foreign IP", "common port" and "fixed beacon interval" are risk signals, not proof of malice.

---

## 2. Requirements

- Python 3.8+ (3.8 for Windows 7).
- Dependencies: `pip install -r requirements.txt` (includes `psutil`, used to locate and terminate quarantined MCP service processes).
- If a config file exists but cannot be read, the program refuses to start (it never silently falls back to defaults). Individual wrongly-typed values fall back to defaults with a notice. Relative output directories resolve against the config file's directory; without a config they resolve against the program directory, so launching as administrator from a shortcut never writes into System32.
- If live capture cannot start (no Npcap, not administrator) the page explains why.
- Live capture needs [Npcap](https://npcap.com/) (Windows) and administrator rights.
- Host forensics and disposition need administrator; stubborn items need SYSTEM.
- macOS / Linux support pcap analysis only — no Windows collection or disposition (usable as a development test platform).

---

## 3. Quick start

```bat
pip install -r requirements.txt
copy config.example.json config.json
copy iocs.example.json iocs.json

python main.py --demo          :: synthetic data walkthrough, no capture, no real disposition
python main.py                 :: live capture + browser UI (127.0.0.1:5000)
python main.py --pcap cap.pcap :: offline analysis
run.bat                        :: one-click Windows start
incident.bat                   :: one-click incident mode (offline, generate report then exit)
```

Open `http://127.0.0.1:5000/` in a browser.

### Command-line options

| Option | Description |
|---|---|
| `--demo` | Synthetic multi-stage attack dataset; isolates real config and IOCs |
| `--pcap FILE` | Import pcap/pcapng |
| `--incident` / `--rapid` | Quick collect + timed capture + local analysis + report + exit; forces offline |
| `--collect-only` | Host forensics only, no capture |
| `--no-capture` | Start the UI without capturing |
| `--duration N` | Capture for N seconds then stop |
| `--iface` / `--bpf` | Interface / BPF filter |
| `--host` / `--port` | Listen address (default 127.0.0.1:5000) |
| `--no-browser` | Do not open a browser automatically |
| `--add-ioc type=value` | Add an IOC (ip/domain/process/hash) |
| `--import-intel FILE` | Import an intel feed (plain/urlhaus/otx/misp/stix) |
| `--cleanup` | Remove firewall rules and temp files created by APTGuard |
| `--no-ai` | Skip AI tool session scanning |
| `--refresh-ai-intel` | Download the open ATR AI threat rule corpus (explicit trigger only; forbidden in incident mode) |

---

## 4. Building a single-file EXE

```bat
build.bat            :: pre-build checks first; only if all pass does PyInstaller produce dist\APTGuard.exe
build.bat skipui     :: only when no browser is available: skip UI tests (results are explicitly marked "not checked")
```

**Pre-build checks** (`python scripts/prebuild_check.py`; any failure blocks the EXE): required files present, example configs are valid JSON, all sources compile, ECharts is bundled and its hash matches the pinned version (otherwise the offline EXE's charts would reach for a CDN), default unit tests, real-browser UI tests. **In strict mode a "skipped" UI test counts as failure**, because passing when no browser was found means nothing was checked. If ECharts is missing, run `python scripts/fetch_echarts.py` to fetch the pinned version (Apache-2.0, SHA-256 verified).

Optional `installer.iss` (Inno Setup) produces an installer. First launch extracts and is slightly slow; verify on real Windows hardware.

---

## 5. Security design

- Loopback-only listening by default; binding to a non-loopback address requires `server.access_token` in config, and the program refuses to start without it. The browser authenticates the first visit with `/?token=<token>`, then uses a cookie.
- Host / Origin validation against DNS rebinding.
- All write endpoints require a CSRF token.
- External commands always use argument arrays, never `shell=True`; values entering PowerShell are whitelisted.
- Built-in accounts (Administrator/Guest/krbtgt…) are protected by name; deleting the currently logged-in account is refused.
- IFEO / registry paths reject `..` traversal; file paths reject command-expansion characters.
- SYSTEM elevation is limited to whitelisted actions, executed via a manually started temporary service, judged by the real exit code — service stop is not success — and cleaned up on both success and failure.
- Disposition requires `confirm=true` by default; success / failure / degradation / elevation are all written to an atomic, size-capped audit log.
- Online intel queries are off by default; private, loopback, reserved addresses and internal domains are never sent out; incident mode refuses all outbound queries.
- Demo-mode IOCs never touch real config.

See `LIMITATIONS.md`.

---

## 6. Attack-chain correlation boundaries

Alerts are clustered into attack chains by shared entity: IP, domain, **non-generic process name**, and PID. Process names connect "injection source ↔ victim process" and that process's network activity across data sources (for example an `updater.exe` C2 callback, injection into `notepad.exe`, and LSASS dumping all cluster under `proc:updater.exe`).

Boundaries and knobs:

- **Generic process names are never correlated by name**, otherwise ubiquitous names such as `cmd.exe`, `svchost.exe`, `powershell.exe`, `rundll32.exe`, `notepad.exe` would merge unrelated activity. They still correlate by **exact PID**. The list lives in `config.json` under `analysis.correlation_generic_procs` and is editable; an empty list restores the old "correlate by any name" behaviour.
- A victim process with a generic name still rejoins the chain via `pid:` as long as another alert carries its PID (for example Sysmon event 8's `TargetProcessId`).
- If an injection source **masquerades as a generic name** (a fake `svchost.exe`), cross-tool name-based correlation fails; only PID or parent/child relationships can link it.
- **PIDs are reused after process restart**, which can cause false links; the 10-minute window split reduces but cannot eliminate this.
- A cluster is emitted as an attack chain only when it reaches **two or more ATT&CK stages**.
- Clustering happens within the current snapshot only — no long-term correlation across sessions or hosts.

Full limits are in `LIMITATIONS.md`.

---

## 7. AI session risk detection

APTGuard reads local session records and MCP configs of common AI coding tools and detects risky operations (AI running destructive commands, reading credentials, download-then-execute, reverse shells, data exfiltration, prompt injection/poisoning in tool output, invoking known-malicious skills).

- **Data sources (read-only, local)**: Codex CLI (`~/.codex/sessions`), Claude Code (`~/.claude/projects`), Gemini CLI (`~/.gemini`), Cursor (`state.vscdb`), plus each tool's MCP config files. Everything is processed locally and **never uploaded**. Reads are capped by file count / event count / per-file bytes, most recent first.
- **Rule intelligence**: a compact built-in rule set (works offline out of the box); optionally load the open [Agent Threat Rules (ATR)](https://github.com/Agent-Threat-Rule/agent-threat-rules) corpus (MIT, YAML, `field/regex` conditions, mapped to MITRE ATT&CK and ATLAS).
- **Offline first**: online ATR refresh is off by default and requires `--refresh-ai-intel`; incident mode forbids it outright. Normally you run on built-in rules plus any locally downloaded corpus.
- Usage:

```bat
python main.py                      :: scans local AI sessions by default
python main.py --no-ai              :: disable AI scanning
python main.py --refresh-ai-intel   :: download ATR rules into ai_rules/ (needs network)
```

Configuration is the `ai` section of `config.json` (`scan_sessions` / `atr_rules_dir` / `online_refresh` / `bad_names` / various caps).

### How AI risk joins attack chains and the timeline

- **Time**: collectors read timestamps from each tool's logs (Codex/Claude `timestamp`, Gemini message time, Cursor `createdAt`), so AI alerts land at the real event time; same for Sysmon alerts.
- **Chain membership**: AI alerts record the **IPs / domains** they touched (extracted from commands and tool output) and the **session** they belong to. Sharing an IP/domain with a network alert joins the same chain; multiple risky steps within one session inside a 10-minute window form a pure AI chain. **Never clustered by tool name** (such as `bash`), to avoid false merges.
- **Timeline**: the overview page's "attack chain timeline" lets you pick any chain; the vertical axis is ATT&CK stage (including "Initial Access") and the horizontal axis is time; **diamonds = AI session risk, dots = other sources**, colour indicates severity. The HTML report embeds the same SVG timeline (single file, no external dependencies) with a numbered cross-reference table.
- **Hollow dashed dots** = that alert has no timestamp of its own (MCP config entries, most host forensics items); they are placed relative to the chain's earliest time and are not treated as real times. A chain with no timestamps at all is counted but not drawn.

> Boundary: session records contain sensitive information; APTGuard matches locally only and keeps truncated hit excerpts in alerts. Detections are **risk signals**, not proof of malice — human judgement is required. Log formats change between versions; parsing is best-effort.

---

## 8. Tests

```bash
python -W error::ResourceWarning -m unittest discover -s tests   # all unit tests (688)
APTGUARD_UI_NO_SANDBOX=1 python scripts/prebuild_check.py       # pre-build checks incl. 68 real-browser tests
```

### Windows on-device verification page

The "Windows verification checklist" (`/wincheck.html`) at the top right of the console lists 34 checks to perform on Windows. Each can be marked pass / fail / skip with notes and exported as Markdown. Results stay in the browser and are never uploaded. Items come from `WINDOWS_TEST.md`, and a test guarantees the two stay in sync.

Current status: `docs/REVIEW_STATUS.md`.

### Real-browser interaction tests (optional)

`tests/ui/test_timeline_ui.py` drives headless Chrome/Edge/Chromium over the DevTools protocol to perform real mouse hover, wheel zoom and drag pan on the attack-chain timeline, and verifies auto-refresh does not reset zoom. Browsers use a throwaway temporary profile, so your own browser data is untouched; pages only reach the local `127.0.0.1` demo service.

```bash
pip install -r requirements-dev.txt
python -m unittest tests.ui.test_timeline_ui tests.ui.test_tabs_ui -v
```

| File | Coverage |
|---|---|
| `tests/ui/test_timeline_ui.py` | Attack-chain timeline: hover tooltips, wheel zoom, drag pan, auto-refresh preserves zoom, chains without timestamps |
| `tests/ui/test_tabs_ui.py` | Top status bar, overview cards and 6 charts, 8 tab switches, alert list and disposition buttons (confirm dialogs, success/degraded/failure notices), topology sizing, DNS table, session pagination, system forensics, AI sessions, disposition log, report generation, pcap upload |

**UI tests never perform real disposition.** They install a fake executor on the server that records but does not execute, so clicking "block IP" on Windows never touches the firewall. Reports and uploads go to temp directories and never dirty the repo. Malicious content in each location (DNS names, process names, HTML in audit logs) has its own independent flag, so a missed escape fails only that one test.

When no browser, `websockets` or ECharts is found these tests **skip with an explanation** and do not affect the default suite. Environment variables: `APTGUARD_CHROME` (browser path), `APTGUARD_UI_NO_SANDBOX=1` (browser sandbox unavailable, e.g. nested sandboxes or some CI), `APTGUARD_ECHARTS` (`echarts.min.js` path when absent from `aptguard/web`), `APTGUARD_UI_SHOTS` (screenshot output directory), `APTGUARD_UI_SLOW=1` (run slow tests against the real 15-second timer). Full notes are in the file header.

Coverage includes: argument validation and script injection, IFEO path traversal, built-in accounts, REG_MULTI_SZ, DNS request/response separation, DNS heartbeat/DGA, SYN scanning, exfiltration direction, demo IOC isolation, expired IOC retention, intel privacy, CSRF, SYSTEM whitelist completeness, GeoIP performance and IPv6, report script encoding, memory-scan PE header detection, Sysmon XML parsing, process-injection alerts entering chains, generic-process-name clustering whitelist, and more.

---

## 9. Repository layout

```
APTGuard/
├── main.py              entry point and CLI
├── aptguard/            core package
│   ├── config.py util.py flows.py dns.py capture.py geoip.py
│   ├── intel.py ai_intel.py threat.py correlation.py analyzer.py
│   ├── execute.py elevate.py audit.py report.py explain.py lineage.py
│   ├── server.py demo.py
│   ├── collectors/      host forensics + AI sessions (read-only, platform-guarded):
│   │                    system / registry / memscan (memory-injection scan)
│   │                    / sysmon (injection telemetry) / ai_sessions (AI tool sessions)
│   └── web/             frontend index.html / app.js / style.css / echarts.min.js (optional)
├── tests/               unit tests
├── config.example.json iocs.example.json requirements.txt
├── run.bat incident.bat clean.bat build.bat APTGuard.spec installer.iss
└── README.md LIMITATIONS.md WINDOWS_TEST.md
```

### Offline ECharts

The frontend prefers a local `aptguard/web/echarts.min.js` and falls back to a CDN when absent. For true offline deployment, place ECharts 5's `echarts.min.js` in that directory. Tables and alerts never depend on ECharts and always work.

---

## 10. License

MIT, see `LICENSE`.

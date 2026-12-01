# Third-party notices

APTGuard itself is MIT licensed (see `LICENSE`). It includes, uses or refers to the following
third-party work.

## Included in this repository

### Apache ECharts 5.5.1 — `aptguard/web/echarts.min.js`
- Licence: **Apache License 2.0**. The licence header is kept at the top of the file.
- Source: <https://github.com/apache/echarts> (built file from the npm package `echarts@5.5.1`).
- Why it is here: so the web UI draws its charts with no network access. It is fetched by
  `scripts/fetch_echarts.py`, which pins the version and checks the SHA-256 before installing.
- Apache ECharts is a trademark of the Apache Software Foundation. This project is not
  affiliated with or endorsed by it.

## Used at runtime (installed with `pip`, not included here)

| Package | Licence | Use |
|---|---|---|
| Flask | BSD-3-Clause | local web server |
| Scapy | GPL-2.0-only | packet capture and pcap parsing (optional at import time; imported, not bundled) |
| PyYAML | MIT | loading the open ATR rule corpus (optional) |
| psutil | BSD-3-Clause | listing and stopping the processes of a quarantined MCP server (required; a PowerShell / ps fallback exists) |
| websockets | BSD-3-Clause | test-only (`requirements-dev.txt`) |

Note on Scapy: it is GPL-2.0. APTGuard imports it but does not copy its code. If you build the
single-file EXE with PyInstaller, the EXE **contains** Scapy, so distributing that EXE means
complying with the GPL for that component. Check this before you publish a binary.

## Referred to, not included

- **Agent Threat Rules (ATR)** — <https://github.com/Agent-Threat-Rule/agent-threat-rules>, MIT.
  APTGuard can load its YAML rules (`aptguard/ai_intel.py`, `--refresh-ai-intel`). The rules are
  downloaded by the user on request and are not stored in this repository.
- The rule-tuning measurements in `docs/PLAN_AI_TOOL_IR.md` were made against sample files from
  that project's public benchmark (real skills reported as malicious by public research, and
  thousands of ordinary skills from public skill directories). **None of those files are in this
  repository**; `tests/test_aitools_rules.py` keeps only short inert snippets that carry the
  technique. Reports that describe the techniques: the OWASP and Cloud Security Alliance write-ups
  on the "ClawHavoc" campaign, and Snyk's public research on agent skills.

## Names

Claude, Codex, Gemini, Cursor, Windsurf, Kiro, VS Code and other tool names appear only to
describe where those tools keep their files. They belong to their owners; no affiliation is implied.

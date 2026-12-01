---
inclusion: always
---

# APTGuard: product and structure

APTGuard is a local-first tool for responding to attacks that arrive through AI tools: poisoned skills, malicious MCP servers, trojaned open-source tools. It started as a Windows APT detector. The focus is now detection and, above all, **disposition** (what to do after you find a bad item).

## Layout
- `aptguard/aitools/`: inventory, static scan, vault (quarantine/restore), process stopping, exposure checklist, CLI.
- `aptguard/` core: flow/DNS analysis, correlation into attack chains, AI session collectors, Flask server, executor.
- `aptguard/web/`: single-page UI. ECharts is vendored (`echarts.min.js`).
- `tests/` unit tests. `tests/ui/` real-Chrome tests over CDP.
- `scripts/prebuild_check.py`: the gate that must pass before packaging.
- `docs/PLAN_AI_TOOL_IR.md`: positioning and plan. `LIMITATIONS.md`: what is not covered.

## Stack
Python 3, Flask, psutil, PyYAML, Scapy (GPL-2.0, see THIRD_PARTY_NOTICES.md), websockets (UI tests). Development and tests ran on macOS only. Windows paths are written but not verified.

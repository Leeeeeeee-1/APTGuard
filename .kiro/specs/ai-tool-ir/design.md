# Design

| Part | File | Role |
|---|---|---|
| Paths | `aptguard/aitools/paths.py` | Where each AI tool keeps skills and MCP config. Home from cfg, then `APTGUARD_AI_HOME`, then `~`. |
| Inventory | `inventory.py` | Parse configs (JSON, TOML), list items. |
| Scan | `scan.py` | Text rules S001..S028, MCP rules M001..M009, base64 decode and rescan, typosquat check, context downgrade. |
| Vault | `vault.py` | Quarantine, restore, purge, trust by content hash, baseline diff. |
| Processes | `procs.py` | Fingerprints, plan, stop. |
| Exposure | `exposure.py` | Rotation checklist. |
| Actions | `actions.py` | Glue used by CLI and web. |
| Web | `/api/aitools`, `/api/execute` | Executor actions `aitool_quarantine`, `aitool_restore`, `aitool_stop_processes`. |

Safety decisions are in `.kiro/steering/disposition-safety.md`.

Rejected: delete as default, auto-rotating secrets, accepting paths from the caller.

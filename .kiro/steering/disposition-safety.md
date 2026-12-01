---
inclusion: fileMatch
fileMatchPattern: "aptguard/{aitools,execute,server}*/**,aptguard/{execute,server}.py"
---

# Disposition safety rules

These rules came from bugs found during development. Keep them.

1. **Reversible only.** Quarantine moves a skill into the vault (SHA-256 recorded, exec bits stripped). MCP entries are removed from the config and the original text is kept. Restore is byte-exact and refuses to overwrite. No delete action except an explicit `purge`.
2. **Preview by default.** `dry_run` defaults to True.
3. **No caller-supplied paths.** Only items found by the inventory can be touched.
4. **Same config, LIFO restore.** Entries from one config file restore in reverse order, or the bytes differ.
5. **Never stop an AI tool process.** No exceptions. An earlier "server"/"mcp-" exception let a malicious package name bypass the protection. Missing a target is better than killing the user's session.
6. **Process matching** uses token-bounded fingerprints and refuses generic ones (node, python, server). Re-read the cmdline before kill (PID reuse). Children first. Polite stop first; force only on explicit request.
7. **Scan context downgrade** lowers a hit one level and annotates it. It never removes a hit. Rules in `NEVER_DOWNGRADE` stay at full severity, because an attacker's own "do not tell the user" must not soften a finding.
8. **Env values are never stored**, only variable names.
9. **State-changing HTTP routes** are POST with CSRF. Reports and uploads go to configured paths, never a client path.

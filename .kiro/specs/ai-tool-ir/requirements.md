# Requirements: AI tool incident response

Users run AI coding tools that load third-party skills and MCP servers. Attackers publish poisoned ones. Even developers often cannot remove them safely.

1. **Inventory.** WHEN the tool runs, THE SYSTEM SHALL list skills and MCP servers for the supported AI tools, with env variable names only.
2. **Static scan.** THE SYSTEM SHALL scan each item with rules and give a verdict: likely-malicious, suspicious, review, clean, trusted.
3. **Quarantine.** WHEN the user confirms, THE SYSTEM SHALL move the item out of use without deleting it.
4. **Restore.** THE SYSTEM SHALL restore a quarantined item byte-exact, and refuse to overwrite existing files.
5. **Preview first.** THE SYSTEM SHALL default every disposition action to a dry run.
6. **Stop processes.** THE SYSTEM SHALL stop running processes of a quarantined MCP server, and SHALL NOT stop AI tool processes.
7. **Exposure checklist.** THE SYSTEM SHALL list secrets the item could have read and how to rotate them. It SHALL NOT rotate them itself.
8. **Audit.** THE SYSTEM SHALL log each executed action.
9. **Local only.** THE SYSTEM SHALL work offline once installed.

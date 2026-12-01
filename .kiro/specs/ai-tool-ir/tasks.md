# Tasks

Done means implemented and covered by a passing test on macOS.

- [x] Inventory for supported tools
- [x] Static scan rules, tuned on public samples (no hold-out set)
- [x] Quarantine, restore, purge, trust, baseline
- [x] Stop running MCP processes
- [x] Exposure checklist
- [x] Web tab and CLI
- [x] UI tests in real Chrome, wired into the pre-build gate
- [x] Plan document, limitations document
- [x] Full review pass of every module; coverage, pyflakes, bandit run (see docs/REVIEW_STATUS.md)
- [x] Vault failure-path tests, CLI end-to-end tests, Windows checklist page (34 items)

Not done:
- [ ] Verify on Windows (never run there): work through aptguard/web/wincheck.html
- [ ] Measure rules on a true hold-out set
- [ ] Scan of other skill ecosystems and more AI tools
- [ ] Build and test the packaged EXE (Scapy is GPL-2.0, check before distributing)
- [ ] Public repository, demo video, written account of how Kiro was used (the author writes these)

---
inclusion: always
---

# Testing discipline

## Commands
- Unit: `python3 -W error::ResourceWarning -m unittest discover -s tests`
- UI (needs Chrome): `APTGUARD_UI_NO_SANDBOX=1 python3 -m unittest tests.ui.test_timeline_ui tests.ui.test_tabs_ui tests.ui.test_aitools_ui`
- Gate: `APTGUARD_UI_NO_SANDBOX=1 python3 scripts/prebuild_check.py` (a skipped UI test counts as failure; `--skip-ui` is the explicit opt-out; UI floor is 50 tests).

`APTGUARD_UI_NO_SANDBOX` is only for sandboxed environments. Drop it on a normal desktop.

## Rules
- **UI tests must never run real disposition on the real home.** Default UI tests use `FakeExecutor` and disable aitools scanning. `REAL_AITOOLS` tests use a synthetic fake home and a fingerprint guard that fails if the real `~/.claude` etc. change.
- **Mutation-check new tests.** Break the code on purpose and confirm a test fails. Done so far for vault, rules and process matching.
- **Rule tuning has no hold-out set.** Only the pre-tuning detection rate on real samples (64%) is a fair number. Post-tuning numbers (100% real, 94% adversarial, 1.90% false positives on 3582 benign skills) are optimistic. Say so when quoting them.
- Do not add a rule exemption without measuring it on the benign corpus. The `-H` exemption on S001 changed nothing there and would have hidden `curl -H ... | sh`.
- Evaluate rules with `scripts/eval_aitool_rules.py --malicious DIR --benign DIR`. The corpora are not in the repo.

Unit suite (688) includes `tests/test_core.py` (flows, dns, intel, geoip, report, elevate, analyzer cache), `test_capture.py`, `test_config_main.py`, `test_vault_failures.py` (refusal and rollback paths), `test_aitools_cli.py` (every CLI subcommand), `test_wincheck.py` (checklist page matches WINDOWS_TEST.md), `test_packaging.py` (dependencies declared and packaged). UI suite (68) adds `tests/ui/test_wincheck_ui.py`. Run everything via `scripts/prebuild_check.py`.

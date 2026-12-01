# -*- coding: utf-8 -*-
"""AI-tool supply-chain incident response: inventory, static scan, reversible disposition.

Threat: attackers reach developers through the things AI tools load -- agent skills,
MCP servers, open-source helpers -- because those run with the developer's own
credentials and are trusted by the agent. This package answers three questions:

  inventory   what skills / MCP servers are installed, from where, and have they changed?
  scan        which of them look malicious (static analysis, no code is executed)?
  disposition quarantine one so it stops loading, with a one-command exact restore.

Design rules for disposition (developers usually cannot just delete things):
  * reversible: disable/move into a vault with hashes, never delete by default
  * dry-run first: every operation can print its plan without changing anything
  * scoped: only items found by the inventory can be touched; no arbitrary paths
  * honest: tells you what it cannot do (rotating credentials) and gives the steps
"""

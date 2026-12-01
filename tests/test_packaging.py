# -*- coding: utf-8 -*-
"""Runtime dependencies that are imported inside functions must be declared and packaged."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as f:
        return f.read()


class TestPackaging(unittest.TestCase):
    def test_psutil_is_a_declared_requirement_and_a_hidden_import(self):
        self.assertRegex(read("requirements.txt"), r"(?m)^psutil\b")
        self.assertIn("'psutil'", read("APTGuard.spec"))
        self.assertIn("psutil", read("THIRD_PARTY_NOTICES.md"))

    def test_every_third_party_import_in_the_package_is_declared(self):
        declared = {l.split(">=")[0].split("==")[0].strip().lower()
                    for l in read("requirements.txt").splitlines() if l.strip() and not l.startswith("#")}
        mod_to_dist = {"yaml": "pyyaml", "scapy": "scapy", "flask": "flask", "psutil": "psutil"}
        used = set()
        for dp, _, files in os.walk(os.path.join(ROOT, "aptguard")):
            for fn in files:
                if fn.endswith(".py"):
                    with open(os.path.join(dp, fn), encoding="utf-8") as f:
                        for m in re.finditer(r"(?m)^\s*(?:import|from)\s+(yaml|scapy|flask|psutil)\b", f.read()):
                            used.add(m.group(1))
        self.assertTrue(used)
        for mod in used:
            self.assertIn(mod_to_dist[mod], declared, mod)


if __name__ == "__main__":
    unittest.main()

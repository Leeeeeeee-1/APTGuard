# -*- coding: utf-8 -*-
"""scripts/smoke_frozen.py: the check that runs a BUILT executable. Here it is pointed at
`python main.py`, which behaves the same, so the script itself stays tested."""
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("smoke_frozen", os.path.join(ROOT, "scripts", "smoke_frozen.py"))
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


class TestSmokeFrozen(unittest.TestCase):
    def test_passes_against_the_source_tree(self):
        old = os.getcwd()
        try:
            os.chdir(ROOT)
            self.assertEqual(smoke.main(["--", sys.executable, "main.py"]), 0)
        finally:
            os.chdir(old)
            try:
                os.remove(os.path.join(ROOT, "audit.log.jsonl"))
            except OSError:
                pass

    def test_a_report_without_the_yaml_server_is_a_failure_with_the_reason(self):
        problems = smoke.check_report({"findings": [{"title": "MCP SmokeZedServer"}]})
        self.assertEqual(len(problems), 1)
        self.assertIn("PyYAML", problems[0])

    def test_a_report_without_the_json_server_is_a_failure(self):
        problems = smoke.check_report({"findings": [{"title": "MCP SmokeYamlServer"}]})
        self.assertEqual(len(problems), 1)
        self.assertIn("Zed", problems[0])

    def test_a_command_that_does_not_work_fails_instead_of_passing(self):
        self.assertEqual(smoke.main(["--", sys.executable, "-c", "import sys; sys.exit(3)"]), 1)

    def test_it_never_uses_the_real_home(self):
        home = smoke.make_home()
        self.addCleanup(__import__("shutil").rmtree, home, True)
        self.assertNotEqual(os.path.realpath(home), os.path.realpath(os.path.expanduser("~")))
        self.assertTrue(os.path.isfile(os.path.join(home, ".continue", "config.yaml")))


if __name__ == "__main__":
    unittest.main(verbosity=2)

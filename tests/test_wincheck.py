# -*- coding: utf-8 -*-
"""The Windows checklist page and WINDOWS_TEST.md must say the same thing."""
import json
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
WEB = os.path.join(ROOT, "aptguard", "web")


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


def md_rows():
    rows = []
    for line in read(ROOT, "WINDOWS_TEST.md").splitlines():
        m = re.match(r"^\|\s*(\d+)\s*\|(.+)\|\s*\|\s*$", line)
        if m:
            c = [x.strip() for x in m.group(2).split("|")]
            rows.append((int(m.group(1)), c))
    return rows


def page_items():
    text = read(WEB, "wincheck-data.js")
    return json.loads(text[text.index("window.WINCHECK = ") + len("window.WINCHECK = "):].rstrip().rstrip(";"))


class TestWincheck(unittest.TestCase):
    def test_every_row_of_the_markdown_checklist_is_on_the_page_and_back(self):
        rows, items = md_rows(), page_items()
        self.assertGreaterEqual(len(rows), 20)
        self.assertEqual([r[0] for r in rows], [i["id"] for i in items])
        for (n, c), it in zip(rows, items):
            self.assertEqual(len(c), 3, n)
            self.assertEqual((c[0], c[1], c[2]), (it["title"], it["how"], it["expect"]), n)
            self.assertTrue(it["group"], n)

    def test_ids_are_unique_and_text_is_not_empty(self):
        items = page_items()
        self.assertEqual(len({i["id"] for i in items}), len(items))
        for i in items:
            for k in ("title", "how", "expect", "group"):
                self.assertTrue(i[k].strip(), (i["id"], k))

    def test_the_server_serves_the_page_and_the_console_links_to_it(self):
        import shutil
        from tests.test_server_guards import real_state
        import aptguard.server as srv
        st, tmp = real_state()
        self.addCleanup(shutil.rmtree, tmp, True)
        c = srv.create_app(st).test_client()
        for f in ("wincheck.html", "wincheck.js", "wincheck-data.js", "wincheck.css"):
            r = c.get("/" + f)
            r.close()
            self.assertEqual(r.status_code, 200, f)
        html = read(WEB, "wincheck.html")
        for f in re.findall(r'(?:src|href)="([^"/][^"]*)"', html):
            if not f.startswith("http"):
                self.assertTrue(os.path.isfile(os.path.join(WEB, f)), f)
        self.assertIn('href="wincheck.html"', read(WEB, "index.html"))

    def test_the_page_loads_nothing_from_the_network(self):
        for f in ("wincheck.html", "wincheck.js", "wincheck.css"):
            t = read(WEB, f)
            self.assertNotRegex(t, r"https?://", f)


if __name__ == "__main__":
    unittest.main()

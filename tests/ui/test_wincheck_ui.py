# -*- coding: utf-8 -*-
"""Real-browser test of the Windows checklist page (wincheck.html).

    python -m unittest tests.ui.test_wincheck_ui -v
"""

from tests.ui.base import UITestCase


class TestWincheckUI(UITestCase):
    def setUp(self):
        super(TestWincheckUI, self).setUp()
        c = self.cdp
        c.navigate(self.url)                      # same origin as the page, so localStorage is ours
        c.js("localStorage.clear()")
        c.navigate(self.url + "wincheck.html")
        c.wait_for("document.querySelectorAll('.wc-item').length>0", what="checklist")

    def n_items(self):
        return self.cdp.js("window.WINCHECK.length")

    def test_every_item_is_listed_and_progress_starts_at_zero(self):
        self.assertEqual(self.count(".wc-item"), self.n_items())
        self.assertEqual(self.text("#wc-progress"), "0 / %d" % self.n_items())

    def test_marking_pass_fail_and_clearing(self):
        self.click(".wc-item[data-id='1'] button[data-st=pass]")
        self.click(".wc-item[data-id='2'] button[data-st=fail]")
        self.assertEqual(self.text("#wc-progress"), "2 / %d" % self.n_items())
        self.assertEqual(self.text("#wc-counts"), "1 / 1")
        self.assertTrue(self.cdp.js("document.querySelector(\".wc-item[data-id='1']\").classList.contains('pass')"))
        self.click(".wc-item[data-id='1'] button[data-st=pass]")           # second click clears
        self.assertEqual(self.text("#wc-progress"), "1 / %d" % self.n_items())

    def test_results_and_notes_survive_a_reload(self):
        self.click(".wc-item[data-id='3'] button[data-st=fail]")
        self.cdp.js("""(function(){var t=document.querySelector(".wc-item[data-id='3'] textarea");
          t.value='boom <b>x</b>'; t.dispatchEvent(new Event('input',{bubbles:true}));})()""")
        self.cdp.navigate(self.url + "wincheck.html")
        self.cdp.wait_for("document.querySelectorAll('.wc-item').length>0")
        self.assertEqual(self.text("#wc-counts"), "0 / 1")
        self.assertEqual(self.cdp.js("document.querySelector(\".wc-item[data-id='3'] textarea\").value"),
                         "boom <b>x</b>")
        self.assertEqual(self.count(".wc-item b"), 0)                      # note stays text

    def test_filter_shows_only_failed_items(self):
        self.click(".wc-item[data-id='4'] button[data-st=fail]")
        self.cdp.js("var s=document.getElementById('wc-filter');s.value='fail';s.dispatchEvent(new Event('change'))")
        self.assertEqual(self.count(".wc-item"), 1)

    def test_copied_result_has_environment_counts_and_escaped_pipes(self):
        self.cdp.js("""(function(){var e=document.getElementById('wc-os');e.value='Win11 中文';
          e.dispatchEvent(new Event('input',{bubbles:true}));})()""")
        self.click(".wc-item[data-id='5'] button[data-st=pass]")
        self.cdp.js("""(function(){var t=document.querySelector(".wc-item[data-id='5'] textarea");
          t.value='a|b\\nc'; t.dispatchEvent(new Event('input',{bubbles:true}));})()""")
        self.click("#wc-copy")
        out = self.text("#wc-out")
        self.assertIn("Windows: Win11 中文", out)
        self.assertIn("通过 1", out)
        self.assertIn("a\\|b c", out)

    def test_reset_needs_confirmation(self):
        self.click(".wc-item[data-id='6'] button[data-st=pass]")
        self.cdp.js("window.confirm=function(){return false}")
        self.click("#wc-reset")
        self.assertEqual(self.text("#wc-progress"), "1 / %d" % self.n_items())
        self.cdp.js("window.confirm=function(){return true}")
        self.click("#wc-reset")
        self.assertEqual(self.text("#wc-progress"), "0 / %d" % self.n_items())

# -*- coding: utf-8 -*-
"""Tiny Chrome DevTools Protocol helper for the UI tests.

Launches a throwaway headless Chrome / Edge / Chromium and talks to it over a local
WebSocket. Nothing leaves 127.0.0.1 and the browser uses a temporary profile, so the
user's own browser, logins and settings are never touched.

Needs `websockets` >= 11 (sync client): pip install -r requirements-dev.txt
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request


def find_browser():
    """Path to a Chromium-family browser, or None. APTGUARD_CHROME overrides."""
    env = os.environ.get("APTGUARD_CHROME")
    if env:
        return env if os.path.isfile(env) else None
    cands = []
    if sys.platform == "darwin":
        cands += ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                  "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                  "/Applications/Chromium.app/Contents/MacOS/Chromium"]
    elif sys.platform == "win32":
        for base in filter(None, [os.environ.get("PROGRAMFILES"),
                                  os.environ.get("PROGRAMFILES(X86)"),
                                  os.environ.get("LOCALAPPDATA")]):
            cands += [os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"),
                      os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe")]
    for c in cands:
        if os.path.isfile(c):
            return c
    for name in ("google-chrome", "google-chrome-stable", "chromium",
                 "chromium-browser", "chrome", "msedge"):
        p = shutil.which(name)
        if p:
            return p
    return None


class BrowserError(RuntimeError):
    pass


class Browser(object):
    """One headless browser with one page. Use start() / stop()."""

    def __init__(self, exe, no_sandbox=False):
        self.exe = exe
        self.no_sandbox = no_sandbox
        self.proc = None
        self.profile = None
        self.ws_url = None

    def start(self, timeout=25):
        self.profile = tempfile.mkdtemp(prefix="aptguard_ui_")
        args = [self.exe, "--headless=new", "--disable-gpu", "--no-first-run",
                "--no-default-browser-check", "--hide-scrollbars",
                "--remote-debugging-port=0", "--remote-allow-origins=*",
                "--user-data-dir=" + self.profile, "about:blank"]
        if self.no_sandbox:
            # Only for hosts where the browser sandbox cannot start (nested sandboxes,
            # some CI containers). The page loaded is our own local demo server.
            args.insert(2, "--no-sandbox")
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        port_file = os.path.join(self.profile, "DevToolsActivePort")
        deadline = time.time() + timeout
        port = None
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise BrowserError("browser exited early (code %s)" % self.proc.returncode)
            try:
                with open(port_file, "r") as fh:
                    port = int(fh.readline().strip())
                break
            except (OSError, ValueError):
                time.sleep(0.2)
        if port is None:
            raise BrowserError("browser did not open a DevTools port in %ss" % timeout)
        while time.time() < deadline:
            try:
                tabs = json.loads(urllib.request.urlopen(
                    "http://127.0.0.1:%d/json" % port, timeout=2).read())
                pages = [t for t in tabs if t.get("type") == "page"]
                if pages:
                    self.ws_url = pages[0]["webSocketDebuggerUrl"]
                    return self.ws_url
            except Exception:
                pass
            time.sleep(0.2)
        raise BrowserError("no page target found")

    def stop(self):
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=8)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        if self.profile:
            shutil.rmtree(self.profile, ignore_errors=True)


class CDP(object):
    """Synchronous DevTools client for one page."""

    def __init__(self, ws_url):
        from websockets.sync.client import connect
        self.ws = connect(ws_url, max_size=64 * 1024 * 1024, open_timeout=15)
        self.n = 0
        self.exceptions = []   # uncaught page JS errors since last reset
        self.dialogs = []      # messages of alert()/confirm() dialogs seen
        self.dialog_policy = "accept"   # "accept" or "dismiss" (what to press)

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass

    def call(self, method, **params):
        self.n += 1
        mid = self.n
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params}))
        while True:
            msg = json.loads(self.ws.recv(timeout=30))
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError("%s failed: %s" % (method, msg["error"]))
                return msg.get("result", {})
            if msg.get("method") == "Page.javascriptDialogOpening":
                # A dialog freezes the page until answered; answer it right here.
                self.dialogs.append(msg["params"].get("message", ""))
                self.n += 1
                self.ws.send(json.dumps({
                    "id": self.n, "method": "Page.handleJavaScriptDialog",
                    "params": {"accept": self.dialog_policy == "accept"}}))
            elif msg.get("method") == "Runtime.exceptionThrown":
                d = msg["params"]["exceptionDetails"]
                text = (d.get("exception") or {}).get("description") or d.get("text")
                self.exceptions.append(str(text)[:300])

    def js(self, expr):
        r = self.call("Runtime.evaluate", expression=expr, returnByValue=True,
                      awaitPromise=True)
        if "exceptionDetails" in r:
            raise RuntimeError("JS error: " + json.dumps(r["exceptionDetails"])[:300])
        return r["result"].get("value")

    def wait_for(self, expr, timeout=10.0, interval=0.15, what=None):
        """Poll a JS expression until it is truthy; returns its value."""
        end = time.time() + timeout
        last = None
        while time.time() < end:
            last = self.js(expr)
            if last:
                return last
            time.sleep(interval)
        raise TimeoutError("timed out waiting for %s (last value: %r)"
                           % (what or expr[:80], last))

    def drain_errors(self):
        self.js("1")  # round trip so queued exception events are read
        errs, self.exceptions = self.exceptions, []
        return errs

    def navigate(self, url):
        self.call("Page.navigate", url=url)

    def mouse(self, typ, x, y, **kw):
        self.call("Input.dispatchMouseEvent", type=typ, x=x, y=y, **kw)

    def move(self, x, y):
        self.mouse("mouseMoved", x, y)

    def wheel(self, x, y, delta_y):
        self.call("Input.dispatchMouseEvent", type="mouseWheel", x=x, y=y,
                  deltaX=0, deltaY=delta_y)

    def drag(self, x0, y0, x1, y1, steps=10):
        self.mouse("mousePressed", x0, y0, button="left", buttons=1, clickCount=1)
        for k in range(1, steps + 1):
            self.mouse("mouseMoved", x0 + (x1 - x0) * k / steps, y0 + (y1 - y0) * k / steps,
                       button="left", buttons=1)
            time.sleep(0.03)
        self.mouse("mouseReleased", x1, y1, button="left", buttons=0, clickCount=1)

    def screenshot(self, path, clip=None):
        p = {"format": "png"}
        if clip:
            p["clip"] = dict(clip, scale=1)
        data = self.call("Page.captureScreenshot", **p)["data"]
        with open(path, "wb") as fh:
            fh.write(base64.b64decode(data))

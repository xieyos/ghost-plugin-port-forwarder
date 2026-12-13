"""Drives a page in headless Microsoft Edge over the DevTools protocol. Standard library only.

Every wait here is bounded: a browser that hangs makes a test fail, not wait for CTest.
"""

import base64
import json
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request


def find_edge():
    for var in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        root = os.environ.get(var)
        if root:
            exe = pathlib.Path(root, "Microsoft", "Edge", "Application", "msedge.exe")
            if exe.is_file():
                return str(exe)
    return None


class PageError(Exception):
    pass


class _Socket:
    """The client half of a WebSocket, as far as DevTools needs it (RFC 6455)."""

    def __init__(self, url, timeout):
        rest = url.split("://", 1)[1]
        where, path = rest.split("/", 1)
        host, port = where.split(":")
        self.sock = socket.create_connection((host, int(port)), timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall(
            (f"GET /{path} HTTP/1.1\r\nHost: {where}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
             f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        self.data = b""
        while b"\r\n\r\n" not in self.data:
            self._more()
        head, self.data = self.data.split(b"\r\n\r\n", 1)
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise PageError(f"DevTools refused the connection: {head[:200]!r}")

    def _more(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise PageError("the browser closed the connection")
        self.data += chunk

    def _take(self, n):
        while len(self.data) < n:
            self._more()
        out, self.data = self.data[:n], self.data[n:]
        return out

    def _frame(self, opcode, payload):
        n = len(payload)
        head = bytes([0x80 | opcode])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack(">Q", n)
        mask = os.urandom(4)
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def send(self, text):
        self._frame(1, text.encode())

    def recv(self):
        message = b""
        while True:
            first, second = self._take(2)
            n = second & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._take(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._take(8))[0]
            payload = self._take(n)
            opcode = first & 0x0F
            if opcode == 8:
                raise PageError("the browser closed the connection")
            if opcode == 9:
                self._frame(10, payload)
                continue
            if opcode == 10:
                continue
            message += payload
            if first & 0x80:
                return message.decode()


class Page:
    """One browser with one tab. Use as a context manager."""

    def __init__(self, edge, lang="en-US", width=1000, height=900):
        self.profile = tempfile.mkdtemp(prefix="pf_page_")
        self.process = subprocess.Popen(
            [edge, "--headless=new", "--remote-debugging-port=0", f"--user-data-dir={self.profile}",
             "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync",
             "--disable-background-networking", "--disable-component-update", "--disable-gpu",
             f"--lang={lang}", f"--window-size={width},{height}", "about:blank"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.errors = []
        self.next_id = 0
        try:
            self.ws = _Socket(self._tab_url(), 30)
            self.call("Runtime.enable")
            self.call("Page.enable")
        except BaseException:
            self.close()
            raise

    def _tab_url(self):
        deadline = time.monotonic() + 40
        port_file = pathlib.Path(self.profile, "DevToolsActivePort")
        while time.monotonic() < deadline:
            try:
                port = int(port_file.read_text().split("\n", 1)[0])
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(f"http://127.0.0.1:{port}/json/list", timeout=5) as r:
                    for tab in json.load(r):
                        if tab.get("type") == "page":
                            return tab["webSocketDebuggerUrl"]
            except (OSError, ValueError):
                pass
            time.sleep(0.1)
        raise PageError("the browser did not start")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        try:
            self.call("Browser.close")
        except Exception:
            pass
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            # Only the browser started here: its process and its children.
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(self.process.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            self.process.wait(10)
        for _ in range(20):
            shutil.rmtree(self.profile, ignore_errors=True)
            if not os.path.exists(self.profile):
                break
            time.sleep(0.2)

    def call(self, method, **params):
        self.next_id += 1
        mine = self.next_id
        self.ws.send(json.dumps({"id": mine, "method": method, "params": params}))
        while True:
            m = json.loads(self.ws.recv())
            if m.get("method") == "Runtime.exceptionThrown":
                d = m["params"]["exceptionDetails"]
                self.errors.append((d.get("exception") or {}).get("description") or d.get("text", "?"))
            if m.get("id") == mine:
                if "error" in m:
                    raise PageError(f"{method}: {m['error'].get('message')}")
                return m["result"]

    def js(self, expression):
        """The value of a JavaScript expression (a promise is awaited)."""
        r = self.call("Runtime.evaluate", expression=expression, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in r:
            d = r["exceptionDetails"]
            raise PageError(f"{expression[:120]}: {(d.get('exception') or {}).get('description') or d.get('text')}")
        return r["result"].get("value")

    def wait(self, expression, seconds=10):
        """Polls until the expression is truthy, as JavaScript sees it; whether it ever was."""
        deadline = time.monotonic() + seconds
        while True:
            if self.js(f"!!({expression})"):
                return True
            if time.monotonic() > deadline:
                return False
            time.sleep(0.05)

    def open(self, url):
        self.call("Page.navigate", url=url)

    def type(self, text):
        """Types into whatever has the focus, as a keyboard would."""
        self.call("Input.insertText", text=text)

    def screenshot(self, path):
        data = self.call("Page.captureScreenshot", format="png", captureBeyondViewport=True)["data"]
        pathlib.Path(path).write_bytes(base64.b64decode(data))

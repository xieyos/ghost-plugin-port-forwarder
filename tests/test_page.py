"""Integration: the Tunnels tab of the page, as a user drives it, in headless Edge.

The page is served by the real port-forwarder.exe (standalone, a temporary data directory) and
the SSH tunnels reach the test SSH server, so each row goes the whole way: form, API, tunnels.json,
the running tunnel, api/state, page. What must NOT happen is checked as well: no secret in a file
or in the page, nothing rebuilt under the user's hands by a poll, no markup from a name.

usage: test_page.py --exe port-forwarder.exe --ssh-server pf_ssh_testserver.exe
                    [--require] [--shots DIR]

Exits 77 (Skipped) without Microsoft Edge, unless --require. --shots saves pictures of both tabs
and editors in both languages and colour schemes, to look at.
"""

import argparse
import json
import pathlib
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import page_driver

NO_WINDOW = 0x08000000
FRPC = "C:\\no such directory\\frpc.exe"
failures = 0


def check(ok, what):
    global failures
    if not ok:
        failures += 1
        print(f"FAIL {what}", flush=True)


def check_eq(got, want, what):
    check(got == want, f"{what}: got {got!r}, want {want!r}")


class Child:
    """A process whose output lines can be waited for."""

    def __init__(self, args):
        self.p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  creationflags=NO_WINDOW, encoding="utf-8", errors="replace")
        self.lines = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            self.lines.put(line.rstrip())

    def line(self, wanted, seconds=20):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                line = self.lines.get(timeout=0.2)
            except queue.Empty:
                if self.p.poll() is not None:
                    break
                continue
            if wanted(line):
                return line
        raise RuntimeError("a child process did not say what was expected of it")

    def stop(self):
        if self.p.poll() is None:
            self.p.terminate()
        self.p.wait(10)
        self.p.stdin.close()


class SshServer(Child):
    def __init__(self, exe, password):
        super().__init__([exe, "--password", password])
        try:
            self.info = json.loads(self.line(lambda s: s.startswith('{"port"')))
        except BaseException:
            self.stop()
            raise


# In the page: t(...) finds a tunnel's card by its name, posts records every write.
PRELUDE = """
window.T = {
  posts: [],
  q: s => document.querySelector(s),
  set(node, value) {
    if (typeof node === 'string') node = document.querySelector(node);
    if (node.type === 'checkbox') { if (node.checked !== value) node.click(); return; }
    node.value = value;
    node.dispatchEvent(new Event('input', { bubbles: true }));
    node.dispatchEvent(new Event('change', { bubbles: true }));
  },
  row(box, i) { return document.querySelector(box).children[i]; },
  put(box, i, values) {
    for (const [k, v] of Object.entries(values)) T.set(T.row(box, i).querySelector(`[data-f="${k}"]`), v);
  },
  card(name) {
    return [...document.querySelectorAll('#tunnelCards > article')]
      .find(c => c.querySelector('.t-name').textContent === name);
  },
  text(name) { const c = T.card(name); return c ? c.innerText : ''; },
  press(root, label) {
    const b = [...root.querySelectorAll('button')].find(x => x.textContent === label);
    if (!b) throw new Error('no button ' + label);
    if (b.disabled) throw new Error('disabled: ' + label);
    b.click();
  }
};
const realFetch = window.fetch;
window.fetch = (url, o) => {
  if (o && o.method === 'POST') T.posts.push({ url, body: JSON.parse(o.body) });
  return realFetch(url, o);
};
true
"""


class Rig:
    """The plugin on a fresh data directory, and its page in the browser."""

    def __init__(self, args, page):
        self.args = args
        self.page = page

    def __enter__(self):
        self.dir = tempfile.mkdtemp(prefix="pf_page_data_")
        self.plugin = None
        try:
            self.start()
        except BaseException:
            self.__exit__()
            raise
        return self

    def start(self):
        self.plugin = Child([self.args.exe, "--no-browser", "--data-dir", self.dir])
        self.url = self.plugin.line(lambda s: "Management page: " in s).split("Management page: ", 1)[1]
        self.load()

    def __exit__(self, *_):
        if self.plugin:
            self.plugin.stop()
        self.page.open("about:blank")
        shutil.rmtree(self.dir, ignore_errors=True)

    def load(self):
        self.page.open(self.url)
        ready = self.page.wait("document.readyState === 'complete' && !!document.querySelector('#mode')"
                               " && document.querySelector('#mode').textContent !== ''")
        check(ready, "the page shows the plugin's state")
        self.page.js(PRELUDE)
        self.page.js("T.q('#tab-tunnels').click()")

    def js(self, expression):
        return self.page.js(expression)

    def wait(self, expression, what, seconds=12):
        ok = self.page.wait(expression, seconds)
        check(ok, what)
        return ok

    def wait_text(self, name, part, seconds=12):
        if not self.page.wait(f"T.text({json.dumps(name)}).includes({json.dumps(part)})", seconds):
            check(False, f"{name!r} shows {part!r}; it shows: {self.js(f'T.text({json.dumps(name)})')!r}")

    def set(self, **values):
        for k, v in values.items():
            self.js(f"T.set('#{k}', {json.dumps(v)})")

    def put(self, box, i, **values):
        self.js(f"T.put('#{box}', {i}, {json.dumps(values)})")

    def click(self, selector):
        self.js(f"T.q({json.dumps(selector)}).click()")

    def press(self, name, label):
        self.js(f"T.press(T.card({json.dumps(name)}), {json.dumps(label)})")

    def saved(self, form):
        return self.wait(f"T.q('#{form}').hidden", f"{form} closes once it is saved; it says: "
                         + str(self.js(f"T.q('#{form} .error').textContent")))

    def form_error(self, form, part):
        self.wait(f"!T.q('#{form}').hidden && !T.q('#{form} .error[role]').hidden"
                  f" && T.q('#{form} .error[role]').textContent.includes({json.dumps(part)})",
                  f"{form} stays open and says {part!r}")

    def stored(self):
        path = pathlib.Path(self.dir, "tunnels.json")
        return json.loads(path.read_text("utf-8")) if path.exists() else {}

    def api(self, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        origin = "/".join(self.url.split("/")[:3])
        req = urllib.request.Request(self.url + path, data,
                                     {"Content-Type": "application/json", "Origin": origin})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=10) as r:
            return json.load(r)

    def files_with(self, needle):
        return [p.name for p in pathlib.Path(self.dir).rglob("*")
                if p.is_file() and needle.encode() in p.read_bytes()]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def add_ssh(rig, name, server, **fields):
    rig.click("#addSsh")
    rig.set(sName=name, sHost="127.0.0.1", sPort=str(server), sUser="me", **fields)


def ssh_from_form_to_connected(rig, args):
    """Add, the fingerprint question, connected; then an edit that keeps what was not touched."""
    password = "pw-31c9-never-on-disk"
    server = SshServer(args.ssh_server, password)
    try:
        listen, bind = free_port(), free_port()
        add_ssh(rig, "office", server.info["port"], sSecret=password)
        rig.click("#addForward")
        rig.put("sForwards", 0, port=str(listen), targetHost="intranet.example", targetPort="80")
        rig.click("#addForward")
        rig.put("sForwards", 1, dir="remote", port=str(bind), targetHost="127.0.0.1", targetPort="3000")
        rig.click("#sSave")
        rig.saved("sshEditor")
        rig.wait_text("office", "The server's fingerprint needs your confirmation")
        rig.wait_text("office", server.info["fingerprint"])
        rig.js("window.asked = T.card('office').querySelector('.t-hostkey button')")
        time.sleep(4.5)  # two polls
        check(rig.js("window.asked.isConnected && !window.asked.disabled"), "a poll leaves the question's button alone")
        # A double click is one answer: the second would be refused, and the page would say so.
        rig.js("(window.asked.click(), window.asked.click())")
        rig.wait_text("office", "Connected")
        check_eq(rig.js("T.posts.filter(p => p.url.endsWith('/hostkey/confirm')).length"), 1, "confirmations sent")
        rig.wait("T.card('office').querySelectorAll('.t-items .st-listening').length === 2", "both forwards listen")
        check(rig.js("!T.card('office').querySelector('.t-hostkey button')"), "the question is gone")

        tunnel = rig.stored()["ssh"][0]
        ids = [f["id"] for f in tunnel["forwards"]]
        check_eq([(f["dir"], f["target"]["port"]) for f in tunnel["forwards"]], [("local", 80), ("remote", 3000)],
                 "the stored forwards")
        check_eq(tunnel["forwards"][0]["listen"], {"addr": "127.0.0.1", "port": listen}, "the -L listener")
        check_eq(tunnel["forwards"][1]["bind"], {"addr": "127.0.0.1", "port": bind}, "the -R listener")
        check_eq(rig.files_with(password), [], "files that hold the password")

        rig.press("office", "Edit")
        check_eq(rig.js("[T.q('#sSecret').value, T.q('#sSecret').placeholder]"), ["", "Set; leave empty to keep it"],
                 "the password field of a stored tunnel")
        check(not rig.js(f"document.documentElement.outerHTML.includes({json.dumps(password)})"),
              "the page does not hold the password")
        # Polls must not disturb what is being typed.
        rig.js("T.q('#sName').focus(); T.q('#sName').select()")
        rig.page.type("office two")
        time.sleep(4.5)
        check_eq(rig.js("[document.activeElement.id, T.q('#sName').value, T.q('#sForwards').children.length]"),
                 ["sName", "office two", 2], "the open editor after two polls")
        rig.click("#sSave")
        rig.saved("sshEditor")
        rig.wait_text("office two", "Connected")
        check("secret" not in rig.js("T.posts.at(-1).body.auth"), "an untouched password is not sent")
        check_eq([f["id"] for f in rig.stored()["ssh"][0]["forwards"]], ids, "the forwards' ids after an edit")

        # A rule on the forward's port: the form names the conflict.
        rig.click("#tab-rules")
        rig.click("#addBtn")
        rig.set(fName="web", fListenPort=str(listen), fRemoteHost="example.com", fRemotePort="80")
        rig.js("T.q('#ruleForm').requestSubmit()")
        rig.wait("T.q('#formError').textContent === 'Another enabled rule or tunnel listens on this protocol and port'",
                 "the rule form says who listens there")
        rig.click("#cancelBtn")
        rig.click("#tab-tunnels")
    finally:
        server.stop()
    rig.wait_text("office two", "next try in ", 20)


def ssh_key_login(rig, args):
    """A key from a file; a new key takes the old one's passphrase away."""
    server = SshServer(args.ssh_server, "unused")
    try:
        key_file = pathlib.Path(rig.dir, "id_test")
        key_file.write_text(server.info["clientKeyEncrypted"], "utf-8", newline="\n")
        add_ssh(rig, "with key", server.info["port"], sAuth="key", sPass=server.info["passphrase"])
        check(rig.js("T.q('#sSecretRow').hidden && !T.q('#sKeyRow').hidden"), "a key's fields, not the password's")
        node = rig.page.call("Runtime.evaluate", expression="T.q('#sKeyFile')")["result"]["objectId"]
        rig.page.call("DOM.setFileInputFiles", files=[str(key_file)], objectId=node)
        rig.wait("T.q('#sKey').value.includes('PRIVATE KEY')", "the file's text is in the field")
        key_file.unlink()
        rig.click("#sSave")
        rig.saved("sshEditor")
        rig.wait("T.card('with key') && T.card('with key').querySelector('.t-hostkey button:not(:disabled)')",
                 "the question can be answered")
        rig.press("with key", "They match, confirm")
        rig.wait_text("with key", "Connected")
        check_eq(rig.js("[T.q('#sKey').value, T.q('#sPass').value, T.q('#sKeyFile').value]"), ["", "", ""],
                 "the closed form's secrets")

        rig.press("with key", "Edit")
        rig.set(sPass="only the passphrase")
        rig.click("#sSave")
        rig.saved("sshEditor")
        check_eq(rig.js("T.posts.at(-1).body.auth"), {"kind": "key", "passphrase": "only the passphrase"},
                 "a passphrase alone")
        rig.wait_text("with key", "The private key cannot be used")

        rig.press("with key", "Edit")
        rig.set(sKey=server.info["clientKey"])
        rig.click("#sSave")
        rig.saved("sshEditor")
        check_eq(rig.js("T.posts.at(-1).body.auth.passphrase"), "", "a new key without a passphrase clears the old one")
        rig.wait_text("with key", "Connected")
        check("passphraseRef" not in rig.stored()["ssh"][0]["auth"], "no passphrase is stored")
    finally:
        server.stop()


def another_fingerprint(rig, args):
    """The server's key changed: the only way on is to forget the saved one and look again."""
    first = SshServer(args.ssh_server, "pw")
    second = SshServer(args.ssh_server, "pw")
    try:
        rig.api("api/ssh", {"name": "moved", "server": {"host": "127.0.0.1", "port": first.info["port"]}, "user": "u",
                            "auth": {"kind": "password", "secret": "pw"}})
        rig.wait("T.card('moved') && T.card('moved').querySelector('.t-hostkey button:not(:disabled)')", "asked")
        rig.press("moved", "They match, confirm")
        rig.wait_text("moved", "Connected")
        # The saved fingerprint belongs to host:port, so the file is changed behind the plugin's back.
        rig.plugin.stop()
        known = pathlib.Path(rig.dir, "known_hosts.json")
        text = known.read_text("utf-8")
        check(first.info["fingerprint"] in text, "the confirmed fingerprint is saved")
        known.write_text(text.replace(first.info["fingerprint"], second.info["fingerprint"]), "utf-8")
        rig.start()
        rig.wait_text("moved", "The server's fingerprint is not the saved one")
        rig.wait_text("moved", first.info["fingerprint"])
        check_eq(rig.js("[...T.card('moved').querySelectorAll('.t-hostkey button')].map(b => b.textContent)"),
                 ["Remove the saved fingerprint"], "the only answer offered")
        rig.wait("!T.card('moved').querySelector('.t-hostkey button').disabled", "it can be pressed")
        rig.press("moved", "Remove the saved fingerprint")
        rig.wait_text("moved", "First connection to 127.0.0.1")
    finally:
        first.stop()
        second.stop()


def frp_forms(rig, _args):
    token, key = "tok-77d0-never-on-disk", "key-12fe-never-on-disk"
    rig.click("#addFrp")
    rig.set(pName="home", pHost="frps.example.com", pToken=token, pFrpc='"' + FRPC + '"')
    for i, (kind, extra) in enumerate([
            ("tcp", {"remotePort": "6000"}), ("udp", {"remotePort": "6001"}),
            ("http", {"domains": "a.example.com, b.example.com"}), ("https", {"subdomain": "www"}),
            ("stcp", {"secret": key}), ("xtcp", {"secret": key})]):
        rig.click("#addProxy")
        # Fields of other types are filled too and must not be sent.
        rig.put("pProxies", i, name=f"p-{kind}", type=kind, localPort=str(8000 + i),
                **{"remotePort": "7777", "domains": "", "subdomain": "", "secret": "", **extra})
    rig.click("#addVisitor")
    rig.put("pVisitors", 0, name="v", serverName="other", secret=key, port=str(free_port()))
    rig.click("#pSave")
    rig.saved("frpEditor")
    rig.wait_text("home", "frpc.exe was not found")
    stored = rig.stored()["frp"][0]
    check_eq(stored["frpcPath"], FRPC, "the path, without the quotes of 'Copy as path'")
    check_eq([sorted(set(p) - {"name", "type", "local", "secretRef"}) for p in stored["proxies"]],
             [["remotePort"], ["remotePort"], ["customDomains", "subdomain"], ["customDomains", "subdomain"], [], []],
             "each stored proxy's own fields")
    check_eq(stored["proxies"][2]["customDomains"], ["a.example.com", "b.example.com"], "the domains")
    check_eq((stored["visitors"][0]["serverName"], stored["visitors"][0]["lanAck"]), ("other", False), "the visitor")
    check_eq(rig.files_with(token) + rig.files_with(key), [], "files that hold a secret")

    # Renaming an stcp proxy: its key is found by the name, so it is asked for again.
    rig.press("home", "Edit")
    secret = "T.row('#pProxies', 4).querySelector('[data-f=secret]')"
    check_eq(rig.js(secret + ".placeholder"), "Set; leave empty to keep it", "a stored key")
    rig.put("pProxies", 4, name="renamed")
    check_eq(rig.js(secret + ".placeholder"), "", "a renamed proxy has no stored key")
    rig.click("#pSave")
    rig.form_error("frpEditor", "A password or key is needed")
    rig.put("pProxies", 4, secret="another key")
    rig.click("#pSave")
    rig.saved("frpEditor")
    check("token" not in rig.js("T.posts.at(-1).body"), "an untouched token is not sent")
    rig.press("home", "Edit")
    rig.set(pClearToken=True)
    rig.click("#pSave")
    rig.saved("frpEditor")
    check("tokenRef" not in rig.stored()["frp"][0], "the token is removed")

    # xtcp through a node is refused, and says why. Standalone the list offers only "direct".
    check_eq(rig.js("(T.press(T.card('home'), 'Edit'), [...T.q('#pEgress').options].filter(o => !o.disabled)"
                    ".map(o => o.value))"), ["direct"], "the egresses to choose standalone")
    # Beyond loopback: the warning shows, and the plugin wants it acknowledged.
    rig.put("pVisitors", 0, listenAddr="0.0.0.0")
    check(rig.js("!T.row('#pVisitors', 0).querySelector('.warn').hidden"), "the LAN warning shows")
    rig.click("#pSave")
    rig.form_error("frpEditor", "Listening beyond this computer")
    rig.js("T.row('#pVisitors', 0).querySelector('[data-f=lanAck]').click()")
    rig.click("#pSave")
    rig.saved("frpEditor")
    check_eq(rig.stored()["frp"][0]["visitors"][0]["lanAck"], True, "acknowledged")


def names_are_text_and_deleting_asks(rig, _args):
    name = "<img src=x onerror=window.pwned=1>"
    tunnel = {"name": name, "enabled": False, "frpcPath": FRPC, "server": {"host": "h.example"}}
    one = rig.api("api/frp", tunnel)["id"]
    rig.wait(f"T.card({json.dumps(name)})", "the tunnel is shown")
    check_eq(rig.js("[document.images.length, window.pwned === undefined]"), [0, True], "a name is only text")
    rig.press(name, "Delete")
    rig.press(name, "Cancel")
    check_eq(len(rig.stored()["frp"]), 1, "tunnels after Cancel")
    rig.press(name, "Delete")
    time.sleep(2.5)  # a poll does not answer the question
    rig.js(f"T.press(T.card({json.dumps(name)}), 'Delete')")
    rig.wait("document.querySelectorAll('#tunnelCards > article').length === 0 && !T.q('#noTunnels').hidden",
             "it is gone")
    check_eq(rig.stored()["frp"], [], "tunnels after Delete")

    two = rig.api("api/frp", tunnel)["id"]
    check(one != two, "another tunnel")
    rig.wait(f"T.card({json.dumps(name)})", "the second tunnel is shown")
    rig.press(name, "Edit")
    rig.api(f"api/frp/{two}/delete", {})
    rig.wait("document.querySelectorAll('#tunnelCards > article').length === 0", "deleted elsewhere")
    rig.click("#pSave")
    rig.form_error("frpEditor", "The tunnel does not exist")
    # One editor at a time, and a closed one forgets what was typed.
    rig.set(pToken="typed")
    rig.click("#addSsh")
    check_eq(rig.js("[T.q('#frpEditor').hidden, T.q('#sshEditor').hidden, T.q('#pToken').value]"), [True, False, ""],
             "the other editor")


def stopping_stops_the_tab(rig, _args):
    rig.js("T.q('#tab-tunnels').focus()")
    for key, tab in (("ArrowLeft", "tab-rules"), ("ArrowRight", "tab-tunnels")):
        rig.js(f"document.activeElement.dispatchEvent(new KeyboardEvent('keydown', {{ key: '{key}', bubbles: true }}))")
        check_eq(rig.js("[document.activeElement.id, document.querySelector('[role=tab][tabindex=\"0\"]').id]"), [tab, tab],
                 f"the tab after {key}")
    rig.api("api/frp", {"name": "one", "enabled": False, "frpcPath": FRPC, "server": {"host": "h.example"}})
    rig.wait("T.card('one')", "the tunnel is shown")
    rig.js("(T.q('#quitBtn').click(), T.q('#quitBtn').click())")
    rig.wait("document.body.classList.contains('stopped')", "stopped")
    check_eq(rig.js("[T.q('#addBtn'), T.q('#addSsh'), T.q('#addFrp')].map(b => b.disabled)"), [True, True, True],
             "nothing can be added to a stopped plugin")
    check_eq(rig.js("getComputedStyle(T.card('one').querySelector('button')).visibility"), "hidden", "a card's buttons")


def pictures(rig, args):
    out = pathlib.Path(args.shots)
    out.mkdir(parents=True, exist_ok=True)
    server = SshServer(args.ssh_server, "pw")
    try:
        rig.api("api/ssh", {"name": "公司跳板机", "server": {"host": "127.0.0.1", "port": server.info["port"]}, "user": "me",
                            "auth": {"kind": "password", "secret": "pw"},
                            "forwards": [{"dir": "local", "listen": {"addr": "127.0.0.1", "port": free_port()},
                                          "target": {"host": "intranet.example", "port": 80}}]})
        rig.api("api/frp", {"name": "家里", "frpcPath": FRPC, "server": {"host": "frps.example.com"}, "token": "t",
                            "proxies": [{"name": "ssh", "type": "tcp", "local": {"host": "127.0.0.1", "port": 22},
                                         "remotePort": 6000},
                                        {"name": "web", "type": "http", "local": {"host": "127.0.0.1", "port": 80},
                                         "customDomains": ["www.example.com"]}]})
        rig.wait("document.querySelectorAll('.fingerprint').length === 1", "shown")
        for scheme in ("light", "dark"):
            rig.page.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": scheme}])
            for width in (1000, 480):
                rig.page.call("Emulation.setDeviceMetricsOverride", width=width, height=900, deviceScaleFactor=1,
                              mobile=False)
                rig.js("T.q('#sCancel').click()")
                rig.page.screenshot(out / f"cards-{scheme}-{width}.png")
                rig.press("公司跳板机", rig.js("document.documentElement.lang === 'zh' ? '编辑' : 'Edit'"))
                rig.page.screenshot(out / f"ssh-{scheme}-{width}.png")
                rig.press("家里", rig.js("document.documentElement.lang === 'zh' ? '编辑' : 'Edit'"))
                rig.page.screenshot(out / f"frp-{scheme}-{width}.png")
                rig.js("T.q('#pCancel').click()")
    finally:
        server.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--ssh-server", required=True)
    ap.add_argument("--require", action="store_true")
    ap.add_argument("--shots")
    ap.add_argument("--lang", default="en-US")
    args = ap.parse_args()
    edge = page_driver.find_edge()
    if not edge:
        print("Microsoft Edge was not found")
        return 1 if args.require else 77
    rows = [pictures] if args.shots else [ssh_from_form_to_connected, ssh_key_login, another_fingerprint, frp_forms,
                                          names_are_text_and_deleting_asks, stopping_stops_the_tab]
    with page_driver.Page(edge, args.lang) as page:
        for row in rows:
            print(f"== {row.__name__.replace('_', ' ')}", flush=True)
            try:
                with Rig(args, page) as rig:
                    row(rig, args)
            except (page_driver.PageError, RuntimeError, OSError) as e:
                check(False, f"{row.__name__}: {e}")
        check_eq(page.errors, [], "uncaught errors in the page")
    print("all checks passed" if not failures else f"{failures} checks FAILED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

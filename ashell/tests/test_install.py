"""The install line end to end, as a-Shell runs it: install.sh piped into
dash against a local server (the build checked, a bad copy passed over for
the next host), the `sibootv` command it leaves, `sibootv update` onto a newer
build, and siboot V itself started from the command: its first-start list, its
page, a second `siboot` finding it, and `quit`.

    python3 -I tests/test_install.py"""

import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402

ASHELL = helpers.ROOT
sys.path.insert(0, ASHELL)
import build  # noqa: E402
import siboot  # noqa: E402


def make_build(version=None):
    """A zip of the package (with another VERSION when given) and its SHA-256."""
    d = tempfile.mkdtemp(prefix="siboot-build-")
    pkg = os.path.join(d, "siboot")
    shutil.copytree(build.PACKAGE, pkg, ignore=shutil.ignore_patterns("__pycache__"))
    if version:
        init = os.path.join(pkg, "__init__.py")
        with open(init, encoding="utf-8") as f:
            text = f.read()
        with open(init, "w", encoding="utf-8") as f:
            f.write(re.sub(r'^VERSION = "[^"]+"', 'VERSION = "%s"' % version, text, flags=re.M))
    saved = build.PACKAGE, build.OUT
    build.PACKAGE, build.OUT = pkg, os.path.join(d, "out", "siboot.zip")
    try:
        sha, _ = build.build()
        with open(build.OUT, "rb") as f:
            return f.read(), sha
    finally:
        build.PACKAGE, build.OUT = saved


def install_sh(sha, size=0):
    with open(build.INSTALL, encoding="utf-8") as f:
        text = re.sub(r"^SHA256=\w+$", "SHA256=" + sha, f.read(), flags=re.M)
    text = re.sub(r"^SIZE=\d+$", "SIZE=%d" % size, text, flags=re.M)
    return re.sub(r"^SIZE_MB=[0-9.]+$", "SIZE_MB=%.1f" % (size / 1000000), text, flags=re.M).encode()


class Site:
    """`ashell/install.sh` and `ashell/bin/siboot.zip` under each of `bases`
    (path prefixes), from a local server."""

    def __init__(self):
        self.files = {}
        files = self.files

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                data = files.get(self.path)
                self.send_response(200 if data is not None else 404)
                self.send_header("Content-Length", str(len(data or b"")))
                self.end_headers()
                self.wfile.write(data or b"")

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def publish(self, prefix, zip_bytes, sha):
        self.files[prefix + "/ashell/install.sh"] = install_sh(sha, len(zip_bytes))
        self.files[prefix + "/ashell/bin/siboot.zip"] = zip_bytes

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class InstallLine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.zip, cls.sha = make_build()
        cls.site = Site()
        cls.site.publish("", cls.zip, cls.sha)
        cls.site.publish("/bad", cls.zip[:-200] + b"\0" * 200, cls.sha)
        # `python3` in the script and the command is this Python (a-Shell's has the cryptography it needs).
        cls.bin = tempfile.mkdtemp(prefix="siboot-bin-")
        shim = os.path.join(cls.bin, "python3")
        with open(shim, "w") as f:
            f.write('#!/bin/sh\nexec "%s" "$@"\n' % sys.executable)
        os.chmod(shim, 0o755)

    @classmethod
    def tearDownClass(cls):
        cls.site.close()

    def env(self, home, base):
        e = {k: v for k, v in os.environ.items() if not k.startswith("SIBOOT_")}
        # a-Shell and a-Shell mini name themselves so; install.sh installs only there.
        e.update(HOME=home, SIBOOT_BASE=base, PATH=self.bin + os.pathsep + os.environ["PATH"], TERM_PROGRAM="a-Shell")
        return e

    def script(self):
        with open(build.INSTALL, "rb") as f:
            text = re.sub(rb"^SHA256=\w+$", b"SHA256=" + self.sha.encode(), f.read(), flags=re.M)
        text = re.sub(rb"^SIZE=\d+$", b"SIZE=%d" % len(self.zip), text, flags=re.M)
        return re.sub(rb"^SIZE_MB=[0-9.]+$", b"SIZE_MB=%.1f" % (len(self.zip) / 1000000), text, flags=re.M)

    def install(self, home, base):
        env = dict(self.env(home, base), SIBOOT_NO_START="1")
        return subprocess.run(["/bin/dash"], input=self.script(), capture_output=True, env=env, timeout=120)

    def test_the_install_line_opens_siboot(self):
        """curl … | sh installs siboot and starts it at once: its input is the
        pipe's end, and its page answers; Quit there ends it, and the line."""
        home = tempfile.mkdtemp(prefix="siboot-home-")
        os.makedirs(os.path.join(home, "Documents"))
        env = dict(self.env(home, self.site.url), SIBOOT_DEVICE="127.0.0.1:9")
        p = subprocess.Popen(["/bin/dash"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             env=env, text=True)
        p.stdin.write(self.script().decode())
        p.stdin.close()
        lines = []
        threading.Thread(target=lambda: [lines.append(l.rstrip("\n")) for l in p.stdout], daemon=True).start()
        try:
            for _ in range(200):
                if any("siboot V runs in this window." in l for l in lines):
                    break
                time.sleep(0.1)
            else:
                self.fail("siboot didn't start: %s" % lines)
            self.assertTrue(any("下次输入" in l and "sibootv" in l and "打开" in l for l in lines), lines)
            url = next(l for l in lines if l.startswith("http://127.0.0.1:"))
            self.assertIn(b"<title>siboot V</title>", urllib.request.urlopen(url, timeout=10).read())
            port = url.split(":")[2].split("/")[0]
            req = urllib.request.Request(url + "api/action", data=b'{"action":"quit"}', method="POST", headers={
                "Content-Type": "application/json", "Origin": "http://127.0.0.1:" + port})
            self.assertEqual(json.loads(urllib.request.urlopen(req, timeout=10).read()), {"ok": True})
            self.assertEqual(p.wait(20), 0)
        finally:
            if p.poll() is None:
                p.kill()

    def test_outside_a_shell_it_says_where_siboot_runs(self):
        home = tempfile.mkdtemp(prefix="siboot-home-")
        os.makedirs(os.path.join(home, "Documents"))
        env = dict(self.env(home, self.site.url), TERM_PROGRAM="Apple_Terminal")
        r = subprocess.run(["/bin/dash"], input=self.script(), capture_output=True, env=env, timeout=60)
        out = r.stdout.decode()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("siboot V 在 a-Shell 或 a-Shell mini 里运行", out)
        self.assertIn("curl -fsSL https://raw.githubusercontent.com/vaeann/siboot/%s/ashell/install.sh | sh"
                      % siboot.BRANCH, out)
        self.assertEqual(os.listdir(os.path.join(home, "Documents")), [], "nothing is written")

    def test_a_release_is_published_from_main(self):
        """A version in the works ("2.6.0-wip") installs and updates from a
        branch of its own, a release from main: install.sh and `siboot update`
        from the same one."""
        with open(build.INSTALL, encoding="utf-8") as f:
            branch = re.search(r"^BRANCH=(\S+)$", f.read(), re.M).group(1)
        self.assertEqual(branch, siboot.BRANCH)
        self.assertEqual(branch == "main", "-" not in siboot.VERSION, (branch, siboot.VERSION))

    def test_a_beta_comes_from_its_own_site(self):
        """`build.py --beta`: the short install line, the command and `siboot
        update` all go by the beta's site, with no SIBOOT_BASE."""
        site, folder = Site(), tempfile.mkdtemp(prefix="siboot-beta-")
        self.addCleanup(site.close)

        def publish(version):
            sha, _, _ = build.beta(site.url + "/", version, folder)
            for name in ("install.sh", "ashell/install.sh", "ashell/bin/siboot.zip", "ashell/CHANGELOG.md"):
                with open(os.path.join(folder, name), "rb") as f:
                    site.files["/" + name] = f.read()
            return sha

        def siboot_says(*args):
            r = subprocess.run([sys.executable, os.path.join(docs, "bin", "sibootv"), *args], capture_output=True, text=True,
                               env=env)
            return r.stdout + r.stderr

        with open(build.INSTALL, "rb") as f:
            before = f.read()
        publish("2.6.0-beta.1")
        home = tempfile.mkdtemp(prefix="siboot-home-")
        docs = os.path.join(home, "Documents")
        os.makedirs(docs)
        env = self.env(home, "")
        del env["SIBOOT_BASE"]
        script = site.files["/install.sh"]
        self.assertNotIn(b"githubusercontent.com/FrizzleM", b"\n".join(
            l for l in script.splitlines() if not l.startswith(b"#")))
        out = subprocess.run(["/bin/dash"], input=script, capture_output=True, timeout=60,
                             env=dict(env, TERM_PROGRAM="Apple_Terminal")).stdout.decode()
        self.assertIn("curl -fsSL %s/install.sh | sh" % site.url, out)
        out = subprocess.run(["/bin/dash"], input=script, capture_output=True, timeout=60,
                             env=dict(env, SIBOOT_NO_START="1")).stdout.decode()
        self.assertIn("安装完成", out)
        self.assertNotIn("is installed", out)
        self.assertIn("siboot V 2.6.0-beta.1 is the newest.", siboot_says("update"))
        sha = publish("2.6.0-beta.2")
        self.assertIn("Updated to 2.6.0-beta.2.", siboot_says("update"))
        self.assertEqual(siboot_says("--version").strip(), "siboot V 2.6.0-beta.2")
        os.remove(os.path.join(docs, ".siboot", "app", "siboot-%s.zip" % sha[:16]))
        self.assertIn("curl -fsSL %s/install.sh | sh" % site.url, siboot_says())
        with open(build.INSTALL, "rb") as f:
            self.assertEqual(f.read(), before, "siboot's own install.sh stays as it is")
        self.assertEqual(siboot.BETA, "", "no other build is a beta")

    def test_only_what_a_shell_runs(self):
        """No heredoc (cat, an a-Shell command, read the terminal instead and
        the line hung on an iPhone), no command substitution, no exit or cd."""
        with open(build.INSTALL, encoding="utf-8") as f:
            code = [l for l in f.read().splitlines() if not l.lstrip().startswith("#")]
        for line in code:
            for bad in ("<<", "$(", "`"):
                self.assertNotIn(bad, line)
            self.assertNotRegex(line, r"^\s*(exit|cd)\b")
        # Chinese said by check.py printed as mojibake on Ann's iPhone
        # (2026-12-30, again 2027-01-01): its lines stay ASCII, carry no
        # escapes, and print nothing; the shell says each step. And no
        # Chinese after a variable in any line the shell says (the same
        # mojibake, 2027-01-01): a version rides as printf's argument.
        for line in code:
            if "$" in line:
                self.assertFalse(any("\u4e00" <= c <= "\u9fff" for c in line.split("$", 1)[1]), line)
        writing = False
        for line in code:
            if "printf '%s" in line:
                writing = True
            if writing:
                self.assertTrue(line.isascii(), line)
                self.assertNotIn("\\u", line)
                self.assertNotIn("print(", line)
            if 'check.py"' in line or 'dl.py"' in line:
                writing = False

    def test_installs_checks_and_falls_over_to_the_next_copy(self):
        home = tempfile.mkdtemp(prefix="siboot-home-")
        os.makedirs(os.path.join(home, "Documents"))
        r = self.install(home, self.site.url + "/bad " + self.site.url)
        out = r.stdout.decode()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("not the build", out)  # a bad copy is passed over in silence
        self.assertIn("正在下载", out)
        # Two progress lines, redrawn in place (Ann, 2027-01-02): the
        # size on the words' line, the bar under it, then the full
        # bar at 100% and the size stepped up to and rewritten.
        mb = "%.1f" % (len(self.zip) / 1000000)
        self.assertIn("正在下载 0.0 / %s MB\n [░░░░░░░░░░]   0%%" % mb, out)
        self.assertIn("\r [██████████] 100%%\033[1A\r\033[11C%s / %s MB\033[1B\r" % (mb, mb), out)
        self.assertIn("安装完成", out)
        self.assertIn("下次输入", out)
        self.assertIn("sibootv", out)
        docs = os.path.join(home, "Documents")
        self.assertFalse(os.path.exists(os.path.join(docs, ".siboot", "install")))
        app = os.path.join(docs, ".siboot", "app")
        with open(os.path.join(app, "current")) as f:
            self.assertEqual(f.read(), "siboot-%s.zip" % self.sha[:16])
        command = os.path.join(docs, "bin", "sibootv")
        self.assertTrue(os.access(command, os.X_OK))
        r = subprocess.run([sys.executable, command, "--version"], capture_output=True, text=True,
                           env=self.env(home, self.site.url))
        self.assertEqual(r.stdout.strip(), "siboot V %s" % build.version())

        # Nothing that matches: nothing installed, and said so.
        empty = tempfile.mkdtemp(prefix="siboot-home-")
        os.makedirs(os.path.join(empty, "Documents"))
        r = self.install(empty, self.site.url + "/bad " + self.site.url + "/none")
        self.assertNotIn("No answer", r.stdout.decode())
        self.assertIn("下载失败", r.stdout.decode())
        self.assertIn("再粘贴一次安装命令", r.stdout.decode())
        self.assertFalse(os.path.exists(os.path.join(empty, "Documents", "bin", "sibootv")))

        # `sibootv update`: the newest, then a newer build in its place.
        r = subprocess.run([sys.executable, command, "update"], capture_output=True, text=True,
                           env=self.env(home, self.site.url))
        self.assertIn("siboot V %s is the newest." % build.version(), r.stdout)
        newer, newer_sha = make_build("9.9.9")
        site = Site()
        try:
            site.publish("", newer, newer_sha)
            r = subprocess.run([sys.executable, command, "update"], capture_output=True, text=True,
                               env=self.env(home, site.url))
            self.assertIn("Updated to 9.9.9.", r.stdout, r.stderr)
        finally:
            site.close()
        self.assertEqual(sorted(os.listdir(app)), ["current", "siboot-%s.zip" % newer_sha[:16]])
        r = subprocess.run([sys.executable, command, "--version"], capture_output=True, text=True,
                           env=self.env(home, self.site.url))
        self.assertEqual(r.stdout.strip(), "siboot V 9.9.9")

    def test_siboot_runs_from_the_command(self):
        home = tempfile.mkdtemp(prefix="siboot-home-")
        os.makedirs(os.path.join(home, "Documents"))
        self.assertEqual(self.install(home, self.site.url).returncode, 0)
        command = os.path.join(home, "Documents", "bin", "sibootv")
        env = self.env(home, self.site.url)
        env["SIBOOT_DEVICE"] = "127.0.0.1:9"        # no iPhone: nothing is dialled
        p = subprocess.Popen([sys.executable, "-u", command], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, env=env, text=True)
        lines = []

        def read():
            for line in p.stdout:
                lines.append(line.rstrip("\n"))

        threading.Thread(target=read, daemon=True).start()

        def wait_for(text, seconds=20):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                if any(text in l for l in lines):
                    return
                time.sleep(0.1)
            self.fail("no %r in %s" % (text, lines))

        try:
            wait_for("Press Return to open siboot V.")
            self.assertTrue(all(len(re.sub(r"\x1b\[[0-9;]*m", "", l)) <= 34 for l in lines), lines)
            p.stdin.write("\n")
            p.stdin.flush()
            wait_for("siboot V runs in this window.")
            url = next(l for l in lines if l.startswith("http://127.0.0.1:"))
            page = urllib.request.urlopen(url, timeout=10).read()
            self.assertIn(b"<title>siboot V</title>", page)
            state = json.loads(urllib.request.urlopen(url + "api/state", timeout=10).read())
            self.assertEqual(state["version"], build.version())
            # A second `sibootv` (another window) finds it.
            r = subprocess.run([sys.executable, command], capture_output=True, text=True, env=env, timeout=30)
            self.assertIn("siboot V is running already.", r.stdout)
            self.assertIn(url, r.stdout)
            p.stdin.write("\n\nlog\n")
            p.stdin.flush()
            wait_for("siboot V " + build.version() + " starting on port")
            p.stdin.write("quit\n")
            p.stdin.flush()
            self.assertEqual(p.wait(20), 0)
            wait_for("siboot V closed. Type sibootv to open it again.")
        finally:
            if p.poll() is None:
                p.kill()


if __name__ == "__main__":
    unittest.main()

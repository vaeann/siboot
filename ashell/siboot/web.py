"""siboot's page, full screen over a-Shell (bridge.py) or in a-Shell's own
browser: siboot serves it on this iPhone's loopback and opens it there
(main.py).

The page reads siboot's state (`api/state`), sends what's tapped
(`api/action`), uploads an IPA picked from Files (`api/upload`), and reads
the log (`api/log`). Its art is SideInstaller's (`assets/`).

How the page is kept to this iPhone, and to itself:

* Every path starts with 128 random bits, kept from run to run (the key).
  Any app on the iPhone, and any website open in Safari, can reach a
  loopback port, but none can guess the key.
* The listener takes connections on 127.0.0.1 alone, and the Host header
  must name the loopback and this port: no DNS rebinding.
* A POST must come from this page's own origin when the browser names one,
  and an action must be JSON, so a form on another site can't send one.
* The page loads its scripts from nowhere else, can't be framed and sends no
  referrer: its address carries the key. Pictures may come from the
  sources' own https addresses (their apps' icons).
* What's typed (an Apple ID's password, a code) goes to the question that
  asked for it and no further: it's never part of the state sent back.

iOS takes a suspended app's sockets: a listener that stops answering is made
again on the same port (`Web.watch`, BariStore's), and the page, which keeps
polling, goes on by itself.

a-Shell's browser opens no other app and offers no share sheet or
clipboard to the page: siboot does those for it (`openurl`, the Files
app's siboot folder, `pbcopy`; ashell.py)."""

import base64
import binascii
import json
import os
import pkgutil
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import app as app_mod
from . import ashell, catalog, devicekind, state
from . import log as log_mod
from .apple import anisette
from .device import wireguard
from .log import line as log

CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; "
       "img-src 'self' data: https:; media-src 'self' blob: mediastream:; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")
# SideInstaller's art.
ART = ("SibootLogo", "AppLogo", "SideStoreLogo", "LiveContainerLogo", "MadeiraLogo", "AltStoreLogo", "AppsLogo",
       "CertsLogo", "EntitlementsLogo", "JITLogo", "PairingLogo", "SourcesLogo", "DownloadsLogo")
HEAD_WAIT = 15      # a request's head must come this soon (browsers open connections ahead of need)
BODY_WAIT = 60      # an upload that sends nothing for this long has stopped
PIECE = 4 << 20
# Links the page may hand to iOS (`open_url`): the apps siboot installs and
# hands over to, Settings' Shortcuts and web pages (About's credits, the
# App Store).
OPENABLE = ("sideinstaller://", "sidestore://", "livecontainer://", "altstore-classic://", "shortcuts://",
            "https://")
# What the page may save in the Files app's siboot folder.
SAVABLE = (".plist", ".p12")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        # a-Shell's browser drops a request it no longer needs (a poll cut
        # short when a-Shell goes to the background): no traceback for that.
        import sys
        e = sys.exc_info()[1]
        if not isinstance(e, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, socket.timeout,
                              TimeoutError)):
            log("web: %s" % e)


def percent_decode(text):
    """`%XX` decoded (a `+` stays a `+`: SideStore encodes base64's)."""
    out, b, i = bytearray(), text.encode("utf-8", "replace"), 0
    hexdigits = b"0123456789abcdefABCDEF"
    while i < len(b):
        if b[i] == 0x25 and i + 2 < len(b) and b[i + 1] in hexdigits and b[i + 2] in hexdigits:
            out.append(int(b[i + 1:i + 3], 16))
            i += 3
        else:
            out.append(b[i])
            i += 1
    return bytes(out)


def certificate_link(query):
    """The .p12 and password in SideStore's callback, `data=<base64,
    percent-encoded>&password=<as it is>`: the password comes last and may
    hold an `&`. None when there's no certificate in it."""
    at = query.find("password=")
    if at >= 0 and (at == 0 or query[at - 1] == "&"):
        fields, password = query[:at], query[at + len("password="):]
    else:
        fields, password = query, ""
    data = next((f[len("data="):] for f in fields.split("&") if f.startswith("data=")), None)
    if data is None:
        return None
    try:
        text = "".join(percent_decode(data).decode("utf-8").split())
    except UnicodeDecodeError:
        return None
    p12 = None
    for attempt in (lambda: base64.b64decode(text, validate=True),
                    lambda: base64.b64decode(text.rstrip("=") + "=" * (-len(text.rstrip("=")) % 4), validate=True),
                    lambda: base64.urlsafe_b64decode(text)):
        try:
            p12 = attempt()
            break
        except (binascii.Error, ValueError):
            continue
    if p12 is None or not 64 < len(p12) < 64 * 1024:
        return None
    return p12, percent_decode(password).decode("utf-8", "replace")


CERTIFICATE_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>siboot V</title>
<style>body{font:17px -apple-system,system-ui,sans-serif;margin:0;padding:48px 24px;text-align:center;
color:#111;background:#f2f2f7}@media(prefers-color-scheme:dark){body{color:#eee;background:#000}}
h1{font-size:22px}a{color:#2669ed}</style></head><body><h1>siboot V 已收到 SideStore 的证书</h1>
<p>回到 %s：siboot V 用它签名之前，会先在那里询问你。</p>
<p><a href="/%s/#certs">在此打开 siboot V</a></p></body></html>"""


def page():
    """web.html, with the saved theme and the colors picked in Settings on
    its <html>: the first thing it draws is in them already, no mist flash
    before state."""
    s = state.settings()
    theme = s["theme"]
    scheme, colour = {"warm": ("dark", "#241a1e"), "cocoa": ("dark", "#2a1e1a")}.get(
        theme, ("light", "#f7eef1"))
    page = pkgutil.get_data(__package__, "web.html").decode("utf-8")
    for lang in ("zh-Hans", "en"):
        page = page.replace('<html lang="%s">' % lang,
                            '<html lang="%s" data-theme="%s" data-colors="%s,%s">'
                            % (lang, theme, s["main_color"], s["secondary_color"]), 1)
    page = page.replace('<meta name="color-scheme" content="light">',
                        '<meta name="color-scheme" content="%s">' % scheme, 1)
    page = page.replace('<meta name="theme-color" content="#f7eef1">',
                        '<meta name="theme-color" content="%s">' % colour, 1)
    return page.encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"       # every answer closes its connection
    timeout = HEAD_WAIT

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body=b"", kind="text/plain", cache="no-store", extra=()):
        body = body.encode() if isinstance(body, str) else body
        try:
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, socket.timeout, TimeoutError):
            pass

    def _json(self, value):
        self._send(200, json.dumps(value), "application/json")

    def _ours(self):
        port = self.server.web.port
        return ("127.0.0.1:%d" % port, "localhost:%d" % port)

    def _route(self):
        """(route, query) for a request with the page's key, else None (and
        the answer sent)."""
        web = self.server.web
        if (self.headers.get("Host") or "") not in self._ours():
            self._send(403)
            return None
        rest = self.path.lstrip("/")
        key, slash, route = rest.partition("/")
        if key != web.key:
            self._send(404)
            return None
        if not slash:
            # The page's address without its last '/': the page's own
            # addresses are relative to it.
            self._send(301, extra=[("Location", "/%s/" % web.key)])
            return None
        route, _, query = ("/" + route).partition("?")
        return route, query

    def _body(self, most):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = most + 1
        if n > most:
            self._send(413)
            return None
        self.connection.settimeout(BODY_WAIT)
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        r = self._route()
        if r is None:
            return
        route, query = r
        web = self.server.web
        app = web.app
        if route in ("/", "/api/state"):
            web.page_seen = time.time()     # the page's heartbeat (`Web._page_alive`)
        if route == "/":
            # The page loads: in the fallback its web view is found now, so
            # the navigator bar is hidden over it (bridge.py). Off the
            # answer's thread: the bridge waits on a-Shell's main thread.
            bridge = self.server.web.bridge
            if bridge is not None and bridge.own is None:
                threading.Thread(target=bridge.start, args=(web.url(),), daemon=True, name="bridge").start()
            return self._send(200, page(), "text/html; charset=utf-8")
        if route.startswith("/assets/"):
            name = route[len("/assets/"):].removesuffix(".png")
            if name not in ART:
                return self._send(404)
            return self._send(200, pkgutil.get_data(__package__, "assets/%s.png" % name), "image/png",
                              "no-store")
        if route == "/certificate":
            # SideStore's answer to sidestore://certificate?callback_template=…,
            # opened in Safari while the Picture in Picture keeps siboot
            # running: checked as a task, and nothing changes until the user
            # says yes to its popup, back in a-Shell.
            got = certificate_link(query)
            if got is None:
                app.note_failure("certs", "使用 SideStore 的证书",
                                 "SideStore 的回复里没有 siboot V 能读取的证书。")
            elif not app.spawn_task("certs", "正在检查 SideStore 的证书",
                                    lambda a: a.use_certificate(got[0], got[1])):
                app.note_failure("certs", "使用 SideStore 的证书", app_mod.BUSY)
            return self._send(200, CERTIFICATE_PAGE % (ashell.app_name(), web.key), "text/html; charset=utf-8")
        if route == "/api/state":
            return self._json(app.snapshot())
        if route == "/api/ping":
            return self._json({"siboot": True, "boot": app_mod.boot_id(), "busy": app.busy()})
        if route == "/api/log":
            text = state.read_text("siboot.log")
            return self._send(200, "".join(l + "\n" for l in text.splitlines()[-400:]), "text/plain; charset=utf-8")
        self._send(404)

    def do_POST(self):
        r = self._route()
        if r is None:
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin not in ["http://" + h for h in self._ours()]:
            return self._send(403)
        route, _ = r
        app = self.server.web.app
        if route in ("/api/visible", "/api/use"):
            self.server.web.page_seen = time.time()
        if route == "/api/upload":
            return self._json(self._upload(app))
        if route in ("/api/hidden", "/api/visible"):
            # The page went hidden (a beacon) or came back: another app came
            # in front (ashell.open_url), and 后台保活 starts/stops. The body
            # is the page's stamp, so a word overtaken on the way is ignored.
            try:
                at = float(self._body(1 << 10) or 0)
            except ValueError:
                at = 0.0
            (app.page_hidden if route == "/api/hidden" else app.page_visible)(at)
            return self._send(204)
        if route == "/api/use":
            self._body(1 << 10)
            return self._json({})
        body = self._body(1 << 20)
        if body is None:
            return
        if route == "/api/action" and (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() == \
                "application/json":
            try:
                request = json.loads(body or b"null")
            except ValueError:
                request = None
            return self._json(action(app, request if isinstance(request, dict) else {}, self.server.web))
        self._send(404)

    def _upload(self, app):
        """An IPA picked from Files: written to downloads/Custom.part a few MB
        at a time (never all in memory), then read for what it is, and kept
        in place of the last import when it's an app (App.set_custom)."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0:
            return {"ok": False, "message": "文件是空的。"}
        if app.busy():
            return {"ok": False, "message": app_mod.BUSY}
        d = catalog.downloads_dir()
        os.makedirs(d, exist_ok=True)
        part = os.path.join(d, app_mod.CUSTOM_PART)
        self.connection.settimeout(BODY_WAIT)
        received, failure = 0, None
        with open(part, "wb") as f:
            while received < n:
                try:
                    piece = self.rfile.read(min(PIECE, n - received))
                except OSError:
                    piece = b""
                if not piece:
                    failure = "上传在完成之前中断了。"
                    break
                try:
                    f.write(piece)
                except OSError:
                    failure = "无法保存文件（%s 存储空间满了吗？）。" % devicekind.word()
                    break
                received += len(piece)
        if failure is None and not catalog.is_zip(part):
            failure = "那个文件不是 IPA。"
        if failure:
            os.remove(part)
            return {"ok": False, "message": failure}
        # The last import, if still uninstalled, is kept with the downloads
        # before this one takes its place (set_custom reads the new file
        # first and only then replaces Custom.ipa).
        app.rescue_custom()
        try:
            return {"ok": True, "custom": app.set_custom(part)}
        except Exception as e:
            return {"ok": False, "message": str(e)}


class Web:
    """The page's server at 127.0.0.1:`port`, under `key`."""

    every, late = 1, 8      # watch: seconds between checks; a check this late means a-Shell was stopped
    page_dead, page_grace = 15, 2   # no page heartbeat this long: white; after a stop, this long to answer

    def __init__(self, app, port, key, on_quit, bridge=None):
        self.app, self.port, self.key, self.quit = app, port, key, on_quit
        self.bridge = bridge
        self.server = None
        self.stopped = threading.Event()
        self.page_seen = 0.0    # when the page last asked (it polls state every 0.6–5 s)
        self.resumed = 0.0      # when watch last found a-Shell had been stopped

    def url(self):
        return "http://127.0.0.1:%d/%s/" % (self.port, self.key)

    def start(self):
        """Raises OSError when the port can't be taken."""
        self.server = Server(("127.0.0.1", self.port), Handler)
        self.server.web = self
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.5}, daemon=True,
                         name="web").start()

    def stop(self):
        self.stopped.set()
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()

    def answers(self):
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=1) as s:
                s.sendall(("GET /%s/api/ping HTTP/1.0\r\nHost: 127.0.0.1:%d\r\n\r\n" % (self.key, self.port)).encode())
                return s.recv(16).startswith(b"HTTP/1.0 200")
        except OSError:
            return False

    def watch(self):
        """Asks its own address every second; two misses in a row make the
        listener again (iOS takes a suspended app's sockets), and the first
        miss right after a-Shell was stopped does too, so a white page is
        back in about two seconds. Gaps from a stopped a-Shell don't count
        as misses before that first check."""
        misses, last = 0, time.time()
        while not self.stopped.wait(self.every):
            just_resumed = time.time() - last > self.late
            if just_resumed:
                misses = 0          # late by far: a-Shell was stopped; judge from now on
                self.resumed = time.time()
            answered = self.answers()
            last = time.time()      # after the check: one that hung is not a gap
            if answered:
                misses = 0
            else:
                misses += 1
                log("web: the page's address didn't answer (%d)" % misses)
                if misses >= 2 or just_resumed:
                    log("web: making the page's listener again")
                    try:
                        self.server.shutdown()
                        self.server.server_close()
                    except OSError:
                        pass
                    for _ in range(20):
                        try:
                            self.start()
                            break
                        except OSError:
                            time.sleep(0.5)
                    misses = 0
            self._page_alive()

    def _page_alive(self):
        """The page white after long in the background (iOS killed its web
        process; a-Shell and siboot live on): its polling stops, and the
        bridge loads its address again. State and tasks are siboot's, so
        nothing is lost. A page just back in front polls at once, so after
        a-Shell was stopped it is given `page_grace` before it is judged;
        one that never loaded is not judged at all. Trying counts as seen,
        so a page that stays dead is retried every `page_dead`, not every
        check."""
        now = time.time()
        if not self.page_seen or now - self.page_seen < self.page_dead or now - self.resumed < self.page_grace:
            return
        self.page_seen = now
        if self.bridge is not None and self.bridge.reload_page():
            log("页面：白屏已自动重载")


def _s(r, k):
    v = r.get(k)
    return v if isinstance(v, str) else ""


def _index(r, k):
    v = r.get(k)
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def reply(started_or_error):
    """A task started (True) or refused (False: busy), or an error (str)."""
    if started_or_error is True:
        return {"ok": True}
    return {"ok": False, "message": app_mod.BUSY if started_or_error is False else started_or_error}


def sidestore_certificate_link(web):
    """SideStore's certificate export, asked to answer to this page's
    /certificate (`$(BASE64_CERT)` and `$(PASSWORD)` are SideStore's)."""
    back = "http://127.0.0.1:%d/%s/certificate?data=$(BASE64_CERT)&password=$(PASSWORD)" % (web.port, web.key)
    return "sidestore://certificate?callback_template=" + app_mod.percent_encode(back)


def action(app, r, web):
    """What a tap on the page asks for. Long work runs as a task, and the page
    follows it in the state."""
    a = _s(r, "action")
    if a not in ("answer", "check", "bridge_bar"):
        log("page: %s" % a)
    ok = {"ok": True}
    # `auto`: the page's own load as a tool's page opens, not a tap.
    task = lambda tool, title, job: reply(app.spawn_task(tool, title, job, quiet=r.get("auto") is True))
    try:
        if a == "choose":
            app.choose_build(catalog.from_key(_s(r, "build")) or catalog.SIDEINSTALLER,
                             catalog.NIGHTLY if _s(r, "channel") == catalog.NIGHTLY else catalog.STABLE)
            return ok
        if a == "version":
            app.choose_version(_index(r, "index"))
            return ok
        if a == "load_versions":
            app.load_versions()
            return ok
        if a == "install":
            app.start_install()
            return ok
        if a == "cancel":
            app.cancel_install()
            return ok
        if a == "cancel_task":
            app.cancel_task()
            return ok
        if a == "dismiss":
            app.dismiss()
            return ok
        if a == "answer":
            value = r.get("value")
            return {"ok": app.answer(_index(r, "id") or 0, value)}
        if a == "custom_kept":
            return {"ok": True, "message": app.custom_kept(_s(r, "file"))}
        if a == "custom_link":
            url = _s(r, "url").strip()
            return task("install", "正在下载 IPA", lambda x: x.custom_from_link(url))
        if a == "apps":
            return task("apps", "正在读取 " + devicekind.word(), lambda x: x.load_apps())
        if a == "refresh":
            only = r.get("bundle_id") if isinstance(r.get("bundle_id"), str) else None
            return task("apps", "正在刷新", lambda x: x.refresh(only))
        if a == "delete_app":
            bid = _s(r, "bundle_id")
            return task("apps", "正在删除", lambda x: x.delete_app(bid))
        if a == "certs":
            return task("certs", "正在读取证书", lambda x: x.load_certs())
        if a == "revoke":
            serial = _s(r, "serial")
            return task("certs", "正在吊销", lambda x: x.revoke(serial))
        if a == "export_cert":
            return {"ok": True, "file": app.export_certificate(_s(r, "password"))}
        if a == "import_cert":
            # A wrong password is answered here, with its popup still open.
            key = app.open_certificate(_s(r, "data"), _s(r, "password"))
            return task("certs", "正在导入证书", lambda x: x.import_certificate(key))
        if a == "sidestore_certificate":
            if not app.open_app(sidestore_certificate_link(web)):
                return {"ok": False, "message": "SideStore 没有打开。它安装了吗？"}
            return ok
        if a == "targets":
            return task("pairing", "正在扫描", lambda x: x.load_targets())
        if a == "write_pairing":
            only = r.get("bundle_id") if isinstance(r.get("bundle_id"), str) else None
            return task("pairing", "正在写入配对", lambda x: x.write_pairing(only))
        if a == "import_pairing":
            return {"ok": True, "message": app.import_pairing(_s(r, "name"), _s(r, "data"))}
        if a == "export_pairing":
            return {"ok": True, "file": app.export_pairing()}
        if a == "pair_again":
            return task("pairing", "正在配对", lambda x: x.pair_again())
        if a == "app_ids":
            return task("entitlements", "正在读取 App ID", lambda x: x.load_app_ids())
        if a == "capabilities":
            app_id = _s(r, "app_id")
            caps = [c for c in r.get("capabilities") or [] if isinstance(c, str)] \
                if isinstance(r.get("capabilities"), list) else []
            return task("entitlements", "正在询问 Apple", lambda x: x.add_capabilities(app_id, caps))
        if a == "jit_apps":
            return task("jit", "正在读取应用", lambda x: x.load_jit_apps())
        if a == "lc_apps":
            return task("jit", "正在读取 LiveContainer", lambda x: x.load_lc_apps())
        if a == "jit":
            bid, name, script = _s(r, "bundle_id"), _s(r, "name"), _s(r, "script") or None
            if r.get("lc") is True:
                return task("jit", "为 %s 启用 JIT" % name, lambda x: x.enable_jit_lc(bid, script))
            return task("jit", "为 %s 启用 JIT" % name, lambda x: x.enable_jit(bid, name, script))
        if a == "settings":
            # Tools › JIT's script per app, Settings' switch and colors (state.settings).
            state.save_settings(r.get("settings") if isinstance(r.get("settings"), dict) else {})
            app.keepalive_sync()   # the 后台保活 switch going off stops a hold at once
            return ok
        if a == "sources_refresh":
            app.refresh_catalog()
            return ok
        if a == "add_source":
            app.add_source(_s(r, "url"))
            return ok
        if a == "remove_source":
            app.remove_source(_s(r, "url"))
            return ok
        if a == "source_history":
            return {"ok": True, "versions": app.source_history(_s(r, "key"))}
        if a == "source_get":
            key, url = _s(r, "key"), _s(r, "url")
            return task("install", "正在从软件源下载", lambda x: x.source_download(key, url))
        if a == "sign_out":
            app.sign_out()
            return ok
        if a == "forget_team":
            app.forget_team()
            return ok
        if a == "forget_pairing":
            app.forget_pairing()
            return ok
        if a == "anisette":
            anisette.choose(_s(r, "url"))
            return ok
        if a == "delete_download":
            catalog.delete_kept(_s(r, "file"))
            return ok
        if a == "delete_log":
            # Not logged after: the page shows the log empty, and a line
            # about the delete would be the one line left in it. (The
            # "page: delete_log" above is written before, so it goes too.)
            log_mod.clear()
            return ok
        if a in ("devmode_show", "devmode_on"):
            on = a == "devmode_on"
            return task("settings", "开发者模式", lambda x: x.developer_mode(on))
        if a == "check":
            if r.get("now") is True:
                # Check connection: direct first, answered when it's done.
                return dict(ok=True, **app.check_connection())
            app.check_network(r.get("backup") is True)
            return ok
        if a == "mobile_note":
            app.mobile.close_note()
            return ok
        if a == "home_screen":
            # The Shortcut way (Ann's pick over a profile): open Shortcuts
            # so the user builds the one-action shortcut the page describes.
            return {"ok": app.open_app("shortcuts://")}
        if a == "save_icon":
            # The Home Screen shortcut's icon, saved where Files shows it
            # so it can be picked in Shortcuts' Add to Home Screen.
            path = os.path.join(state.exports(), "siboot V 图标.png")
            with open(path, "wb") as f:
                f.write(pkgutil.get_data(__package__, "assets/SibootLogo.png"))
            return {"ok": True, "message": "图标已保存到「文件」：%s › %s › siboot"
                                           % (devicekind.mine(), ashell.app_name())}
        if a == "ignore_update":
            app.ignore_update()
            return ok
        if a == "update":
            return task("about", "正在检查更新", lambda x: x.update_siboot())
        if a == "open_url":
            url = _s(r, "url")
            if not url.startswith(OPENABLE):
                return {"ok": False, "message": "siboot V 不打开那个链接。"}
            return {"ok": app.open_app(url)}
        if a == "copy":
            return {"ok": ashell.copy(_s(r, "text"))}
        if a == "save_file":
            return {"ok": True, "message": save_file(_s(r, "name"), _s(r, "data"))}
        if a == "save_wireguard":
            path = wireguard.write_config(state.exports())
            log("loopback: %s saved for WireGuard" % os.path.basename(path))
            return {"ok": True, "message": "已保存到「文件」：%s › %s › siboot › %s"
                                           % (devicekind.mine(), ashell.app_name(), os.path.basename(path))}
        if a == "bridge_bar":
            # The page's size changed: SwiftUI may have shown the navigator
            # bar again over a-Shell's browser (bridge.py's fallback).
            bridge = web.bridge
            return {"ok": True, "hidden": bool(bridge and bridge.hide_nav())}
        if a == "quit":
            log("quit from the page")
            threading.Thread(target=lambda: (time.sleep(0.3), web.quit()), daemon=True).start()
            return ok
        return {"ok": False, "message": "siboot V 不认识“%s”。" % a}
    except Exception as e:
        return {"ok": False, "message": app_mod.words(e)}


def save_file(name, data):
    """A file the page can't hand over (a-Shell's browser has no share sheet):
    saved where the Files app shows it."""
    name = os.path.basename(name)
    if not name.endswith(SAVABLE) or name.startswith("."):
        raise app_mod.Failure("这不是 siboot V 导出的文件。")
    try:
        content = base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        raise app_mod.Failure("文件没有完整收到。")
    with open(os.path.join(state.exports(), name), "wb") as f:
        f.write(content)
    return "已保存到「文件」：%s › %s › siboot › %s" % (devicekind.mine(), ashell.app_name(), name)

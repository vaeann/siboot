"""siboot's page: siboot serves it on this iPhone's loopback and shows it full
screen over a-Shell (bridge.py), or in a-Shell's own browser (main.py).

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

Neither view opens another app or offers the page a clipboard, and a-Shell's
browser has no share sheet: siboot does those for it (`openurl`, `pbcopy`,
the Files app's siboot folder; ashell.py)."""

import base64
import binascii
import html
import json
import os
import pkgutil
import re
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer

from . import app as app_mod
from . import ashell, autostart, awake, bridge as bridge_mod, catalog, devicekind, devportal, language, location, maps, notes, owncert, routes
from . import notify, photos, state, update
from .apple import anisette
from .device import wireguard
from . import log as log_mod
from .log import line as log

CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; "
       "img-src 'self' data: https:; media-src 'self' blob: mediastream:; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")
# SideInstaller's art.
ART = ("SibootLogo", "AppLogo", "SideStoreLogo", "LiveContainerLogo", "MadeiraLogo", "AltStoreLogo", "AppsLogo",
       "CertsLogo", "EntitlementsLogo", "JITLogo", "LocationLogo", "PairingLogo", "SideBySideLogo", "SourcesLogo",
       "DownloadsLogo")
HEAD_WAIT = 15      # a request's head must come this soon (browsers open connections ahead of need)
BODY_WAIT = 60      # an upload that sends nothing for this long has stopped
PIECE = 4 << 20
ACTION_MOST = 6 << 20       # an action's request, with the files of a certificate in base64 at most
# Links the page may hand to iOS (`open_url`): the apps siboot installs and
# hands over to, Settings' Shortcuts and web pages (About's credits, the
# App Store).
OPENABLE = ("sideinstaller://", "sidestore://", "livecontainer://", "altstore-classic://", "shortcuts://",
            "https://")
# What the page may save in the Files app's siboot folder.
SAVABLE = (".plist", ".p12", ".mobileprovision", ".json", ".txt")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self):
        # Not HTTPServer's: that one looks this address's name up, which siboot has no use for, and a DNS that doesn't
        # answer would hold the page back (20 s, in the simulator).
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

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


CERTIFICATE_PAGE = """<!doctype html><html lang="%s"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>siboot V</title>
<style>body{font:17px -apple-system,system-ui,sans-serif;margin:0;padding:48px 24px;text-align:center;
color:#111;background:#f2f2f7}@media(prefers-color-scheme:dark){body{color:#eee;background:#000}}
h1{font-size:22px}a{color:#2669ed}</style></head><body><h1>%s</h1>
<p>%s</p>
<p><a href="/%s/#certs">%s</a></p></body></html>"""


def certificate_page(accept, key):
    """What Safari shows once SideStore's answer is here."""
    lang = state.settings()["language"] or language.asked(accept)
    words = language.table(lang)
    say = lambda text: html.escape(words.get(text, text), quote=False)
    return CERTIFICATE_PAGE % (
        lang, say("siboot V has SideStore's certificate"),
        say("Go back to %@: siboot V asks there before it signs with it.").replace("%@", ashell.app_name()), key,
        say("Open siboot V here"))


def page(accept=""):
    """web.html, with its language's table (language.py) in its script and the
    colors picked in Settings on its <html>: the first thing it draws is in
    them already. `accept`: the browser's Accept-Language."""
    s = state.settings()
    lang = s["language"] or language.asked(accept)
    state.remember_language(lang)       # a command answers in it too (state.spoken_language)
    words = json.dumps(language.table(lang), ensure_ascii=False).replace("<", "\\u003c")     # never ends the script
    # The saved theme and appearance too, so nothing flashes the wrong
    # palette before state lands: a fixed scheme is known here, following
    # the system is settled by the page's first script (web.html) from
    # prefers-color-scheme before its style is read.
    scheme = s["appearance"] if s["appearance"] in ("light", "dark") else "light"
    # Following the system, the declaration names both schemes: a single
    # value pins the page (and prefers-color-scheme with it) to that one.
    declared = scheme if s["appearance"] in ("light", "dark") else "light dark"
    grounds = {name: "#%02x%02x%02x" % state.page_colour(s, name) for name in ("light", "dark")}
    glows = {name: "%d %d %d" % state.glow_colour(s, name) for name in ("light", "dark")}
    colour = grounds[scheme]
    return pkgutil.get_data(__package__, "web.html").replace(
        b'<html lang="en">',
        ('<html lang="%s" data-theme="%s" data-appearance="%s" data-scheme="%s" data-colors="%s,%s"'
         ' data-page="%s,%s" data-glow="%s;%s">'
         % (lang, s["theme"], s["appearance"], scheme,
            s["main_color"], s["secondary_color"],
            grounds["light"], grounds["dark"],
            glows["light"], glows["dark"])).encode(), 1).replace(
        b'<meta name="color-scheme" content="light">',
        ('<meta name="color-scheme" content="%s">' % declared).encode(), 1).replace(
        b'<meta name="theme-color" content="#f7eef1">',
        ('<meta name="theme-color" content="%s">' % colour).encode(), 1).replace(
        b"const WORDS = {};", ("const WORDS = %s;" % words).encode(), 1)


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
        if route == "/":
            web.heard(shown=False)
            return self._send(200, page(self.headers.get("Accept-Language") or ""), "text/html; charset=utf-8")
        if route.startswith("/assets/"):
            name = route[len("/assets/"):].removesuffix(".png")
            if name not in ART:
                return self._send(404)
            return self._send(200, pkgutil.get_data(__package__, "assets/%s.png" % name), "image/png",
                              "private, max-age=86400")
        picture = re.fullmatch(r"/map/(\d{1,2})/(\d{1,6})/(\d{1,6})\.png", route)
        if picture:
            try:
                png, good = maps.tile(*map(int, picture.groups()))
            except maps.MapError:
                return self._send(404)
            return self._send(200, png, "image/png", "private, max-age=%d" % good)
        if route == "/certificate":
            # SideStore's answer to sidestore://certificate?callback_template=…,
            # opened in Safari while the Picture in Picture keeps siboot
            # running: checked as a task, and nothing changes until the user
            # says yes to its popup, back in a-Shell.
            got = certificate_link(query)
            if got is None:
                app.note("certs", "Use SideStore's certificate",
                         "SideStore's answer carried no certificate siboot V can read.")
            elif not app.spawn_task("certs", "Checking SideStore's certificate",
                                    lambda a: a.use_certificate(got[0], got[1])):
                app.note("certs", "Use SideStore's certificate", app_mod.BUSY)
            return self._send(200, certificate_page(self.headers.get("Accept-Language") or "", web.key),
                              "text/html; charset=utf-8")
        if route == "/api/state":
            # `hidden`: the page isn't shown. `command`: a command follows a task (main.follow), not the page.
            if query != "command":
                web.heard(shown=query != "hidden")
            return self._json(app.snapshot())
        if route == "/api/ping":
            return self._json({"siboot": True, "boot": app_mod.boot_id(), "busy": app.busy(), "front": web.front(),
                               "awake": awake.on(),
                               "pid": os.getpid()})
        icon = re.fullmatch(r"/api/package-icon/([\w-]+)\.png", route)
        if icon and catalog.is_own(icon[1]):
            try:
                with open(catalog.package_icon_path(icon[1]), "rb") as f:
                    return self._send(200, f.read(), "image/png", "private, max-age=86400")
            except OSError:
                return self._send(404)
        if route == "/api/log":
            text = log_mod.read()
            return self._send(200, "".join(l + "\n" for l in text.splitlines()[-400:]), "text/plain; charset=utf-8")
        self._send(404)

    def do_POST(self):
        r = self._route()
        if r is None:
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin not in ["http://" + h for h in self._ours()]:
            return self._send(403)
        route, query = r
        app = self.server.web.app
        if route == "/api/upload":
            return self._json(self._upload(app))
        if route == "/api/tweak":
            return self._json(self._tweak(app, dict(urllib.parse.parse_qsl(query))))
        if route == "/api/route":
            return self._json(self._way(app, dict(urllib.parse.parse_qsl(query))))
        if route == "/api/hidden":
            # The page went hidden (a beacon): another app came in front (ashell.open_url).
            self._body(1 << 10)
            app.hidden_at = time.time()
            return self._send(204)
        if route == "/api/use":
            self._body(1 << 10)
            return self._json({})
        body = self._body(ACTION_MOST)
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
        """An IPA picked from Files: written to downloads/Custom.part, then
        read for what it is, and kept in place of the last import when it's an
        app (App.set_custom)."""
        if app.busy():
            return {"ok": False, "message": app_mod.BUSY}
        part = os.path.join(catalog.downloads_dir(), app_mod.CUSTOM_PART)
        failure = self._received(part)
        if failure is None and not catalog.is_zip(part):
            os.remove(part)
            failure = "That file isn't an IPA."
        if failure:
            return {"ok": False, "message": failure}
        try:
            return {"ok": True, "custom": app.set_custom(part)}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    def _tweak(self, app, q):
        """A tweak picked on the Customize page, for the app `q` names."""
        part = state.path("tweak.part")
        failure = self._received(part)
        if failure:
            return {"ok": False, "message": failure}
        try:
            return dict(app.customizer.add_tweak(app_key(q), q.get("name", ""), part), ok=True)
        except Exception as e:
            log("customize: %s: %s" % (q.get("name"), e))
            return {"ok": False, "message": app_mod.words(e)}
        finally:
            if os.path.exists(part):
                os.remove(part)

    def _way(self, app, q):
        """A route picked on the Location page."""
        part = state.path("route.part")
        failure = self._received(part)
        if failure:
            return {"ok": False, "message": failure}
        try:
            with open(part, "rb") as f:
                return dict(app.location.load(f.read(), os.path.basename(q.get("name") or "route")), ok=True)
        except Exception as e:
            log("location: a route wasn't read: %s" % e)
            return {"ok": False, "message": app_mod.words(e)}
        finally:
            if os.path.exists(part):
                os.remove(part)

    def _received(self, part):
        """Writes the file sent to `part` a few MB at a time (never all in
        memory); why it couldn't, with nothing left of it, or None."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0:
            return "The file is empty."
        os.makedirs(os.path.dirname(part), exist_ok=True)
        self.connection.settimeout(BODY_WAIT)
        received, failure = 0, None
        with open(part, "wb") as f:
            while received < n:
                try:
                    piece = self.rfile.read(min(PIECE, n - received))
                except OSError:
                    piece = b""
                if not piece:
                    failure = "The upload stopped before the end."
                    break
                try:
                    f.write(piece)
                except OSError:
                    failure = "Couldn't save the file (is the iPhone full?)."
                    break
                received += len(piece)
        if failure:
            os.remove(part)
        return failure


class Web:
    """The page's server at 127.0.0.1:`port`, under `key`."""

    tick, gap = 0.1, 2.0    # watch: s between looks; a look this late means iOS stopped a-Shell meanwhile
    every = 3               # watch: s between asks of its own address
    silent = 12             # watch: the page in siboot's own view asks at least this often, or it's gone
    back = 0.8              # watch: and this soon after a stop (the page retries fast, web.html `poll`)
    tries = 3               # watch: times it's loaded again before a-Shell's browser is used instead
    shown = 3               # front: a page that's shown asks at least every 1.5 s

    def __init__(self, app, port, key, on_quit, bridge=None):
        self.app, self.port, self.key, self.quit = app, port, key, on_quit
        self.bridge = bridge or bridge_mod.Bridge()
        self.server = None
        self.stopped = threading.Event()
        self.guard = threading.Lock()   # the listener is made again (watch) or closed (stop), never both
        self.asked_at = self.shown_at = 0.0     # when the page last asked, and last while it was shown
        self.due, self.revived = 0.0, 0         # watch: when it has to have asked again; times it was loaded again

    def start(self):
        """Raises OSError when the port can't be taken."""
        self.server = Server(("127.0.0.1", self.port), Handler)
        self.server.web = self
        # A short poll: shutdown() in make_again waits for the next
        # wake, and the page can't ask while the listener is down.
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True,
                         name="web").start()

    def stop(self):
        """Closes the listener for good: `watch` makes none after it, which
        would keep the next build off the port."""
        self.stopped.set()
        with self.guard:
            if self.server is not None:
                self.server.shutdown()
                self.server.server_close()

    def url(self):
        return "http://127.0.0.1:%d/%s/" % (self.port, self.key)

    def heard(self, shown):
        """The page asked for something; `shown`: it's in front."""
        self.asked_at = time.time()
        if shown:
            self.shown_at = self.asked_at
            self.app.seen()

    def front(self):
        """Whether the page is shown, so a-Shell is in front and goes on
        running (main.task_taker)."""
        return time.time() - self.shown_at < self.shown and self.shown_at > self.app.hidden_at

    def answers(self, timeout=3):
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=timeout) as s:
                s.sendall(("GET /%s/api/ping HTTP/1.0\r\nHost: 127.0.0.1:%d\r\n\r\n" % (self.key, self.port)).encode())
                return s.recv(16).startswith(b"HTTP/1.0 200")
        except OSError:
            return False

    def watch(self):
        """Keeps the page's address answering, and the page in siboot's own
        view alive.

        Ten times a second it looks at the clock: a look that comes late by
        far means iOS stopped a-Shell meanwhile, and may have taken the
        listener. It's asked at once then, and made again before the page
        gives up (BariStore's). Otherwise it's asked every 3 s, and two
        misses in a row make it again.

        siboot's own view has no reload button, and a page whose process iOS
        ended to free memory can stay blank there, which nothing tells siboot.
        So a page that asks nothing for 12 s, or for 0.8 s after a stop, is
        loaded again (`revive`). A page that lived retries within 0.3 s
        (web.html `poll`), so it asks again well inside that 0.8 s and
        isn't loaded again over it."""
        misses, last = 0, time.time()
        asked, heard, self.due = last, 0.0, last + self.silent
        while not self.stopped.wait(self.tick):
            now = time.time()
            if now - last > self.gap:
                if not self.answers(timeout=0.5):
                    self.make_again()
                misses, asked, heard = 0, time.time(), last
                self.due = asked + self.back
            elif now - asked >= self.every:
                if self.answers():
                    misses = 0
                else:
                    misses += 1
                    log("web: the page's address didn't answer (%d)" % misses)
                    if misses >= 2:
                        self.make_again()
                        misses = 0
                asked = time.time()
            if self.asked_at > heard:
                heard, self.revived = self.asked_at, 0
                self.due = heard + self.silent
            elif time.time() >= self.due:
                self.revive()
            last = time.time()      # after the checks: one that hung isn't a stop

    def revive(self):
        """The page asks for nothing. That's as it should be behind another
        app, and in a-Shell's browser, which loads it again itself. In
        siboot's own view, in front, it's loaded again, and when that doesn't
        help, a-Shell's browser shows it instead."""
        if not self.bridge.shown() or not self.bridge.in_front():
            self.due = time.time() + self.every
            return
        self.due = time.time() + self.silent
        self.revived += 1
        if self.revived <= self.tries:
            log("web: the page asks for nothing; loading it again")
            self.bridge.reload(self.url())
        else:
            log("web: the page still asks for nothing; in a-Shell's browser instead")
            self.bridge.stop()
            ashell.show_page(self.url())

    def make_again(self):
        with self.guard:
            if self.stopped.is_set():
                return
            log("web: making the page's listener again")
            try:
                self.server.shutdown()
                self.server.server_close()
            except OSError:
                pass
            for _ in range(20):
                try:
                    self.start()
                    return
                except OSError:
                    if self.stopped.wait(0.5):
                        return


def _s(r, k):
    v = r.get(k)
    return v if isinstance(v, str) else ""


def _strings(r, k):
    v = r.get(k)
    return [s for s in v if isinstance(s, str)] if isinstance(v, list) else []


def _dict(r, k):
    v = r.get(k)
    return v if isinstance(v, dict) else {}


def _files(r):
    """Small files the page read whole: [(name, bytes)]."""
    v = r.get("files")
    return [(_s(f, "name"), _decoded(_s(f, "data"))) for f in v if isinstance(f, dict)] if isinstance(v, list) else []


def _index(r, k):
    v = r.get(k)
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def app_key(r):
    """The app a page of Customize is for: "custom", or one of SideInstaller's builds."""
    return catalog.from_key(_s(r, "app")) or catalog.CUSTOM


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


def locate(app, r, task):
    """A tap on Tools › Location (location.py)."""
    x, do, at, name, number = app.location, _s(r, "do"), r.get("at"), _s(r, "name"), _index(r, "id") or 0
    if do == "set":
        moved = x.move(at, name)
        return {"ok": True, "message": moved} if moved else \
            task("location", location.TITLE, lambda _: x.set(at, name))
    if do in ("travel", "file"):        # a command's (commands.py)
        return task("location", location.TITLE, lambda _: x.ask(r))
    if do == "play":
        return task("location", location.TITLE, lambda _: x.play())
    if do == "find":
        return task("location", "Plan a route", lambda _: x.find_route())
    if do == "way":
        return dict(x.drawn(), ok=True)
    if do == "search":
        text = _s(r, "text").strip()
        typed = routes.coordinate(text)
        return {"ok": True, "found": [{"at": list(typed), "name": "", "where": ""}] if typed else maps.search(text)}
    return {"ok": True, "message": {
        "reset": x.reset, "pause": x.pause, "resume": x.resume, "stop": x.stop, "drop": x.drop,
        "choose": lambda: x.choose(_s(r, "mode"), r.get("from_here"), _s(r, "speed"), _s(r, "end")),
        "stop_add": lambda: x.add_stop(at, name), "stop_remove": lambda: x.remove_stop(number),
        "stop_move": lambda: x.move_stop(number, -1 if r.get("up") is True else 1), "stops_clear": x.clear_stops,
        "place_save": lambda: x.save_place(name, at) and None, "place_rename": lambda: x.rename_place(number, name),
        "place_delete": lambda: x.delete_place(number),
    }[do]() or ""}


def set_up_theirs(app, r):
    """A tap on Tools › Side by Side (sidebyside.py)."""
    x, do = app.side, _s(r, "do")
    if do == "start":
        return reply(x.start(r))
    if do == "look":
        return dict(x.look(), ok=True)
    return {"ok": True, "message": {"choose": lambda: x.choose(r), "again": x.again, "clear": x.clear}[do]() or ""}


def action(app, r, web):
    """What a tap on the page asks for. Long work runs as a task, and the page
    follows it in the state."""
    a = _s(r, "action")
    # "settings" saves on every change (a colour drag: a line each 300 ms);
    # logging it buried the log (Ann).
    if a not in ("answer", "check", "quota_check", "delete_log", "page_error", "settings"):
        log("page: %s" % " ".join(filter(None, (a, _s(r, "do")))))
    ok = {"ok": True}
    # `auto`: the page's own load as a tool's page opens, not a tap. `alone`: a Shortcut's command (main.run_there).
    task = lambda tool, title, job: reply(app.spawn_task(tool, title, job, quiet=r.get("auto") is True,
                                                         alone=r.get("alone") is True))
    try:
        if a == "choose":
            app.choose_build(catalog.from_key(_s(r, "build")) or catalog.packages()[0]["key"],
                             catalog.NIGHTLY if _s(r, "channel") == catalog.NIGHTLY else catalog.STABLE)
            return ok
        if a == "package_add":
            return {"ok": True, "message": app.add_package(
                _s(r, "name"), "link" if _s(r, "kind") == "link" else "repo", _s(r, "address"))}
        if a == "package_edit":
            return {"ok": True, "message": app.edit_package(
                _s(r, "build"), _s(r, "name"),
                "link" if _s(r, "kind") == "link" else "repo", _s(r, "address"))}
        if a == "package_remove":
            app.remove_package(_s(r, "build"))
            return ok
        if a == "package_order":
            keys, hidden = r.get("builds"), r.get("hidden")
            app.reorder_packages(
                [k for k in keys if isinstance(k, str)] if isinstance(keys, list) else [],
                [k for k in hidden if isinstance(k, str)] if isinstance(hidden, list) else [])
            return ok
        if a == "version":
            app.choose_version(_index(r, "index"))
            return ok
        if a == "load_versions":
            app.load_versions()
            return ok
        if a == "load_latest":
            app.load_latest()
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
            app.dismiss(_s(r, "what") or None)
            return ok
        if a == "answer":
            value = r.get("value")
            return {"ok": app.answer(_index(r, "id") or 0, value)}
        if a == "custom_clear":
            app.clear_custom()
            return ok
        if a == "custom_kept":
            return {"ok": True, "message": app.custom_kept(_s(r, "file"))}
        if a == "custom_file":              # a command's: `siboot install FILE`
            path = _s(r, "path")
            return task("install", "Reading the IPA", lambda x: x.custom_from_file(path))
        if a == "custom_link":
            url = _s(r, "url").strip()
            return task("install", "Downloading the IPA", lambda x: x.custom_from_link(url))
        if a == "customize":
            return dict(app.customizer.open(app_key(r)), ok=True)
        if a == "customize_get":
            key = app_key(r)
            return task("customize", "Downloading %s" % catalog.short_of(key), lambda x: x.customizer.fetch(key))
        if a == "customize_set":
            return dict(app.customizer.set(app_key(r), _dict(r, "choices")), ok=True)
        if a == "customize_icon":
            return dict(app.customizer.set_icon(app_key(r), _dict(r, "pictures")), ok=True)
        if a == "customize_entitlements":
            return dict(app.customizer.set_entitlements(app_key(r), _s(r, "name"), _s(r, "data")), ok=True)
        if a == "customize_reset":
            return dict(app.customizer.reset(app_key(r)), ok=True)
        if a == "apps":
            return task("apps", "Reading the iPhone", lambda x: x.load_apps())
        if a == "refresh":
            only = r.get("bundle_id") if isinstance(r.get("bundle_id"), str) else None
            return task("apps", "Refreshing", lambda x: x.refresh(only))
        if a == "delete_app":
            bid = _s(r, "bundle_id")
            return task("apps", "Deleting", lambda x: x.delete_app(bid))
        if a == "signing_import":
            return dict(app.import_signing(_files(r), _s(r, "password")), ok=True)
        if a == "signing_choose":
            owncert.choose(_s(r, "id"))
            app.signing_changed()
            return ok
        if a == "signing_remove":
            owncert.remove(_s(r, "id"))
            app.signing_changed()
            return ok
        if a == "certs":
            # Opening Tools › Certificates by itself reads the list
            # quietly (devportal), sharing the portal's five minutes;
            # tapping refresh reads it as a task and says its failure.
            if r.get("auto") is True:
                app.developer.open_part("certs")
                return ok
            return task("certs", "Reading the certificates", lambda x: x.load_certs())
        if a == "revoke":
            serial = _s(r, "serial")
            return task("certs", "Revoking", lambda x: x.revoke(serial))
        if a == "export_cert":
            password = _s(r, "password")
            return task("certs", "Export certificate",
                        lambda x: {"file": x.export_certificate(password)})
        if a == "import_cert":
            # A wrong password is answered here, with its popup still open.
            key = app.open_certificate(_s(r, "data"), _s(r, "password"))
            return task("certs", "Import certificate", lambda x: x.import_certificate(key))
        if a == "sidestore_certificate":
            if not app.open_app(sidestore_certificate_link(web)):
                return {"ok": False, "message": "SideStore didn't open. Is it installed?"}
            return ok
        if a == "targets":
            return task("pairing", "Scanning", lambda x: x.load_targets())
        if a == "write_pairing":
            only = r.get("bundle_id") if isinstance(r.get("bundle_id"), str) else None
            return task("pairing", "Writing the pairing", lambda x: x.write_pairing(only))
        if a == "import_pairing":
            message = app.import_pairing(_s(r, "name"), _s(r, "data"))
            return {"ok": True, "message": message, "pairing_notice": app.pop_import_notice()}
        if a == "export_pairing":
            return {"ok": True, "file": app.export_pairing()}
        if a == "pair_again":
            return task("pairing", "Pairing", lambda x: x.pair_again())
        if a == "app_ids":
            if r.get("auto") is True:
                app.developer.open_part("app_ids")
                return ok
            return task("entitlements", "Reading the App IDs", lambda x: x.load_app_ids())
        if a == "capabilities":
            app_id, caps = _s(r, "app_id"), _strings(r, "capabilities")
            return task("entitlements", "Asking Apple", lambda x: x.add_capabilities(app_id, caps))
        if a == "jit_apps":
            return task("jit", "Reading the apps", lambda x: x.load_jit_apps())
        if a == "lc_apps":
            return task("jit", "Reading LiveContainer", lambda x: x.load_lc_apps())
        if a == "jit":
            bid, name, script = _s(r, "bundle_id"), _s(r, "name"), _s(r, "script") or None
            if r.get("lc") is True:
                return task("jit", "JIT for %s" % name, lambda x: x.enable_jit_lc(bid, script))
            return task("jit", "JIT for %s" % name, lambda x: x.enable_jit(bid, name, script))
        if a == "portal":
            # A list's own page sends its part; the portal's page sends
            # none. Opening by itself (`auto`) reads quietly behind the
            # page — the App IDs on the portal's page, that list alone
            # on its own — at most every five minutes, no task started.
            # By hand always reads, as a task that says its failure:
            # that list, or the App IDs from the portal's page.
            part = _s(r, "part") if _s(r, "part") in devportal.PARTS else None
            if r.get("auto") is True:
                if part is None:
                    app.developer.open_portal()
                else:
                    app.developer.open_part(part)
                return ok
            return task("portal", "Reading the developer portal", lambda x: x.developer.load(part))
        if a in devportal.CHANGES:
            title, fields = devportal.CHANGES[a]
            sent = [_strings(r, k) if k == "groups" else _s(r, k) for k in fields]
            return task("portal", title, lambda x: x.developer.change(a, *sent))
        if a == "app_profile":
            ident = _s(r, "id")
            return task("portal", "Save its profile",
                        lambda x: {"file": x.developer.app_profile(ident)})
        if a == "profile":
            ident = _s(r, "id")
            return task("portal", "Save the file",
                        lambda x: {"file": x.developer.profile(ident)})
        if a == "settings":
            # Tools › JIT's script per app, Settings' switch, colors and Device IP (state.settings).
            patch = _dict(r, "settings")
            if isinstance(patch.get("device_ip"), str):
                app.set_device_ip(patch.pop("device_ip"))
            state.save_settings(patch)
            if {"notify_leads", "language", "signing_certificate"} & patch.keys():
                app.notify_reschedule()
            if {"theme", "appearance", "main_color", "secondary_color"} & patch.keys():
                web.bridge.restyle()
            return ok
        if a == "scheme":
            # The system changed under a page following it: the page has
            # already repainted; the view's ground follows (bridge.py).
            web.bridge.restyle(_s(r, "scheme") or None)
            return ok
        if a == "scheme_ask":
            # Back in front, a page following the system asks what the
            # window itself sees: its change event may never have come.
            return {"ok": True, "scheme": web.bridge.scheme()}
        if a == "crashes":
            return task("report", "Looking for crash logs", lambda x: x.find_crashes())
        if a == "report":
            # The page's Included card; with a `description`, the report itself: as text, or as an issue.
            made = app.report(_s(r, "description"), _strings(r, "without"))
            if r.get("as") == "text":
                return {"ok": True, "text": made.text()}
            if r.get("as") == "file":
                return {"ok": True, "file": {"name": made.file_name, "type": "text/plain",
                                             "data": base64.b64encode(made.text().encode()).decode()}}
            if r.get("as") == "issue":
                where = made.save()
                link, paste = made.issue()
                log("report: saved %s, for a GitHub issue%s" % (made.file_name, ", its log to be pasted" if paste else ""))
                return {"ok": True, "url": link, "paste": paste, "where": where}
            return {"ok": True, "details": made.details, "error": made.error, "lines": len(made.lines)}
        if a == "notes":
            return {"ok": True, "notes": notes.read(catalog.client(20), update.bases()), "page": notes.PAGE,
                    "original": notes.ORIGINAL}
        if a == "update_dismiss":
            app.dismiss_update()
            return ok
        if a == "jit_quit":
            app.quit_jit(_s(r, "bundle_id"))
            return ok
        if a == "location":
            return locate(app, r, task)
        if a == "side":
            return set_up_theirs(app, r)
        if a == "sources_refresh":
            app.refresh_catalog()
            return ok
        if a == "add_source":
            app.add_source(_s(r, "url"))
            return ok
        if a == "remove_source":
            app.remove_source(_s(r, "url"))
            return ok
        if a == "source_add_install":
            return {"ok": True, "message": app.add_source_to_install(_s(r, "key"))}
        if a == "source_history":
            return dict(app.source_history(_s(r, "key")), ok=True)
        if a == "source_ignore":
            app.ignore_update(_s(r, "key"), _s(r, "version"))
            return ok
        if a == "source_get":
            key, url = _s(r, "key"), _s(r, "url")
            return task("install", "Downloading from the source", lambda x: x.source_download(key, url))
        if a == "account_add":
            return task("account", "Signing in", lambda x: x.add_account())
        if a == "account_use":
            if app.use_account(_s(r, "email")):
                return task("account", "Reading your developer teams", lambda x: x.read_team())
            return ok
        if a == "sign_out":
            app.sign_out(_s(r, "email"))
            return ok
        if a == "change_team":
            # From the portal its lists are read again for the team picked.
            portal = r.get("portal") is True
            return task("portal" if portal else "account", "Reading your developer teams",
                        lambda x: x.change_team(portal))
        if a == "forget_pairing":
            app.forget_pairing()
            return ok
        if a == "anisette":
            anisette.choose(_s(r, "url"))
            return ok
        if a == "anisette_client":
            return {"ok": True, "message": app.set_anisette_client(_dict(r, "fields"))}
        if a == "anisette_probe":
            app.probe_anisette(r.get("force") is True)
            return ok
        if a == "anisette_server_info":
            return dict(app.anisette_server_info(), ok=True)
        if a == "anisette_import":
            return {"ok": True, "fields": anisette.read_config(_decoded(_s(r, "data")))}
        if a == "anisette_export":
            return {"ok": True, "file": {"name": "anisette-config.json",
                                         "data": base64.b64encode(anisette.config_file()).decode()}}
        if a == "page_error":
            log("page: render failed: %s" % " ".join(_s(r, "message").split())[:300])
            return ok
        if a == "delete_log":
            log_mod.clear()
            return ok
        if a == "save_icon":
            return {"ok": True, "message": save_icon(_s(r, "data"))}
        if a == "delete_download":
            catalog.delete_kept(_s(r, "file"))
            return ok
        if a in ("devmode_show", "devmode_on"):
            on = a == "devmode_on"
            return task("settings", "Developer Mode", lambda x: x.developer_mode(on))
        if a == "quota_check":
            # Install opening, or siboot back in front on it: the App ID
            # quota is checked against Apple quietly (devportal).
            app.check_quota()
            return ok
        if a == "check":
            if r.get("now") is True:
                # Turn on Loopback's Check again: answered when it's done.
                why = app.check_loopback()
                on = app.snapshot_device()["vpn"] is True
                return {"ok": True, "on": on, "message": "" if on else why}
            if r.get("manual") is True:
                return dict(ok=True, **app.check_connection())
            if r.get("watch") is True:
                app.watch_network(r.get("backup") is True)
                return ok
            app.check_network(r.get("backup") is True)
            return ok
        if a == "mobile_note":
            app.mobile.close_note()
            return ok
        if a == "update":
            return task("about", "Checking for updates", lambda x: x.update_siboot())
        if a == "notify_set":           # Settings › Refresh reminders' switch
            ok, message = app.notify_set(r.get("on") is True)
            return {"ok": ok, "message": message}
        if a == "auto_start":        # Desktop start's switch: the .profile line itself
            on = r.get("on") is True
            try:
                saved = autostart.set_enabled(on)
            except autostart.Unreadable:
                return {"ok": False, "auto_start": autostart.status(),
                        "message": "Couldn't read ~/Documents/.profile, so it was left as it is. "
                                   "Check the file, then try again."}
            if saved:
                return {"ok": True, "auto_start": autostart.status()}
            return {"ok": False, "auto_start": autostart.status(),
                    "message": "Couldn't save that. Try again."}
        if a == "notify_test":
            ok, message = notify.test()
            return {"ok": ok, "message": message}
        if a == "notify_settings":      # the system page for this app's notifications
            return {"ok": app.open_app("app-settings:")}
        if a == "hotspot_on":
            return {"ok": app.turn_on_hotspot()}
        if a == "open_url":
            url = _s(r, "url")
            if not url.startswith(OPENABLE):
                return {"ok": False, "message": "siboot V doesn't open that link."}
            return {"ok": app.open_app(url)}
        if a == "copy":
            return {"ok": ashell.copy(_s(r, "text"))}
        if a == "save_file":
            return {"ok": True, "message": save_file(_s(r, "name"), _s(r, "data"))}
        if a == "save_wireguard":
            path = wireguard.write_config(state.exports())
            log("loopback: %s saved for WireGuard" % os.path.basename(path))
            return {"ok": True, "message": "Saved in Files: On My iPhone › %s › siboot › %s"
                                           % (ashell.app_name(), os.path.basename(path))}
        if a == "quit":
            log("quit from the page")
            threading.Thread(target=lambda: (time.sleep(0.3), web.quit()), daemon=True).start()
            return ok
        if a == "restart":
            app.restart_siboot()
            return ok
        return {"ok": False, "message": "siboot V doesn't know “%s”." % a}
    except Exception as e:
        return {"ok": False, "message": app_mod.words(e)}


def _decoded(data):
    try:
        return base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        raise app_mod.Failure("The file wasn't received whole.")


def icon_png(data):
    """The Home Screen icon to save: the page sends it tinted with the main
    colour in effect, as base64 PNG at the picture's own size, so what's
    saved is the colour on show. No data (an older page) keeps the
    picture as it comes."""
    if not data:
        return pkgutil.get_data(__package__, "assets/SibootLogo.png")
    png = _decoded(data)
    if (len(png) > 1000000 or not png.startswith(b"\x89PNG\r\n\x1a\n") or png[12:16] != b"IHDR"
            or (int.from_bytes(png[16:20], "big"), int.from_bytes(png[20:24], "big")) != (216, 216)):
        raise app_mod.Failure("The file wasn't received whole.")
    return png


def save_icon(data):
    """The Home Screen shortcut's icon, into Photos to be picked in
    Shortcuts' Add to Home Screen. Photos reads it from a hidden temp
    file, deleted once saved, so no copy is left in Files; a copy an
    older version left there goes too. Only where Photos can't be used
    (photos.py) is the icon kept in Files, and the message says so."""
    png = icon_png(data)
    os.makedirs(state.home(), exist_ok=True)
    temp = state.path("icon.png")
    with open(temp, "wb") as f:
        f.write(png)
    try:
        saved = photos.save(temp)
    finally:
        try:
            os.remove(temp)
        except OSError:
            pass
    if saved == "saved":
        old = os.path.join(os.path.dirname(state.home()), "siboot", "siboot V 图标.png")
        try:
            os.remove(old)
        except OSError:
            pass
        return "Icon saved to Photos."
    with open(os.path.join(state.exports(), "siboot V 图标.png"), "wb") as f:
        f.write(png)
    where = (devicekind.mine(), ashell.app_name())
    if saved == "denied":
        return ("Photos access is off, so the icon was saved in "
                "Files: %s \u203a %s \u203a siboot" % where)
    return "Icon saved in Files: %s \u203a %s \u203a siboot" % where


def save_file(name, data):
    """A file the page can't hand over (a-Shell's browser has no share sheet):
    saved where the Files app shows it."""
    name = os.path.basename(name)
    if not name.endswith(SAVABLE) or name.startswith("."):
        raise app_mod.Failure("Not a file siboot V exports.")
    content = _decoded(data)
    with open(os.path.join(state.exports(), name), "wb") as f:
        f.write(content)
    return "Saved in Files: On My iPhone › %s › siboot › %s" % (ashell.app_name(), name)

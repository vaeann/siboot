"""siboot while it runs: SideInstaller's app, served as a page. The state the
page shows, the install run with SideInstaller's eight steps, the one tool
task at a time, the popups it asks through, and the device and Apple
sessions it keeps between them (BariStore's app is the model).

Each install or tool task runs on a thread of its own. Python can't stop a
thread from outside, so Cancel ends the run on the page at once and the
thread stops at its next step, question or download piece."""

import base64
import os
import threading
import time
import traceback

from . import (VERSION, ashell, awake, catalog, devicekind, handoff, held, install, lcapps, loopback,
               mobiledata, sources, state)
from .apple import anisette, gsa, portal as portal_mod
from .device import jit, services, session as session_mod, tcp, tls_psk, xpc
from .log import line as log
from .pairing import flow, imported, netinfo
from .sign import bundle, p12

# SideInstaller's eight steps, as its Install tab names them.
STEPS = ("network", "pair", "connect", "signin", "download", "sign", "install", "finish")
PENDING, ACTIVE, WAITING, DONE, FAILED = "pending", "active", "waiting", "done", "failed"

DEVMODE_OFF = "开发者模式未打开。"

# 后台保活: with the switch on (settings keepalive, default on) and a task
# running, going to the background keeps a-Shell running this long (awake's
# silent audio); coming back, the task ending, or the switch going off stops
# it at once.
KEEPALIVE_SECS = 600


def no_device():
    return devicekind.this_spaced() + "还没配对。请在「工具 › 配对」里配对。"
# Below iOS 27 Settings has no Pair with siboot: a pairing file made on a
# computer is imported instead (pairing/imported.py), as SideInstaller asks.
NEEDS_PAIRING_FILE = "iOS %s 不能与自身配对：那需要 iOS 27。请在「工具 › 配对」里导入在电脑上制作的配对文件。"
def imported_refused(name):
    this = devicekind.this_spaced()
    return (this + "不接受你导入的配对文件（%s）：它属于另一台设备，或者" % name + this +
            "此后被抹掉、或重置了对电脑的信任。请在电脑上重新制作一个再导入。")


def import_guide():
    this = devicekind.this_spaced()
    return {"title": "导入配对文件", "action": ["打开「工具 › 配对」", "#tools/pairing"], "steps": [
        "在电脑上，将" + this + "插上并解锁，然后打开 idevice_pair。",
        "选择“Remote pairing”（iOS 26.4 及更高版本需要它；更低版本可用“Lockdown”），点“Create”，再点"
        "“Save to file…”。iOS 26.4 以下也可以用 jitterbugpair 或 StikDebug 的配对文件。",
        "把文件放到" + this + "的「文件」里（隔空投送、iCloud 云盘）。",
        "在 siboot V 里打开「工具 › 配对」，点「导入配对文件」。"]}
BUSY = "siboot V 正忙。等它完成后再试。"
PAIRING_NEEDS_WIFI = ("配对需要 Wi-Fi：siboot V 通过 Wi-Fi 让「设置」看到它。连上 Wi-Fi 配对一次；"
                      "之后蜂窝数据模式（beta）就能在蜂窝数据下使用。")
# Under the Turn on Loopback popup while nothing answers.
WAITING_LOOPBACK = "正在等待回环…"


def route_guide(why):
    """An install's guide for a route check that failed (session.route)."""
    if why == session_mod.MOBILE_DATA_WIREGUARD:
        return {"title": "连接 Wi-Fi", "action": None, "steps": [
            "连接 Wi-Fi：WireGuard 在飞行模式下会停止，蜂窝数据模式用不了它。", "再点一次「安装」。"]}
    if why == session_mod.WIREGUARD_TAKEN:
        return {"title": "关闭其他应用", "action": None, "steps": [
            "在 App 切换器里把 SideStore 和 SideInstaller 上滑关掉。", "再点一次「安装」。"]}
    return {"title": "打开回环", "action": ["设置回环", "loopback"], "steps": [
        "连接 Wi-Fi。", "在 WireGuard 里打开回环。", "再点一次「安装」。"]}


class Failure(Exception):
    """A task's end, in words for the page, with SideInstaller's guide for it
    when there's one ({title, steps, action: [label, what] or None})."""

    def __init__(self, message, guide=None):
        super().__init__(message)
        self.guide = guide


class Cancelled(Failure):
    pass


def unpaired_device():
    """What the page knows of the device before a pairing. `imported`: the
    pairing file's name when siboot connects with one imported. `records`:
    which pairing records the current pairing holds, for Tools › Pairing.
    `kind`: iPhone/iPad/设备, for every word that names the device."""
    return {"paired": False, "name": "", "udid": "", "model": "", "kind": devicekind.current(),
            "ios": "", "devmode": None, "vpn": None,
            "via": None, "mobile": None, "imported": "",
            "records": {"lockdown": False, "remote": False}}


def record_kinds(record):
    """Which records a PairingRecord holds: a lockdown record for direct
    connection, a RemotePairing record for the loopback."""
    return {"lockdown": record.lockdown is not None, "remote": record.host is not None}


def not_paired():
    """Why there's no device yet: not paired, or (below iOS 27, which can't
    pair with itself) no pairing file imported."""
    return no_device() if flow.can_self_pair() else NEEDS_PAIRING_FILE % ashell.ios_text()


class NotPairedYet(Exception):
    pass


def _bounded(f, secs, why):
    """f() on a thread of its own, at most `secs` seconds: after a-Shell was
    in the background, a tunnel iOS took away may never answer."""
    out = {}

    def run():
        try:
            out["value"] = f()
        except BaseException as e:
            out["error"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(secs)
    if t.is_alive():
        raise session_mod.NoRoute(why)
    if "error" in out:
        raise out["error"]
    return out.get("value")


def certificate_only(team, cert):
    """The certificate alone, as a sign-in to hand over: what SideInstaller
    reads (siboot X's)."""
    try:
        data = p12.pkcs12(cert.der, cert.key, cert.machine_id, "siboot")
    except Exception as e:
        log("移交：没有给 SideInstaller 的 .p12：%s" % e)
        return None
    return handoff.SignIn("", "", team, "", 0, data, cert.machine_id, bytes(16), b"", [])


def jit_requests_of(bundle_id):
    """The kinds of JIT request found in the code of an app siboot installed
    (bundle.jit_requests, read at its first JIT), else none known."""
    e = next((x for x in install.installed() if x.bundle_id == bundle_id), None)
    return e.jit_requests if e is not None else []


def jit_target(name):
    """`siboot openjit APP`: the app named by its bundle id as installed (with
    the team) or as published, in any case, among the apps siboot
    installed; else the id as typed (an app another tool installed).
    (bundle id, name to show)."""
    entries = install.installed()
    want = name.strip().lower()
    e = next((x for x in entries if x.bundle_id.lower() == want), None) or next(
        (x for x in entries if x.original_id.lower() == want), None)
    return (e.bundle_id, e.name) if e else (name.strip(), name.strip())


def words(e):
    """An exception in words for the page; one siboot didn't expect is
    logged with where it happened."""
    known = (Failure, NotPairedYet, gsa.LoginError, portal_mod.PortalError, install.InstallError,
             catalog.CatalogError, session_mod.OpenError, bundle.BundleError, p12.P12Error, jit.JitError,
             services.ServiceError, tcp.TcpError, xpc.XpcError, tls_psk.TlsError, RuntimeError, ValueError, OSError,
             TimeoutError)
    if isinstance(e, known):
        return str(e) or type(e).__name__
    log("崩溃：\n%s" % "".join(traceback.format_exception(type(e), e, e.__traceback__)))
    return "siboot V 失败：%s：%s" % (type(e).__name__, e)


BOOT = os.urandom(6).hex()


def boot_id():
    """This run's id: the page reloads when it changes (a new siboot)."""
    return BOOT


def _text(d, k):
    v = d.get(k) if isinstance(d, dict) else None
    return v if isinstance(v, str) else ""


def display_name(d):
    """An installed app's name as its Home Screen shows it."""
    return _text(d, "CFBundleDisplayName") or _text(d, "CFBundleName") or _text(d, "CFBundleIdentifier")


def steps_for(build):
    name = catalog.SHORT[build]
    titles = {"network": "连接 VPN", "pair": "获取配对文件", "connect": "打开设备连接",
              "signin": "登录 Apple ID", "download": "使用你导入的 IPA" if build == catalog.CUSTOM
              else "下载 %s" % name, "sign": "为应用签名",
              "install": "安装它" if build == catalog.CUSTOM else "安装 %s" % name, "finish": "完成设置"}
    return [{"key": k, "title": titles[k], "state": PENDING} for k in STEPS]


def sign_failure(e):
    """A signing failure, with SideInstaller's guide for it when there's one."""
    m = str(e).lower()
    if "app id" in m and ("all 10" in m or "no app id left" in m):
        guide = {"title": "App ID 名额用完了", "action": None, "steps": [
            "免费 Apple ID 每周有 10 个 App ID 名额，每个应用占一个。", "等一个过期，或者换一个 Apple ID。"]}
    elif "1102" in m:
        guide = {"title": "Apple 不为这个 Apple ID 签名", "action": None, "steps": [
            "这个 Apple ID 用不了 Apple 的开发者服务。", "换一个 Apple ID。"]}
    elif "2160" in m:
        guide = {"title": "验证 Apple ID 的邮箱", "action": None, "steps": [
            "在 account.apple.com 验证你的邮箱。", "然后重新安装。"]}
    elif "register this iphone" in m or "8220" in m:
        guide = {"title": "Apple 不肯注册" + devicekind.this(), "action": None, "steps": [
            "一个团队每年可注册 100 台设备。", "稍后再试，或者换一个 Apple ID。"]}
    else:
        guide = None
    return Failure(str(e), guide)


def day(unix):
    return time.strftime("%Y-%m-%d", time.gmtime(unix))


def saved_team():
    """The team saved for the signed-in Apple ID: (id, name, free or None)."""
    lines = [l.strip() for l in state.read_text("team").splitlines()]
    if not lines or not lines[0]:
        return None
    kind = lines[2] if len(lines) > 2 else ""
    return lines[0], lines[1] if len(lines) > 1 else "", True if kind == "free" else False if kind == "paid" else None


def sources_updates(listed, entries):
    """Updates the sources offer for apps siboot installed."""
    out = []
    for e in entries:
        app = next((a for a in listed if a["bundle_id"] == e.original_id), None)
        newest = next((v for v in app["versions"] if not v["channel"]), None) if app else None
        if newest is None:
            continue
        have, offered = catalog.version_numbers(e.version), catalog.version_numbers(newest["version"])
        if offered and offered > have:
            out.append({"bundle_id": e.bundle_id, "key": app["key"], "name": app["name"],
                        "version": newest["version"]})
    return out


def percent_encode(text):
    safe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    return "".join(chr(b) if chr(b) in safe else "%%%02X" % b for b in text.encode())


def livecontainer_certificate_url(data, password):
    """LiveContainer's certificate import (its `livecontainer://certificate`
    link, SideStore's export callback): the .p12 and its password, which it
    keeps for its JIT-less mode."""
    return "livecontainer://certificate?cert=%s&password=%s" % (percent_encode(base64.b64encode(data).decode()),
                                                                percent_encode(password))


class App:
    def __init__(self):
        self.lock = threading.RLock()
        self.busy_lock = threading.Lock()
        self.session_lock = threading.Lock()
        self.apple_lock = threading.Lock()
        self.session = None
        self._direct_lock = threading.Lock()
        self._direct_cache = (None, "none")   # (when, direct status for the page)
        self._direct_computing = False
        self.apple_pair = None      # (GrandSlam, Account)
        self.answers = {}           # question id -> [Event, answer]
        self.job = 0                # which install or task runs: a cancelled one ends without a word
        self.current = None         # its Cancel (an Event), which its thread also has in `local`
        self.local = threading.local()
        self.hidden_at = 0.0        # when the page last went hidden (wall time): another app came in front
        self._page_hidden = False
        self._visibility_at = 0.0   # the page's stamp of its last hidden/visible word (stale ones ignored)
        self._keep_lock = threading.Lock()
        self._keep_release = None   # awake.hold()'s release while 后台保活 holds a-Shell
        self._keep_deadline = 0.0
        self.on_updated = None      # set by main: siboot starts again into a new build
        self.headless = False       # `sibootv refresh` / `openjit` with no page to answer on (main)
        self.facts = None           # the iPhone's model and iOS (RSD's ProductType, OSVersion), once connected
        self.mobile = mobiledata.Mode(self, Cancelled)
        self.i = {
            "device": unpaired_device(),
            "mobile": {"on": False, "connecting": False, "note": False},
            "account": {"email": "", "team": "", "team_name": "", "free": None},
            "choice": None, "custom": None, "run": self._run(catalog.SIDEINSTALLER), "task": None,
            "question": None, "next_id": 0, "pairing": None, "versions": None, "madeira_stable": None,
            "apps": None, "certs": None, "targets": None, "app_ids": None, "jit_apps": None, "jit_txm": False,
            "lc_apps": None, "update_available": None,
            "catalog": sources.cached_catalog(), "sources": sources.sources(), "refreshing": False,
        }
        record = flow.load_record()
        if record is not None:
            kind = devicekind.remember(record.peer.model)
            self.i["device"].update(paired=True, udid=record.peer.udid, name=record.peer.name,
                                    model=record.peer.model, kind=kind, imported=record.imported or "",
                                    records=record_kinds(record))
        account = gsa.Account.load()
        if account is not None:
            self.i["account"]["email"] = account.email
        team = saved_team()
        if team:
            self.i["account"].update(team=team[0], team_name=team[1], free=team[2])
        try:
            os.remove(install.signed_path())
        except OSError:
            pass
        self.rescue_custom()
        threading.Thread(target=self._check_update, daemon=True).start()

    def _check_update(self):
        """On open, quietly: a newer published build for the banner. One the
        user ignored (its SHA-256 kept) doesn't show again."""
        from . import update
        found = update.check()
        if not found:
            return
        version, sha = found
        if state.read_text("ignored-update").strip() == sha:
            return
        with self.lock:
            self.i["update_available"] = {"version": version, "sha": sha}
        log("更新：有新版 %s" % version)

    def ignore_update(self):
        with self.lock:
            found = self.i["update_available"]
            self.i["update_available"] = None
        if found:
            state.write_private(state.path("ignored-update"), found["sha"])
        return ""

    @staticmethod
    def _run(build):
        return {"build": "", "name": "", "running": False, "steps": steps_for(build), "status": "",
                "progress": None, "error": "", "guide": None, "done": None}

    # ------------------------------------------------------------ the page

    def snapshot(self):
        direct = self._direct_status()
        entries = install.installed()
        downloads = [{"file": os.path.basename(p), "name": k.get("name") or catalog.NAMES[k["build"]],
                      "build": k.get("build"), "channel": k.get("channel"),
                      "version": k.get("version"), "size": k.get("size")} for p, k in catalog.all_kept()]
        with self.lock:
            i = self.i
            choice = i["choice"] or {"build": catalog.SIDEINSTALLER, "channel": catalog.STABLE, "version": None}
            builds = [{"key": b, "name": catalog.NAMES[b], "short": catalog.SHORT[b],
                       "channels": catalog.channels(b, i["madeira_stable"] is True)} for b in catalog.ALL]
            versions = None
            if i["versions"] is not None:
                key, listed = i["versions"]
                versions = {"key": key, "list": [r.json() for r in listed]} if isinstance(listed, list) else \
                    {"key": key, "error": listed}
            return {
                "version": VERSION, "app_name": ashell.app_name(), "boot": boot_id(), "device": dict(i["device"]),
                "account": dict(i["account"]),
                "choice": dict(choice, version=choice["version"].json() if choice["version"] else None),
                "builds": builds, "custom": i["custom"], "run": i["run"], "task": i["task"],
                "question": i["question"], "pairing": i["pairing"], "versions": versions, "apps": i["apps"],
                "certs": i["certs"], "targets": i["targets"], "app_ids": i["app_ids"], "jit_apps": i["jit_apps"],
                "jit_txm": i["jit_txm"], "lc_apps": i["lc_apps"], "update_available": i["update_available"], "settings": state.settings(),
                "sources": i["sources"], "suggested": sources.suggested(i["sources"]), "catalog": i["catalog"],
                "refreshing": i["refreshing"], "updates": sources_updates(i["catalog"], entries),
                "installed": [e.json() for e in entries], "downloads": downloads,
                "anisette": anisette.chosen() or "", "anisette_servers": anisette.SERVERS,
                "mobile": dict(i["mobile"]), "loopback": loopback.info(), "direct": direct,
                "self_pair": flow.can_self_pair(), "lockdown_works": flow.lockdown_works(),
                "this_ios": ashell.ios_text(),
            }

    # ------------------------------------------------------------ popups

    def ask(self, kind, title, message="", options=(), steps=(), notes=(), button="", email="", **extra):
        """Shows a popup and waits for its answer (None: closed or cancelled).
        `extra`: more for the page to draw it with."""
        event = threading.Event()
        with self.lock:
            if self.stopped():
                return None
            self.i["next_id"] += 1
            qid = self.i["next_id"]
            self.answers[qid] = [event, None]
            self.i["question"] = dict({"id": qid, "kind": kind, "title": title, "message": message,
                                       "options": list(options), "steps": list(steps), "notes": list(notes),
                                       "button": button, "email": email}, **extra)
        event.wait()
        with self.lock:
            answer = self.answers.pop(qid, [None, None])[1]
            if self.i["question"] and self.i["question"]["id"] == qid:
                self.i["question"] = None
        return answer

    def hold(self, fields, poll, cancelled, every=0.4):
        """Shows Mobile Data Mode's popup `fields` (a question of kind
        "mobile") until `poll()` says True: it closes by itself, as the user
        does what it says. A string `poll()` says is what it still waits
        for, shown under it. Its Cancel (or the run's or the task's) raises
        Cancelled(`cancelled`)."""
        event = threading.Event()
        with self.lock:
            if self.stopped():
                raise Cancelled(cancelled)
            self.i["next_id"] += 1
            qid = self.i["next_id"]
            self.answers[qid] = [event, None]
            self.i["question"] = dict({"id": qid, "kind": "mobile", "title": "", "message": "", "options": [],
                                       "steps": [], "notes": [], "button": "", "email": "", "waiting": None},
                                      **fields)
        try:
            while True:
                now = poll()
                if now is True:
                    return
                with self.lock:
                    q = self.i["question"]
                    if q and q["id"] == qid:
                        q["waiting"] = now
                if event.wait(every) or self.stopped():
                    raise Cancelled(cancelled)
        finally:
            with self.lock:
                self.answers.pop(qid, None)
                if self.i["question"] and self.i["question"]["id"] == qid:
                    self.i["question"] = None

    def answer(self, qid, value):
        with self.lock:
            slot = self.answers.get(qid)
            if slot is None:
                return False
            slot[1] = value
            slot[0].set()
            return True

    def _close_questions(self):
        """Every waiting popup answered with None (a cancel)."""
        with self.lock:
            for slot in self.answers.values():
                slot[1] = None
                slot[0].set()
            self.i["question"] = None

    def choose(self, title, message, options):
        v = self.ask("choice", title, message, options)
        return v if isinstance(v, str) else None

    def confirm(self, title, message, button):
        return self.ask("confirm", title, message, button=button) is True

    def guide(self, title, steps, notes, button):
        return self.ask("guide", title, steps=steps, notes=notes, button=button) is True

    # ------------------------------------------------------------ tasks

    def busy(self):
        if self.busy_lock.acquire(blocking=False):
            self.busy_lock.release()
            return False
        return True

    # ------------------------------------------------------------ 后台保活

    def page_hidden(self, at=0.0):
        """The page went to the background (its beacon; locking counts too)."""
        if at and at < self._visibility_at:
            return
        self._visibility_at = at or self._visibility_at
        self.hidden_at = time.time()
        self._page_hidden = True
        self.keepalive_sync()

    def page_visible(self, at=0.0):
        """The page is in front again: 后台保活 stops, its ten minutes reset."""
        if at and at < self._visibility_at:
            return
        self._visibility_at = at or self._visibility_at
        self._page_hidden = False
        self.keepalive_sync()

    def _keepalive_wanted(self):
        return self._page_hidden and self.busy() and state.settings()["keepalive"]

    def keepalive_sync(self):
        """Starts 后台保活 when it should hold (switch on, a task running, page
        hidden, its ten minutes not spent) and stops it when it shouldn't.
        Called on hidden/visible, on a task starting, and on the switch."""
        with self._keep_lock:
            if self._keepalive_wanted():
                if self._keep_release is None and time.time() < self.hidden_at + KEEPALIVE_SECS:
                    self._keep_deadline = self.hidden_at + KEEPALIVE_SECS
                    self._keep_release = awake.hold()
                    threading.Thread(target=self._keepalive_watch, args=(self._keep_release,),
                                     daemon=True, name="keepalive").start()
                    log("保活：切后台，保活 %d 分钟" % (KEEPALIVE_SECS // 60))
            elif self._keep_release is not None:
                self._keepalive_stop("回前台/任务结束/开关关")

    def _keepalive_stop(self, why):
        """Under _keep_lock."""
        release, self._keep_release = self._keep_release, None
        if release is not None:
            release()
            log("保活：停（%s）" % why)

    def _keepalive_watch(self, release):
        """Stops this hold at its ten minutes, or sooner when the task ends
        or the switch goes off (coming back stops it in keepalive_sync)."""
        while True:
            with self._keep_lock:
                if self._keep_release is not release:
                    return
                left = self._keep_deadline - time.time()
                if left <= 0:
                    self._keepalive_stop("满 %d 分钟" % (KEEPALIVE_SECS // 60))
                    return
                if not self._keepalive_wanted():
                    self._keepalive_stop("回前台/任务结束/开关关")
                    return
            time.sleep(min(2.0, left))

    def note_failure(self, tool, title, error):
        """A tool's failure that came without a task to show it in (SideStore's
        answer while siboot was busy): shown unless a task is running."""
        log("%s：%s" % (tool, error))
        with self.lock:
            if not (self.i["task"] and self.i["task"]["running"]):
                self.i["task"] = {"tool": tool, "title": title, "status": "", "progress": None, "running": False,
                                  "error": error, "result": ""}

    def stopped(self):
        """Whether the install or task of this thread was cancelled."""
        cancel = getattr(self.local, "cancel", None)
        return cancel is not None and cancel.is_set()

    def check_cancel(self):
        if self.stopped():
            raise Cancelled("已取消。")

    def show(self, text):
        """The run's or task's status line, whatever happened to it."""
        with self.lock:
            if self.i["run"]["running"]:
                self.i["run"].update(status=text, progress=None)
            elif self.i["task"] is not None:
                self.i["task"].update(status=text, progress=None)

    def status(self, text):
        """The status line; a cancelled run's or task's thread stops here."""
        self.check_cancel()
        self.show(text)

    def progress(self, text, pct):
        self.check_cancel()
        with self.lock:
            if self.i["run"]["running"]:
                self.i["run"].update(status=text, progress=min(int(pct), 100))
            elif self.i["task"] is not None:
                self.i["task"].update(status=text, progress=min(int(pct), 100))

    def _start(self):
        """Takes the busy lock for a new install or task: (its number, its
        Cancel), or None while another runs."""
        if not self.busy_lock.acquire(blocking=False):
            return None
        with self.lock:
            self.job += 1
            self.current = threading.Event()
            job = self.job, self.current
        self.keepalive_sync()   # a task starting while the page is hidden holds too
        return job

    def spawn_task(self, tool, title, job, quiet=False):
        """Runs `job(app)` as the one tool task; its message or error ends it.
        False when siboot is busy. `quiet`: the page's own load as a tool's
        page opens, which never asks for Mobile Data Mode, and on mobile data
        alone ends without a word."""
        started_job = self._start()
        if started_job is None:
            return False
        number, cancel = started_job
        with self.lock:
            self.i["task"] = {"tool": tool, "title": title, "status": "", "progress": None, "running": True,
                              "error": "", "result": ""}

        def run():
            started = time.time()
            self.local.cancel = cancel
            mobile = self.mobile.begin(title, quiet)
            try:
                log("任务：%s" % title)
                result, error = self._call(job)
                self.mobile.finish(mobile)
                hold = held.last()
                if error and hold and hold.at > started:
                    error = "%s 期间 iOS 让 %s 停了 %d 秒。%s" % (error, ashell.app_name(), hold.secs, held.WHY)
                with self.lock:
                    if self.job != number or cancel.is_set():
                        log("任务：取消后结束：%s" % title)
                        return
                    if error and mobile.skipped:
                        log("任务：未在蜂窝数据下运行：%s" % title)
                        if self.i["task"] and self.i["task"]["title"] == title:
                            self.i["task"] = None
                        return
                    t = self.i["task"] or {}
                    t.update(running=False, progress=None)
                    if error is None:
                        log("任务：完成：%s" % (result or ""))
                        t["result"] = result or ""
                    else:
                        log("任务：失败：%s" % error)
                        t["error"] = error
                    self.i["task"] = t
            finally:
                self.busy_lock.release()

        threading.Thread(target=run, daemon=True, name="task").start()
        return True

    def _call(self, job):
        """(result, None) or (None, error in words)."""
        try:
            return job(self), None
        except Exception as e:
            return None, words(e)

    def cancel_task(self):
        """Stops the tool task that runs (a pairing waiting for Settings, JIT
        serving an app, a download), as Cancel stops an install."""
        with self.lock:
            t = self.i["task"]
            if t and t["running"]:
                log("任务：已取消：%s" % t["title"])
                t.update(running=False, progress=None, error="已取消。")
                if self.current is not None:
                    self.current.set()
            if not self.i["run"]["running"]:
                self.i["pairing"] = None
        if not self.i["run"]["running"]:
            self._close_questions()

    def dismiss(self):
        with self.lock:
            if self.i["task"] and not self.i["task"]["running"]:
                self.i["task"] = None
            r = self.i["run"]
            if not r["running"] and (r["done"] or r["error"]):
                self.i["run"] = self._run(catalog.from_key(r["build"]) or catalog.SIDEINSTALLER)

    # ------------------------------------------------------------ the device

    def check_network(self):
        """The header's tunnel dot: Wi-Fi and Loopback checked in the
        background, unless an install or a task is using them."""
        if self.busy():
            return

        threading.Thread(target=lambda: self.note_route(session_mod.route()), daemon=True, name="route").start()

    def note_route(self, why):
        """What a route check found, for the header and Tools: whether the
        loopback answers, and through which app (`via`). It answers on
        mobile data too, where only Mobile Data Mode opens a tunnel (not
        through WireGuard, which stops in Airplane Mode)."""
        up = why in (None, session_mod.MOBILE_DATA, session_mod.MOBILE_DATA_WIREGUARD)
        via = session_mod.loopback_kind() if up and not session_mod.override_endpoint() else None
        with self.lock:
            self.i["device"].update(vpn=up, via=via, mobile=why == session_mod.MOBILE_DATA)
        return why

    def check_route(self):
        why = self.note_route(session_mod.route())
        if why:
            raise session_mod.NoRoute(session_mod.route_message(why))

    def check_loopback(self):
        """Turn on Loopback's Check again: one quick try, then the whole
        route check when it answers. Why not, or None."""
        if not session_mod.override_endpoint() and not session_mod.vpn_up(tries=1, quiet=True):
            return self.note_route(session_mod.not_up_why())
        return self.note_route(session_mod.route())

    def check_connection(self):
        """Check connection (Settings, Turn on Loopback's Check again):
        direct first, freshly computed; when it can go direct the loopback
        isn't probed at all. Else the loopback check as before. What the
        page toasts: {direct, on, message}."""
        direct = self._compute_direct_status()
        if direct == "ready":
            return {"direct": direct, "on": True, "message": "免回环直连可用，不用开回环"}
        if direct == "hotspot":
            return {"direct": direct, "on": True,
                    "message": "免回环可用，纯蜂窝时开关一次个人热点"}
        why = self.check_loopback()
        d = self.snapshot_device()
        if d["vpn"] is True:
            return {"direct": direct, "on": True,
                    "message": "回环已开启" + (" · " + d["via"] if d["via"] else "")}
        return {"direct": direct, "on": False, "message": session_mod.route_message(why)}

    def snapshot_device(self):
        with self.lock:
            return dict(self.i["device"])

    def wait_for_loopback(self, cancelled):
        """The Turn on Loopback popup (WireGuard) until the
        loopback answers: it closes by itself once the user turned it on and
        came back. Under it, what it still waits for. Its Cancel raises
        Cancelled(`cancelled`)."""
        log("设备：回环未打开；显示打开方法")
        started = time.monotonic()

        def poll():
            if session_mod.vpn_up(tries=1, quiet=True):
                log("设备：回环已响应，用时 %.0f 秒（%s）" % (time.monotonic() - started,
                                                                     session_mod.loopback_kind() or "siboot V 分辨不出的应用"))
                return True
            why = session_mod.not_up_why()
            return WAITING_LOOPBACK if why == session_mod.NO_VPN else session_mod.route_message(why)

        self.hold(dict(kind="loopback", title="打开回环"), poll, cancelled)

    def ensure_loopback(self):
        """Before a new tunnel, in what the user started: the Turn on
        Loopback popup while the loopback doesn't answer. Elsewhere (a page's
        own load, `sibootv refresh` without the page) the route check says
        so instead."""
        if session_mod.override_endpoint() or not self.mobile.can_ask():
            return
        if session_mod.vpn_up():
            return
        self.wait_for_loopback(self.mobile.action().cancelled)

    # ------------------------------------------------------------ direct

    def _direct_state(self, record):
        """(Links, sources) when a direct lockdown attempt is worth making
        (a lockdown record, the network readable), else None: no lockdown
        record, a mock device, or ifconfig saying nothing all keep the
        loopback behaviour exactly as it was."""
        if record is None or record.lockdown is None or session_mod.override_endpoint():
            return None
        links, sources = netinfo.direct_state()
        return (links, sources) if links.known else None

    def _direct_status(self):
        """What the Install tab shows about direct, loopback or not: "ready"
        (a lockdown record and a Wi-Fi/hotspot source address), "hotspot"
        (mobile data alone, no bridge yet: installing asks for the hotspot
        to be switched off and on), or "none". The page polls every second
        or so and `_direct_state` runs ifconfig, so the answer is kept five
        seconds: a network change shows within that, and no poll but the
        first of each five seconds pays for ifconfig."""
        # ifconfig runs outside the lock, so a slow one cannot stall every
        # poll behind it; while one poll computes, the others take the
        # previous answer (the first ever may briefly read "none").
        with self._direct_lock:
            at, value = self._direct_cache
            if at is not None and time.monotonic() - at < 5:
                return value
            if self._direct_computing:
                return value
            self._direct_computing = True
        try:
            value = self._compute_direct_status()
        finally:
            with self._direct_lock:
                self._direct_computing = False
        return value

    def _compute_direct_status(self):
        """`_direct_status` without the cache: compute now, keep the answer
        for the polls. Check connection asks for this, so its toast is
        about the network as it is, not as it was five seconds ago."""
        try:
            state = self._direct_state(flow.load_record())
            if state is None or state[0].offline:
                value = "none"
            elif state[1]:
                value = "ready"
            elif state[0].mobile_only:
                value = "hotspot"
            else:
                value = "none"
        except Exception:
            value = "none"
        with self._direct_lock:
            self._direct_cache = (time.monotonic(), value)
        return value

    def _try_direct(self, record, source):
        """One direct tunnel from `source` (interface, IPv4), or None when
        it didn't open: the caller falls back to the loopback routes."""
        self.check_cancel()
        log("设备：尝试免回环直连（源地址 %s %s）" % source)
        try:
            return _bounded(lambda: session_mod.Session(record, session_mod.lockdown_endpoint(source)),
                            60, "直连 lockdownd 没有应答")
        except session_mod.OpenError as e:
            log("设备：免回环直连没打开（%s %s：%s）；退回回环路线" % (source[0], source[1], e))
            return None

    def _wait_hotspot(self):
        """On mobile data alone with no hotspot bridge yet: the popup that
        has the user wake it by hand (Settings › Personal Hotspot, "Allow
        Others to Join" off and on again), waiting as long as it takes --
        bridge100 appearing, or Wi-Fi coming on, closes it by itself.
        Returns the source to dial from, or None when its Cancel was
        tapped: the loopback routes then, as if direct hadn't been tried.
        Cancelling the whole run still raises Cancelled."""
        log("设备：纯蜂窝且个人热点网桥不在；显示开关热点提醒")
        found = []

        def poll():
            links, sources = netinfo.direct_state()
            if sources:
                found.append(sources[0])
                log("设备：%s %s 已出现，继续免回环直连" % sources[0])
                return True
            return "正在等待个人热点…"

        try:
            self.hold(dict(stage="hotspot", title="开关一次个人热点",
                           message="纯蜂窝下免回环直连需要个人热点的网桥，它现在不在。",
                           steps=["打开「设置 › 个人热点」。",
                                  "把「允许其他人加入」关掉，再打开。",
                                  "回到 %s。siboot V 会自己继续，不用赶。" % ashell.app_name()],
                           notes=["不想开关的话点「取消」，siboot V 会退回回环流程。"]),
                      poll, self.mobile.action().cancelled, every=1.0)
        except Cancelled:
            if self.stopped():
                raise
            log("设备：开关热点提醒被取消；退回回环路线")
            return None
        return found[0] if found else None

    def _dial_direct(self, record):
        """A tunnel direct to lockdownd (lockdown.direct_socket), or None
        to fall back to the loopback routes in `_dial`: no lockdown record,
        Airplane Mode, no source and not mobile data alone, a quiet load,
        the hotspot popup cancelled, or the direct attempt itself failing.
        On mobile data alone with no bridge yet, what the user started is
        first asked to wake the hotspot (`_wait_hotspot`)."""
        state = self._direct_state(record)
        if state is None:
            return None
        links, sources = state
        if links.offline:
            return None
        if not sources and links.mobile_only and self.mobile.can_ask():
            source = self._wait_hotspot()
            sources = [source] if source else []
        for source in sources:
            s = self._try_direct(record, source)
            if s is not None:
                return s
        return None

    def device(self):
        """A live session (reused while it answers), or why there's none. On
        mobile data alone, a new one asks for Mobile Data Mode first."""
        with self.session_lock:
            s = self.session
            kept = False
            if s is not None:
                try:
                    dm = _bounded(lambda: services.developer_mode(s), 10, session_mod.NO_ROUTE)
                    with self.lock:
                        self.i["device"]["devmode"] = dm
                    return s
                except Exception:
                    log("设备：保留的隧道无响应；正在打开新隧道")
                    s.close()
                    self.session = None
                    kept = True
            record = flow.load_record()
            if record is None:
                raise NotPairedYet(not_paired())
            s = self._dial(record, kept)
            try:
                values = services.device_values(s)
            except Exception:
                values = {}
            try:
                dm = services.developer_mode(s)
            except Exception:
                dm = None

            def field(k, rsd):
                for v in (values.get(k), s.properties.get(rsd)):
                    if isinstance(v, str) and v:
                        return v
                return ""

            model = field("ProductType", "ProductType") or record.peer.model
            kind = devicekind.remember(model)
            with self.lock:
                d = self.i["device"]
                d.update(devmode=dm, paired=True, udid=field("UniqueDeviceID", "UniqueDeviceID") or s.udid,
                         name=field("DeviceName", "DeviceName") or record.peer.name,
                         model=model, kind=kind,
                         ios=field("ProductVersion", "OSVersion"), imported=record.imported or "")
            # What JIT's choice needs (TXM or not): the model and iOS, as RSD says them.
            self.facts = {k: s.properties.get(k) for k in ("ProductType", "OSVersion")}
            self.session = s
            return s

    def _dial(self, record, kept=False):
        """A new tunnel, with the loopback on (`ensure_loopback`) and through
        Mobile Data Mode on mobile data alone: it asks for Airplane Mode
        first (`mobile.prepare`), and once more when mobile data came back
        between the route check and the dial. `kept`: the tunnel kept from
        Airplane Mode has closed. A JIT session's own tunnel is dialled the
        same way (jit.enable). A lockdown record first tries direct,
        without the loopback at all (`_dial_direct`); only its failure
        comes here."""
        s = self._dial_direct(record)
        if s is not None:
            return s
        for attempt in (1, 2):
            self.ensure_loopback()
            self.mobile.prepare(again=kept and attempt == 1 and self.mobile.on)
            try:
                self.check_route()
                s = self._open_session(record)
            except session_mod.RefusedOnMobileData:
                # Mobile data came back between the check and the dial.
                self.mobile.dial_ended(False)
                if attempt == 2 or not self.mobile.on or not self.mobile.can_ask():
                    raise
                log("蜂窝数据模式：拨号在蜂窝数据下被拒；再次请求打开飞行模式")
                continue
            except BaseException:
                self.mobile.dial_ended(False)
                raise
            self.mobile.dial_ended(True)
            break
        return s

    def _open_session(self, record):
        """A new tunnel to the iPhone. Looking for its pairing service can take
        a minute or more (session.endpoint: the saved port, 49152, mDNS, then
        every dynamic port): the install or task shows how far, and can be
        cancelled, so that isn't bounded; the tunnel then has 45 s. A bound
        on both said to join Wi-Fi when the search ran long (siboot X)."""
        def searching(pct):
            self.progress(session_mod.SEARCHING % pct, pct)

        # An imported file may open two ways (flow.routes): the likeliest
        # first, then the other; what the first said is what's reported,
        # unless the loopback itself doesn't carry it (NoRoute), which the
        # other wouldn't change.
        ways = flow.routes(record)
        first = None
        for at, way in enumerate(ways):
            where = session_mod.lockdown_endpoint() if way == flow.LOCKDOWN else session_mod.endpoint(searching)
            try:
                return _bounded(lambda: session_mod.Session(record, where), 45, session_mod.NO_ANSWER)
            except session_mod.NoRoute:
                raise
            except session_mod.OpenError as e:
                first = first or e
                if at + 1 < len(ways):
                    log("设备：%s 路线没打开（%s）；正在尝试 %s" % (way, e, ways[at + 1]))
        raise first or session_mod.OpenError("这个配对文件里没有 siboot V 能用的记录")

    def drop_session(self):
        with self.session_lock:
            if self.session is not None:
                self.session.close()
            self.session = None

    def device_for_tool(self):
        """The device for a tool: a pairing is needed already."""
        try:
            return self.device()
        except session_mod.NotPaired:
            raise Failure(not_paired())

    def pairing_network(self):
        """Pairing needs Wi-Fi, mobile data or not: siboot announces itself to
        Settings at the Wi-Fi address. A stand-in iPhone (SIBOOT_DEVICE)
        passes, as it passes the route check."""
        if session_mod.override_endpoint():
            return
        links = netinfo.links()
        if links.known and not links.wifi:
            log("配对：不在 Wi-Fi 上（%s）" % links.summary())
            raise Failure(PAIRING_NEEDS_WIFI, {"title": "配对需要 Wi-Fi", "action": None, "steps": [
                "连接 Wi-Fi 并保持回环打开。", "再试一次。siboot V 只需配对" + devicekind.this_spaced() + "一次；之后"
                "蜂窝数据模式（beta）就能在蜂窝数据下使用。"]})

    def pair_now(self):
        """A new pairing: announced to Settings, the code shown when it asks
        (on the page, and in the Picture in Picture that keeps a-Shell
        running behind Settings). Below iOS 27 Settings has no Pair with
        siboot: a pairing file is imported instead."""
        if not flow.can_self_pair():
            raise Failure(NEEDS_PAIRING_FILE % ashell.ios_text(), import_guide())
        self.pairing_network()
        go = self.ask("pairing", "配对" + devicekind.this(), button="开始配对", steps=[
            "点「开始配对」，然后打开「设置 › 隐私与安全性 › 开发者模式」。",
            "点底部的「与 siboot V 配对」。",
            "输入你的密码，然后输入 siboot V 的配对码。",
            "回到 %s。" % ashell.app_name()], notes=[
            "「设置」里没有「开发者模式」？配对开始后它就会出现。",
            "画中画会在你停留在「设置」时保持 siboot V 运行，并显示配对码。"]) is True
        if not go:
            raise Cancelled("配对已取消。")

        def on_event(kind, value):
            # Called from the announcer's threads: shown, never raised from.
            if kind == "waiting":
                with self.lock:
                    self.i["pairing"] = {"code": None}
                self.show("正在等待「设置」")
            elif kind == "code":
                code, attempt = value
                with self.lock:
                    self.i["pairing"] = {"code": code}
                self.show("在「设置」里输入新的配对码" if attempt > 1 else "在「设置」里输入配对码")
            elif kind == "wrong":
                with self.lock:
                    self.i["pairing"] = {"code": None}
                self.show("配对码不对。再点一次「与 siboot V 配对」获取新码（还剩 %d 次机会）。" % value)
            elif kind == "suspended":
                # The Picture in Picture was closed (or never played): the page says why Settings showed nothing.
                with self.lock:
                    if self.i["pairing"] is not None:
                        self.i["pairing"] = dict(self.i["pairing"], stopped=value)
            elif kind == "paired":
                self.show("已与 %s 配对" % value)

        try:
            record = flow.run(on_event, getattr(self.local, "cancel", None))
        except flow.Failed as e:
            raise Cancelled(str(e)) if str(e) == flow.CANCELLED else Failure(str(e))
        finally:
            with self.lock:
                self.i["pairing"] = None
        self.drop_session()
        kind = devicekind.remember(record.peer.model)
        with self.lock:
            self.i["device"].update(paired=True, udid=record.peer.udid, name=record.peer.name,
                                    model=record.peer.model, kind=kind, imported="",
                                    records=record_kinds(record))
            self.i["targets"] = None
        return record

    # ------------------------------------------------------------ Apple

    def apple(self):
        """The signed-in Apple ID: kept while its token lasts, the saved one
        renewed without a password, else a sign-in popup."""
        self.mobile.require_internet("apple")
        with self.apple_lock:
            if self.apple_pair and self.apple_pair[1].token_fresh():
                return self.apple_pair
            saved = gsa.Account.load()
            if saved is not None:
                self.status("正在用保存的登录状态登录")
                try:
                    self.apple_pair = gsa.resume()
                    return self.apple_pair
                except Exception as e:
                    log("Apple：保存的登录状态失效（%s）；正在请求输入密码" % e)
            answer = self.ask("signin", "用你的 Apple ID 登录", "你的密码只会发送给 Apple，绝不会被保存。",
                              email=saved.email if saved else "")
            if not isinstance(answer, dict):
                raise Cancelled("登录已取消。")
            email = str(answer.get("email") or "").strip().lower()
            password = str(answer.get("password") or "")
            if not email or not password:
                raise Cancelled("登录已取消。")

            def ask_code(prompt):
                v = self.ask("code", "验证码", prompt.message,
                             ["%s\t%s" % (value, label) for value, label in prompt.options])
                return v if isinstance(v, str) else None

            try:
                gs, account = gsa.login(email, password, ask_code, self.status, sources.client())
            except gsa.Cancelled:
                raise Cancelled("登录已取消。")
            try:
                account.save()
            except OSError as e:
                raise Failure("已登录，但登录状态没能保存：%s" % e)
            with self.lock:
                self.i["account"]["email"] = account.email
            self.apple_pair = (gs, account)
            return self.apple_pair

    def portal(self, apple):
        return portal_mod.Portal(apple[0], apple[1])

    def team(self, apple):
        """The team that signs: saved, or asked once when Apple lists several."""
        saved = saved_team()
        if saved and saved[2] is not None:
            return portal_mod.Team(saved[0], saved[1], "", saved[2])
        self.status("正在读取你的开发者团队")
        teams = self.portal(apple).teams()
        if not teams:
            raise Failure("这个 Apple ID 没有开发者团队。")
        team = teams[0]
        if len(teams) > 1:
            labels = ["%s · %s (%s)" % ("免费" if t.free else "付费", t.name, t.id) for t in teams]
            pick = self.choose("用哪个团队签名？", "免费团队的应用有效期 7 天，付费团队的一年。", labels)
            if pick not in labels:
                raise Cancelled("已取消。")
            team = teams[labels.index(pick)]
        try:
            state.write_private(state.path("team"), "%s\n%s\n%s" % (team.id, team.name, "free" if team.free else "paid"))
        except OSError:
            pass
        with self.lock:
            self.i["account"].update(team=team.id, team_name=team.name, free=team.free)
        return team

    def sign_in_handoff(self, apple, team, cert):
        """What SideStore and Madeira take over with a sign-in."""
        gs, account = apple
        with gs.anisette_lock:
            a = gs.anisette
            identifier, adi_pb, server = a.keychain_id, a.adi_pb, a.server
        if not adi_pb:
            return None
        servers = [server] + [s for s in anisette.SERVERS if s != server and "win." not in s]
        try:
            data = p12.pkcs12(cert.der, cert.key, cert.machine_id, "siboot")
        except Exception as e:
            log("移交：没有给登录状态的 .p12：%s" % e)
            return None
        return handoff.SignIn(account.email, account.adsid, team.id, account.xcode_token,
                              account.xcode_expiry_ms // 1000, data, cert.machine_id, identifier, adi_pb, servers)

    def context(self, apple, team):
        with self.lock:
            udid, name = self.i["device"]["udid"], self.i["device"]["name"] or devicekind.word()
        return install.Context(self.portal(apple), team, udid, name, self.choose, self.status, self.progress)

    # ------------------------------------------------------------ Install

    def choose_build(self, build, channel):
        with self.lock:
            offered = catalog.channels(build, self.i["madeira_stable"] is True)
            channel = channel if channel in offered else offered[0]
            self.i["choice"] = {"build": build, "channel": channel, "version": None}
            self.i["versions"] = None
            if not self.i["run"]["running"]:
                self.i["run"] = self._run(build)
        if build == catalog.MADEIRA:
            def ask_github():
                released = catalog.madeira_stable_released()
                with self.lock:
                    self.i["madeira_stable"] = released
            threading.Thread(target=ask_github, daemon=True).start()

    def choose_version(self, index):
        with self.lock:
            picked = None
            if index is not None and self.i["versions"] and isinstance(self.i["versions"][1], list):
                listed = self.i["versions"][1]
                picked = listed[index] if 0 <= index < len(listed) else None
            if self.i["choice"]:
                self.i["choice"]["version"] = picked

    def _choice(self):
        with self.lock:
            return dict(self.i["choice"] or {"build": catalog.SIDEINSTALLER, "channel": catalog.STABLE,
                                             "version": None})

    def load_versions(self):
        c = self._choice()
        with self.lock:
            ios = self.i["device"]["ios"] or "27.0"
            self.i["versions"] = None
        key = "%s|%s" % (c["build"], c["channel"])

        def load():
            try:
                listed = catalog.versions(c["build"], c["channel"], ios)
            except catalog.CatalogError as e:
                listed = str(e)
            with self.lock:
                self.i["versions"] = (key, listed)

        threading.Thread(target=load, daemon=True, name="versions").start()

    def set_custom(self, path):
        """Keeps an IPA the page sent (downloads/Custom.ipa) as Custom."""
        peek = bundle.peek(path)
        names = bundle.names(path)
        sidestore_inside = any("/Frameworks/SideStoreApp.framework/" in n or "/Frameworks/SideStore.framework/" in n
                               for n in names)
        custom = {"path": path, "name": peek.name, "bundle_id": peek.id, "version": peek.version,
                  "size": os.path.getsize(path), "recognized": catalog.recognize(peek.id, sidestore_inside)}
        with self.lock:
            self.i["custom"] = custom
            self.i["choice"] = {"build": catalog.CUSTOM, "channel": catalog.STABLE, "version": None}
        return custom

    def _downloaded_custom(self, url, sha256=""):
        """`url` downloaded as downloads/Custom.ipa, checked to be an IPA (and
        against `sha256` when given), and kept as Custom."""
        self.mobile.require_internet("download")
        d = catalog.downloads_dir()
        os.makedirs(d, exist_ok=True)
        dest = os.path.join(d, "Custom.ipa")
        part = os.path.join(d, "Custom.part")
        _, sha = catalog.fetch(url, part, lambda done, total: self.progress(
            "正在下载 %d / %d MB" % (done // 1000000, total // 1000000), done * 100 // max(total, 1)))
        if sha256 and sha256.lower() != sha:
            os.remove(part)
            raise Failure("下载内容与软件源的校验和不一致。")
        if not catalog.is_zip(part):
            os.remove(part)
            raise Failure("那个链接不是 IPA。")
        self.rescue_custom()
        os.replace(part, dest)
        return self.set_custom(dest)

    def custom_kept(self, name):
        """A kept download picked as Custom: only a file all_kept lists, by
        its bare name. Nothing is downloaded or copied."""
        if not name or os.path.basename(name) != name or not name.endswith(".ipa"):
            raise Failure("这不是 siboot V 保留的下载文件。")
        for path, _k in catalog.all_kept():
            if os.path.basename(path) == name and os.path.isfile(path) and not os.path.islink(path):
                custom = self.set_custom(path)
                return "%s 已准备好安装。" % (custom["name"] or "这个 IPA")
        raise Failure("这个已下载的包不在了。")

    def custom_from_link(self, url):
        if not url.startswith(("https://", "http://")):
            raise Failure("请粘贴 IPA 的完整 https:// 链接。")
        custom = self._downloaded_custom(url)
        return "%s 已准备好安装。" % (custom["name"] or "这个 IPA")

    def rescue_custom(self):
        """A Custom.ipa left uninstalled (siboot quit, or a new download is
        about to take its place): kept under its own name and listed with
        the downloads, so it isn't lost. One that can't be read is removed."""
        src = os.path.join(catalog.downloads_dir(), "Custom.ipa")
        if not os.path.isfile(src) or os.path.islink(src):
            return
        try:
            peek = bundle.peek(src)
        except Exception:
            try:
                os.remove(src)
            except OSError:
                pass
            return
        dest = os.path.join(catalog.downloads_dir(),
                            "Custom (%s).ipa" % peek.id.replace("/", "-"))
        try:
            os.replace(src, dest)
        except OSError as e:
            log("下载：%s 仍留在 %s（%s）" % (peek.name, src, e))
            return
        catalog.keep_info(dest, {"build": catalog.CUSTOM, "channel": catalog.STABLE,
                                 "version": peek.version, "key": "",
                                 "size": os.path.getsize(dest), "sha256": "",
                                 "name": peek.name})
        with self.lock:
            if self.i["custom"] and self.i["custom"]["path"] == src:
                self.i["custom"]["path"] = dest
        log("下载：%s 未安装，已保留到已下载" % peek.name)

    def keep_custom(self, prepared):
        """A custom IPA once installed, kept under a name of its own: the next
        one picked would take downloads/Custom.ipa's place, and a refresh that
        signs the app again needs this one. Listed with the other downloads."""
        with self.lock:
            src = self.i["custom"]["path"] if self.i["custom"] else ""
        if not src or not os.path.isfile(src):
            return src
        # Picked from the kept downloads: it already has its own name and
        # record. Moving or re-recording it would orphan the catalog entry
        # (the next catalog install would download it again), so it stays
        # where it is and the refresh record points at that path.
        if any(os.path.abspath(p) == os.path.abspath(src) for p, _k in catalog.all_kept()):
            return src
        dest = os.path.join(catalog.downloads_dir(), "Custom (%s).ipa" % prepared.original_id.replace("/", "-"))
        if os.path.abspath(src) != os.path.abspath(dest):
            try:
                os.replace(src, dest)
            except OSError as e:
                log("安装：%s 仍留在 %s（%s）" % (prepared.name, src, e))
                return src
            with self.lock:
                if self.i["custom"] and self.i["custom"]["path"] == src:
                    self.i["custom"]["path"] = dest
        catalog.keep_info(dest, {"build": catalog.CUSTOM, "channel": catalog.STABLE, "version": prepared.version,
                                 "key": "", "size": os.path.getsize(dest), "sha256": "", "name": prepared.name})
        return dest

    def set_step(self, key, st):
        with self.lock:
            for s in self.i["run"]["steps"]:
                if s["key"] == key:
                    s["state"] = st

    def start_install(self):
        c = self._choice()
        with self.lock:
            custom = self.i["custom"]
        if c["build"] == catalog.CUSTOM and custom is None:
            raise Failure("请先选择一个 IPA。")
        started_job = self._start()
        if started_job is None:
            raise Failure(BUSY)
        number, cancel = started_job
        name = custom["name"] if c["build"] == catalog.CUSTOM else catalog.SHORT[c["build"]]
        with self.lock:
            self.i["run"] = dict(self._run(c["build"]), build=c["build"], name=name, running=True)
            self.i["task"] = None

        def run():
            self.local.cancel = cancel
            mobile = self.mobile.begin("安装", cancelled="安装已取消。")
            try:
                try:
                    done, error, guide = self.install_run(c, custom), None, None
                except Failure as e:
                    done, error, guide = None, str(e), e.guide
                except Exception as e:
                    done, error, guide = None, words(e), None
                self.mobile.finish(mobile)
                with self.lock:
                    if self.job != number or cancel.is_set():
                        log("安装：取消后结束")
                        return
                    r = self.i["run"]
                    r.update(running=False, progress=None)
                    if error is None:
                        log("安装：完成：%s" % done["title"])
                        r["done"] = done
                    else:
                        log("安装：已停止：%s" % error)
                        # A cancel (a popup closed) isn't a failure: the step is left undone.
                        st = PENDING if error.endswith("cancelled.") else FAILED
                        for s in r["steps"]:
                            if s["state"] in (ACTIVE, WAITING):
                                s["state"] = st
                                break
                        r["error"], r["guide"] = error, guide
                    self.i["question"], self.i["pairing"] = None, None
            finally:
                self.busy_lock.release()

        threading.Thread(target=run, daemon=True, name="install").start()

    def cancel_install(self):
        with self.lock:
            r = self.i["run"]
            if r["running"]:
                r.update(running=False, progress=None, error="安装已取消。")
                for s in r["steps"]:
                    if s["state"] in (ACTIVE, WAITING):
                        s["state"] = PENDING
                if self.current is not None:
                    self.current.set()
            self.i["pairing"] = None
        self._close_questions()
        log("安装：已取消")

    def get_build(self, build, c, ios):
        """The IPA of one of SideInstaller's builds: the newest (or the version
        picked under Advanced), downloaded unless it's kept already. When the
        newest can't be asked for (GitHub blocked, or no internet), the copy
        kept from an earlier install is installed. (path, Release or None)"""
        self.mobile.require_internet("download")
        ios = ios or "27.0"
        self.status("正在查找最新版 %s" % catalog.NAMES[build])
        release = c["version"]
        if release is None:
            try:
                release = catalog.latest(build, c["channel"], ios)
            except catalog.CatalogError as e:
                kept = catalog.kept_path(build, c["channel"])
                k = catalog.kept(kept)
                if k:
                    log("安装：%s；正在安装保留的 %s %s" % (e, catalog.NAMES[build], k.get("version")))
                    return kept, None
                raise Failure("%s 如果 GitHub 被屏蔽：请关闭 Loopback，连接能访问 GitHub 的 VPN，"
                              "再轻点「安装」。siboot V 会先获取 %s，然后再要求开启 Loopback。"
                              % (e, catalog.SHORT[build]))
        dest = catalog.kept_path(build, c["channel"], c["version"].version if c["version"] else None)
        name = catalog.SHORT[build]
        path = catalog.download(build, c["channel"], release, dest, lambda done, total: self.progress(
            "正在下载 %s · %d / %d MB" % (name, done // 1000000, total // 1000000), done * 100 // max(total, 1)))
        return path, release

    def install_run(self, c, custom):
        build = c["build"]

        # 1 · Turn on Loopback (WireGuard, or LocalDevVPN where it's
        # still installed). Where GitHub is blocked it's reached only
        # through another VPN, and iOS runs one VPN at a time: while
        # Loopback isn't on, the IPA is got first (step 5, early), then
        # Loopback is asked for.
        self.set_step("network", ACTIVE)
        self.status("正在检查 Wi-Fi 和回环")
        asked, early = False, None
        # A lockdown record that can dial direct (a source now, or mobile
        # data alone, where step 3 asks for the hotspot) needs no loopback:
        # skip the check, and `_dial` falls back to it if direct fails.
        direct = self._direct_state(flow.load_record())
        while not (direct and (direct[1] or direct[0].mobile_only) and not direct[0].offline):
            why = self.note_route(session_mod.route())
            # On mobile data alone, step 3 asks whether to use Mobile Data Mode.
            if why is None or why == session_mod.MOBILE_DATA:
                break
            if why in (session_mod.NO_VPN, session_mod.WIREGUARD_TAKEN) and not asked:
                asked = True
                if build != catalog.CUSTOM:
                    self.set_step("download", ACTIVE)
                    with self.lock:
                        ios = self.i["device"]["ios"]
                    try:
                        early = self.get_build(build, c, ios)
                        self.set_step("download", DONE)
                    except Cancelled:
                        raise
                    except Exception as e:
                        # Tried again at step 5, once Loopback is on.
                        log("安装：打开回环前未能下载：%s" % words(e))
                        self.set_step("download", PENDING)
                self.set_step("network", WAITING)
                self.wait_for_loopback("安装已取消。")
                self.set_step("network", ACTIVE)
                continue
            raise Failure(session_mod.route_message(why), route_guide(why))
        self.set_step("network", DONE)

        # 2 · Get pairing file, 3 · Open the device link.
        paired_now = False
        while True:
            if flow.load_record() is None:
                if not flow.can_self_pair():
                    raise Failure(NEEDS_PAIRING_FILE % ashell.ios_text(), import_guide())
                self.set_step("pair", WAITING)
                self.pair_now()
                paired_now = True
            self.set_step("pair", DONE)
            self.set_step("connect", ACTIVE)
            self.status("正在打开设备连接")
            # An iPhone paired just now starts its pairing service then: looked for again a few times.
            last = None
            for attempt in range(3 if paired_now else 1):
                if attempt:
                    time.sleep(3)
                    self.check_cancel()
                try:
                    s = self.device()
                    last = None
                    break
                except (session_mod.OpenError, NotPairedYet) as e:
                    last = e
            if last is None:
                session = s
                break
            if isinstance(last, session_mod.NotPaired) and not paired_now:
                record = flow.load_record()
                if record is not None and record.imported:
                    # Only an iPhone that pairs with itself gets past a refused file.
                    if not flow.can_self_pair():
                        raise Failure(imported_refused(record.imported), import_guide())
                    log("安装：%s不接受导入的配对文件；正在与自身配对" % devicekind.this_spaced())
                    imported.clear()
                else:
                    log("安装：%s不再接受保存的配对；正在重新配对" % devicekind.this_spaced())
                    try:
                        os.remove(flow.record_path())
                    except OSError:
                        pass
                self.set_step("connect", PENDING)
                continue
            if isinstance(last, session_mod.LockdownClosed):
                raise Failure(str(last), import_guide())
            if isinstance(last, session_mod.NoRoute) or str(last) in (session_mod.NOT_FOUND, session_mod.MOVED):
                raise Failure(str(last))
            raise Failure("连不上%s（%s）。请检查回环后再试。" % (devicekind.this(), last))
        with self.lock:
            devmode, ios = self.i["device"]["devmode"], self.i["device"]["ios"]
        if devmode is False:
            raise Failure(DEVMODE_OFF, {"title": "打开开发者模式", "action": [
                "在「设置」中显示开发者模式", "devmode_show"], "steps": [
                "打开「设置 › 隐私与安全性 › 开发者模式」。",
                devicekind.word() + " 会重启。解锁后点「打开」。",
                "在 %s 里输入 sibootv，然后重新安装。" % ashell.app_name()]})
        need = catalog.minimum_ios(build)
        have = catalog.version_numbers(ios)
        if need and have and have[0] < need:
            raise Failure("%s 需要 iOS %d 或更高版本。" % (catalog.NAMES[build], need))
        self.set_step("connect", DONE)

        # 4 · Sign in to Apple ID.
        self.set_step("signin", ACTIVE)
        self.mobile.require_internet("install")
        apple = self.apple()
        team = self.team(apple)
        self.set_step("signin", DONE)

        # 5 · Download (done already when it came before Loopback).
        self.set_step("download", ACTIVE)
        if build == catalog.CUSTOM:
            ipa, release = custom["path"], None
        elif early is not None:
            ipa, release = early
        else:
            ipa, release = self.get_build(build, c, ios)
        self.set_step("download", DONE)

        # 6 · Sign the app.
        self.set_step("sign", ACTIVE)
        record = flow.load_record()
        ctx = self.context(apple, team)
        try:
            sh = install.shared(ctx)
        except (install.InstallError, portal_mod.PortalError) as e:
            raise sign_failure(e)
        known = (custom or {}).get("recognized") if build == catalog.CUSTOM else build
        if build == catalog.CUSTOM:
            cost = install.app_id_cost(sh, custom["bundle_id"], team)
            if cost:
                new, left, nxt = cost
                self.set_step("sign", WAITING)
                when = " 另一个名额将于 %s 释放。" % day(nxt) if nxt else ""
                if not self.confirm("使用一个 App ID 名额？", "%s 会用掉你本周剩余 %d 个 App ID 名额中的 %d 个。%s" % (
                        custom["name"], new, left, when), "安装"):
                    raise Cancelled("安装已取消。")
                self.set_step("sign", ACTIVE)
        try:
            prepared = install.sign(ctx, sh, ipa, known, record)
        except (install.InstallError, portal_mod.PortalError, bundle.BundleError, p12.P12Error) as e:
            raise sign_failure(e)
        self.set_step("sign", DONE)

        # 7 · Install.
        self.set_step("install", ACTIVE)
        self.check_cancel()
        try:
            install.install(session, prepared, lambda stage, pct: self.progress(
                "%s %d%%" % ("正在上传" if stage == "正在上传" else "正在安装", pct), pct))
        except install.InstallError as e:
            raise Failure(str(e))
        self.set_step("install", DONE)

        # 8 · Finish setup.
        self.set_step("finish", ACTIVE)
        self.status("正在移交配对文件")
        notes = []
        if prepared.build and record is not None:
            if prepared.build == catalog.SIDEINSTALLER:
                # SideInstaller takes the certificate alone, which needs no
                # anisette identity.
                sign_in = certificate_only(team.id, sh.cert)
            else:
                sign_in = self.sign_in_handoff(apple, team, sh.cert) if prepared.build in (
                    catalog.SIDESTORE, catalog.LIVECONTAINER, catalog.MADEIRA) else None
            signed = handoff.Signed(prepared.info, prepared.source,
                                    prepared.sidestore_executable or prepared.executable)
            try:
                notes += handoff.hand_over(session, prepared.build, prepared.bundle_id, record, signed,
                                           sign_in).notes
            except Exception as e:
                if prepared.build in (catalog.SIDESTORE, catalog.LIVECONTAINER):
                    raise Failure("%s 已安装，但没能把配对文件交给它（%s）。请从「工具 › 配对」写入。"
                                  % (prepared.name, e))
                notes.append("没能把配对文件给 %s（%s）。" % (prepared.name, e))
        if prepared.watch_apps:
            notes.append("它的 Apple Watch 应用被略过了：侧载应用没法把应用装到 Watch 上。")
        if build == catalog.CUSTOM:
            ipa = self.keep_custom(prepared)
        first = all(e.team != team.id for e in install.installed())
        install.remember(install.Installed(
            bundle_id=prepared.bundle_id, original_id=prepared.original_id, name=prepared.name,
            version=prepared.version, build=prepared.build or "", channel=c["channel"], ipa=ipa, team=team.id,
            cert_serial=prepared.cert_serial, expires=prepared.expires, installed_at=install.now()))
        with self.lock:
            self.i["apps"] = self.i["targets"] = self.i["jit_apps"] = None
        self.set_step("finish", DONE)
        if release is not None:
            log("安装：%s %s 已安装为 %s" % (catalog.NAMES[build], release.version, prepared.bundle_id))
        lc_certificate = None
        if prepared.build in (catalog.LIVECONTAINER, catalog.LIVECONTAINER_ONLY) \
                or prepared.original_id == "com.kdt.livecontainer":
            try:
                lc_certificate = livecontainer_certificate_url(
                    p12.pkcs12(sh.cert.der, sh.cert.key, sh.cert.machine_id, "siboot"), sh.cert.machine_id)
            except Exception as e:
                log("安装：没有给 LiveContainer 的证书链接：%s" % e)
        return {"title": "%s 已安装" % prepared.name, "notes": notes, "trust": first,
                "open": catalog.URL_SCHEMES.get(prepared.build) if prepared.build else None,
                "lc_certificate": lc_certificate}

    # ------------------------------------------------------------ Tools

    def load_apps(self):
        """Tools › Sideloaded apps: apps installed with a profile, each with the
        profile that expires last. My apps shows the ones siboot installed
        (`by_siboot`), which can all be refreshed: a new profile needs no IPA,
        and signing again uses the one siboot kept."""
        s = self.device_for_tool()
        self.status("正在读取 %s 上的应用和描述文件" % devicekind.word())
        apps = services.installed_apps(s)
        try:
            profiles = [bundle.profile_plist(p) for p in services.profiles(s)]
        except Exception as e:
            log("应用：没有描述文件（%s）" % e)
            profiles = []
        kept = install.installed()
        listed = []
        for a in apps:
            if a.get("ProfileValidated") is not True or _text(a, "SignerIdentity") == \
                    "Apple iPhone OS Application Signing":
                continue
            bid = _text(a, "CFBundleIdentifier")
            app_id = _text(a.get("Entitlements"), "application-identifier")
            expires = 0
            for p in profiles:
                pid = _text(p.get("Entitlements"), "application-identifier")
                if pid and (pid == app_id or pid.endswith("." + bid) or (pid.endswith("*") and
                                                                         app_id.startswith(pid[:-1]))):
                    expires = max(expires, install._unix(p.get("ExpirationDate")))
            record = next((e for e in kept if e.bundle_id == bid), None)
            listed.append({"bundle_id": bid, "name": display_name(a), "version": _text(a, "CFBundleShortVersionString"),
                           "app_id": app_id, "expires": expires, "refreshable": record is not None,
                           "by_siboot": record is not None, "build": record.build if record else "",
                           "original_id": record.original_id if record else ""})
        listed.sort(key=lambda a: (a["expires"], a["name"]))
        with self.lock:
            self.i["apps"] = listed
        return ""

    def refresh(self, only=None):
        """Refreshes apps siboot installed: a new profile when it's signed with
        the certificate siboot signs with, else signed and installed again
        from the IPA it was installed from."""
        entries = [e for e in install.installed() if only is None or e.bundle_id == only]
        if not entries:
            raise Failure("这个应用不是 siboot V 安装的，它没有可用来重新签名的 IPA。" if only else
                          "siboot V 还没安装过应用：没有可续签的。")
        session = self.device_for_tool()
        self.mobile.require_internet("refresh")
        apple = self.apple()
        team = self.team(apple)
        ctx = self.context(apple, team)
        sh = install.shared(ctx)
        try:
            on_device = [_text(a, "CFBundleIdentifier") for a in services.installed_apps(session)]
        except Exception:
            on_device = []
        done, failed = [], []
        record = flow.load_record()
        for entry in entries:
            if on_device and entry.bundle_id not in on_device:
                log("续签：%s 已不在%s上；正在忘记它" % (entry.bundle_id, devicekind.this_spaced()))
                install.save([e for e in install.installed() if e.bundle_id != entry.bundle_id])
                continue
            self.status("正在续签 %s" % entry.name)
            try:
                try:
                    expires = install.refresh_profile(ctx, session, sh, entry)
                except install.InstallError as why:
                    log("续签：%s 需要重新签名：%s" % (entry.name, why))
                    if not os.path.isfile(entry.ipa):
                        raise Failure("%s：它的 IPA 不见了；请在「安装」标签页重新安装" % entry.name)
                    prepared = install.sign(ctx, sh, entry.ipa, catalog.from_key(entry.build), record)
                    install.install(session, prepared, lambda stage, pct: self.progress("%s %d%%" % (stage, pct), pct))
                    entry.cert_serial = prepared.cert_serial
                    expires = prepared.expires
                entry.expires = expires
                done.append(entry.name)
                install.remember(entry)
            except Cancelled:
                raise
            except Exception as e:
                failed.append("%s：%s" % (entry.name, e))
        # Read again, so the list shows the new days.
        try:
            self.load_apps()
        except Exception:
            with self.lock:
                self.i["apps"] = None
        if not failed:
            return "已续签：%s。" % (", ".join(done) if done else "无")
        raise Failure("已续签 %d / %d。%s" % (len(done), len(done) + len(failed), " ".join(failed)))

    def delete_app(self, bundle_id):
        s = self.device_for_tool()
        self.status("正在删除应用")
        services.uninstall(s, bundle_id)
        install.save([e for e in install.installed() if e.bundle_id != bundle_id])
        with self.lock:
            self.i["apps"] = None
        return "已删除。"

    def load_certs(self):
        """Tools › Certificates."""
        apple = self.apple()
        team = self.team(apple)
        self.status("正在读取证书")
        listed = [c.json() for c in self.portal(apple).certificate_list(team.id)]
        with self.lock:
            self.i["certs"] = listed
        return ""

    def use_certificate(self, data, password):
        """Tools › Certificates › Use SideStore's certificate: SideStore's
        answer (the .p12 it keeps) checked against the team's certificates,
        then signed with from now on once the user says yes, so on a free
        Apple ID siboot and SideStore stop revoking each other's."""
        key, refused = None, None
        try:
            key = p12.open_p12_trying(data, list(dict.fromkeys([password, ""])))[1]
        except p12.WrongPassword as e:
            refused = e
        apple = self.apple()
        team = self.team(apple)
        if key is None:
            key = self.sidestore_key(data, {password, ""}, apple, team, refused)
        self.status("正在检查证书")
        cert = self.portal(apple).certificate_with_key(team.id, key)
        if cert is None:
            raise Failure("那个证书不在这个 Apple ID 下。它可能已被撤销，或者 SideStore 用的是另一个 Apple ID。")
        if portal_mod.signs_with(key):
            return "siboot V 已经在用“%s”了。" % cert.name
        if not self.confirm("使用 SideStore 的证书？", "siboot V 将用“%s”（…%s）签名。不会撤销任何证书。"
                            % (cert.name, cert.serial[-6:]), "使用它"):
            raise Failure("没有做任何更改。")
        portal_mod.use_key(key)
        log("证书：从现在起用 %s（%s）签名" % (cert.name, cert.serial))
        try:
            self.load_certs()
        except Exception:
            pass
        return "siboot V 现在用“%s”签名。" % cert.name

    def sidestore_key(self, data, tried, apple, team, refused):
        """The key in SideStore's .p12 when neither the password SideStore
        sent nor the empty one opens it: SideStore 0.6.4 sends a certificate
        kept from 0.5.x with its machine identifier, while AltSign wrote it
        with the empty password, and other builds used the certificate's
        machine identifier or serial number. So each of the team's
        certificates' is tried, as SideStore does with its own archive
        (SideInstaller #130). The passwords never reach the log."""
        self.status("正在打开 SideStore 的证书")
        more = []
        for c in self.portal(apple).certificates(team.id):
            for k in ("machineId", "serialNumber", "serialNum"):
                v = c.get(k)
                if isinstance(v, str) and v and v not in tried:
                    tried.add(v)
                    more.append(v)
        try:
            _, key, _ = p12.open_p12_trying(data, more)
        except p12.WrongPassword:
            log("证书：SideStore 的 .p12 用 %d 个密码都没打开（%s）" % (len(tried), refused))
            raise Failure("SideStore 的证书打不开：SideStore 发来的密码、空密码、以及这个 Apple ID 的各个证书 ID，"
                          "都不是它的密码。")
        log("证书：SideStore 的 .p12 用团队的某个证书 ID 打开了")
        return key

    def revoke(self, serial):
        apple = self.apple()
        team = self.team(apple)
        self.status("正在撤销")
        self.portal(apple).revoke(team.id, serial)
        self.load_certs()
        return "已撤销。"

    def export_certificate(self, password):
        """The certificate siboot signs with, as a .p12 for another signer."""
        apple = self.apple()
        team = self.team(apple)
        cert = self.portal(apple).own_certificate(team.id)
        if cert is None:
            raise Failure("siboot V 在这个 Apple ID 下还没有证书：先安装一个应用，就会生成证书。")
        data = p12.pkcs12(cert.der, cert.key, password, "siboot")
        return {"name": "siboot V %s.p12" % team.id, "data": base64.b64encode(data).decode(),
                "type": "application/x-pkcs12"}

    def _pairing_targets(self, s):
        """The pairing table's apps on the iPhone. A LiveContainer siboot V
        installed on its own (no SideStore inside) is left out: the table's
        LiveContainer entry writes into the built-in SideStore's folder,
        which it hasn't got. One installed elsewhere stays, as before."""
        standalone = {e.bundle_id for e in install.installed()
                      if e.build == catalog.LIVECONTAINER_ONLY}
        return [(t, bid, shown) for t, bid, shown in handoff.match_targets(services.installed_apps(s))
                if bid not in standalone]

    def load_targets(self):
        """Tools › Pairing: the installed apps that read a pairing file."""
        s = self.device_for_tool()
        self.status("正在扫描应用")
        listed = [{"target": t.name, "bundle_id": bid, "name": shown}
                  for t, bid, shown in self._pairing_targets(s)]
        with self.lock:
            self.i["targets"] = listed
        return ""

    def write_pairing(self, only=None):
        s = self.device_for_tool()
        record = flow.load_record()
        if record is None:
            raise Failure(not_paired())
        written = []
        for target, bid, shown in self._pairing_targets(s):
            if only is not None and bid != only:
                continue
            self.status("正在把配对文件写入 %s" % shown)
            try:
                handoff.write_into(s, target, bid, record)
            except Exception as e:
                raise Failure("%s：%s" % (shown, words(e)))
            written.append(shown)
        if not written:
            raise Failure("你的应用里没有使用配对文件的。")
        return "已写入 %s。重新打开它即可使用。" % ", ".join(written)

    def export_pairing(self):
        """The pairing file as apps get it: siboot's own RemotePairing record,
        or the file imported, under its own name (as a .plist, which Files
        opens and siboot saves)."""
        record = flow.load_record()
        if record is None:
            raise Failure(not_paired())
        name = "rp_pairing_file.plist"
        if record.imported:
            stem = os.path.splitext(os.path.basename(record.imported))[0] or "pairing_file"
            name = stem + ".plist"
        with self.lock:
            udid = self.i["device"]["udid"]
        return {"name": name, "type": "application/x-plist",
                "data": base64.b64encode(record.handed_over(udid)).decode()}

    def import_pairing(self, filename, data):
        """A pairing file picked in Files (the page sends it whole, in base64):
        the pairing siboot connects with from now on, in place of the one
        before, as SideInstaller's Import pairing file. Its words for the
        page."""
        if self.busy():
            raise Failure(BUSY)
        try:
            raw = base64.b64decode(data or "", validate=True)
        except (ValueError, TypeError):
            raise Failure("文件没有完整接收。")
        try:
            k = flow.import_file(raw, filename)
        except ValueError as e:
            log("配对：%s 不是配对文件（%d 字节）" % (os.path.basename(filename or ""), len(raw)))
            raise Failure(str(e))
        record = flow.load_record()
        self.drop_session()
        with self.lock:
            # What the network says (Loopback on or off) stays: only the pairing changed.
            was = self.i["device"]
            self.i["device"] = dict(unpaired_device(), paired=True, udid=k.udid, imported=record.imported,
                                    records=record_kinds(record),
                                    **{n: was.get(n) for n in ("vpn", "via", "mobile", "kind")})
            self.i["targets"] = self.i["apps"] = self.i["jit_apps"] = self.i["lc_apps"] = None
        log("配对：已导入 %s（%d 字节，%s 记录%s%s）" % (
            record.imported, len(raw), k.records(), "s" if k.remote and k.lockdown else "",
            "，UDID %s" % k.udid if k.udid else ""))
        said = "已导入 %s。siboot V 从现在起用它连接。" % record.imported
        if not k.remote and ashell.ios_version() is not None and not flow.lockdown_works():
            # Nothing stops the import: the connection says it again, with the way out.
            said += (" 它只有 lockdown 记录，iOS %s 会拒绝通过回环使用它：请改做远程配对文件"
                     "（idevice_pair › Remote pairing）。" % ashell.ios_text())
        return said

    def pair_again(self):
        if not flow.can_self_pair():
            raise Failure(NEEDS_PAIRING_FILE % ashell.ios_text(), import_guide())
        self.pairing_network()
        self.check_route()
        record = self.pair_now()
        return "已与 %s 配对。" % record.peer.name

    def load_app_ids(self):
        """Tools › Entitlements: the team's App IDs."""
        apple = self.apple()
        team = self.team(apple)
        self.status("正在读取 App ID")
        listed = [{"id": a.id, "identifier": a.identifier, "name": a.name, "expires": a.expires}
                  for a in self.portal(apple).app_ids(team.id)]
        with self.lock:
            self.i["app_ids"] = listed
        return ""

    def add_capabilities(self, app_id, capabilities):
        apple = self.apple()
        team = self.team(apple)
        p = self.portal(apple)
        app = next((a for a in p.app_ids(team.id) if a.id == app_id), None)
        if app is None:
            raise Failure("那个 App ID 已不存在。")
        ok, refused = [], []
        for cap in capabilities:
            self.status("正在向 Apple 申请 %s" % cap)
            try:
                p.add_capability(team.id, app, cap)
                ok.append(cap)
            except portal_mod.PortalError as e:
                refused.append(str(e))
        msg = "" if not ok else ("已为 %s 开启 %s。应用重新签名并安装后即可获得（「我的应用 › 续签」，"
                                 "或重新安装它）。" % (app.identifier, ", ".join(ok)))
        if refused:
            msg = (msg + " " + " ".join(refused)).strip()
        if not ok:
            raise Failure(msg)
        return msg

    def load_jit_apps(self):
        """Tools › JIT: the apps that can be debugged (get-task-allow), with
        the script Auto picks for each."""
        s = self.device_for_tool()
        self.status("正在读取应用")
        listed = sorted(({"bundle_id": _text(a, "CFBundleIdentifier"), "name": display_name(a),
                          "jit_auto": jit.choose(display_name(a), _text(a, "CFBundleIdentifier"),
                                                 jit_requests_of(_text(a, "CFBundleIdentifier")), self.facts)}
                         for a in services.installed_apps(s)
                         if isinstance(a.get("Entitlements"), dict) and a["Entitlements"].get("get-task-allow") is True),
                        key=lambda a: a["name"])
        with self.lock:
            self.i["jit_apps"] = listed
            self.i["jit_txm"] = jit.has_txm(self.facts or {})
        return ""

    def enable_jit(self, bundle_id, name, script=None):
        """JIT for an app: the developer disk image (once), then the app started
        under the debugger and served as StikDebug serves it (device/jit.py).
        `script`: the user's choice (`siboot openjit APP script`), else the
        one saved for the app (Tools › JIT), else Auto (`jit.choose`)."""
        chosen = script or state.settings()["jit_scripts"].get(bundle_id) or None
        s = self.jit_device()
        e = next((x for x in install.installed() if x.bundle_id == bundle_id), None)
        if e is not None and not e.jit_read and not chosen and os.path.isfile(e.ipa):
            # What Auto goes by when StikDebug's lists don't name the app: its code, read once.
            self.status("正在读取 %s" % name)
            try:
                found = sorted(bundle.jit_requests(e.ipa))
            except bundle.BundleError as err:
                log("JIT：没能读取 %s 的代码：%s" % (name, err))
            else:
                log("JIT：%s 以 %s 方式请求 JIT" % (name, " 和 ".join(found) or "无脚本"))
                saved = install.installed()
                for x in saved:
                    if x.bundle_id == bundle_id:
                        x.jit_requests, x.jit_read = found, True
                install.save(saved)
        script = jit.choose(name, bundle_id, jit_requests_of(bundle_id), self.facts, chosen)
        record = flow.load_record()
        # A served app's own tunnel goes through Mobile Data Mode too: on mobile
        # data alone, Airplane Mode is asked for again before it opens.
        return jit.enable(s, lambda: self._dial(record), bundle_id, name, self.status, script)

    def jit_device(self):
        """The iPhone's services for JIT: the developer disk image on it
        (downloaded once, asked first)."""
        s = self.device_for_tool()
        if not jit.ddi_installed(s):
            # iOS 26.4 and later take a cryptex; iOS 17 to 26.3 (an imported
            # pairing file) the personalized image (jit.uses_cryptex).
            if not jit.ddi_kept(s):
                try:
                    size = jit.ddi_download_size(sources.client(), s)
                except Exception:
                    size = 0
                mb = "（%d MB）" % (size // 1000000) if size > 0 else ""
                if not self.confirm("下载开发者磁盘镜像？", "JIT 需要它在%s上。siboot V "
                                    "只下载一次%s。" % (devicekind.this_spaced(), mb), "下载"):
                    raise Cancelled("JIT 已取消。")
            # Downloaded or not, Apple signs it for this iPhone.
            self.mobile.require_internet("disk image")
        if jit.ensure_ddi(s, sources.client(), self.status):
            # debugserver appears with the image: RSD is asked again.
            s = self.services_again(s)
        return s

    def lc_id(self, s):
        """LiveContainer's identifier on the iPhone (the first one: its copies
        share its apps), else the one siboot installed."""
        ids = [_text(a, "CFBundleIdentifier") for a in services.installed_apps(s)]
        lc = next((i for i in ids if i.lower().startswith("com.kdt.livecontainer")), None) or next(
            (e.bundle_id for e in install.installed()
             if e.build in (catalog.LIVECONTAINER, catalog.LIVECONTAINER_ONLY)
             or e.original_id.lower().startswith("com.kdt.livecontainer")), None)
        if lc is None:
            raise Failure("%s上没有 LiveContainer：请先在「安装」标签页安装它。" % devicekind.this_spaced())
        return lc

    def load_lc_apps(self):
        """Tools › JIT › In LiveContainer: LiveContainer's apps, read in its
        own Documents (lcapps.py), kept for `siboot openjit lc`."""
        s = self.device_for_tool()
        lc = self.lc_id(s)
        self.status("正在读取 LiveContainer")
        afc = services.app_container(s, lc, False)
        try:
            apps = lcapps.read(afc)
        finally:
            afc.close()
        lcapps.save(lc, apps)
        with self.lock:
            self.i["lc_apps"] = apps
            self.i["jit_txm"] = jit.has_txm(self.facts or {})
        log("LiveContainer：%s 里有 %d 个应用" % (lc, len(apps)))
        return ""

    def enable_jit_lc(self, bundle_id, script=None):
        """JIT for an app inside LiveContainer, in one tap: LiveContainer
        started under the debugger with the app as its `selected` one, as its
        own JIT launch does (lcapps.py), served as StikDebug serves it.
        `script`: the user's choice (`siboot openjit lc APP script`), else the
        one saved for the app (Tools › JIT: "lc:" and its identifier), else
        LiveContainer's (Universal: its apps ask through its process)."""
        s = self.jit_device()
        lc = self.lc_id(s)
        before = (lcapps.saved() or {"apps": []})["apps"]
        self.status("正在读取 LiveContainer")
        afc = services.app_container(s, lc, False)
        try:
            a = lcapps.find(afc, bundle_id, before)
            if a is not None:
                lcapps.give_container(afc, a["folder"], a["bundle_id"])
        finally:
            afc.close()
        if a is None:
            raise Failure("LiveContainer 里没有 %s，或者它被隐藏/锁定了。" % bundle_id.strip())
        chosen = script or state.settings()["jit_scripts"].get(lcapps.PREFIX + a["bundle_id"]) or None
        script = jit.choose(a["name"], lc, [], self.facts, chosen)
        record = flow.load_record()
        return jit.enable(s, lambda: self._dial(record), lc, a["name"], self.status, script,
                          ["-selected", a["folder"]])

    def services_again(self, s):
        """The device's services once the disk image is on. In Mobile Data
        Mode RSD is asked through the tunnel open, since a new tunnel needs
        Airplane Mode again; otherwise, or when that doesn't list
        debugserver, a new session is opened."""
        if self.mobile.on:
            try:
                s.discover()
                if jit.DEBUG_PROXY in s.services:
                    log("JIT：已通过打开的隧道重新询问 RSD")
                    return s
                log("JIT：重新询问 RSD 没有列出 debugserver；正在打开新隧道")
            except session_mod.OpenError as e:
                log("JIT：通过打开的隧道重新询问 RSD：%s；正在打开新隧道" % e)
        self.drop_session()
        return self.device_for_tool()

    def refresh_catalog(self):
        with self.lock:
            if self.i["refreshing"]:
                return
            self.i["refreshing"] = True

        def fetch():
            try:
                listed, kept = sources.refresh()
            except Exception as e:
                log("软件源：刷新失败：%s" % e)
                listed, kept = self.i["catalog"], sources.sources()
            with self.lock:
                self.i["catalog"], self.i["sources"], self.i["refreshing"] = listed, kept, False

        threading.Thread(target=fetch, daemon=True, name="sources").start()

    def add_source(self, url):
        url = url.strip().rstrip("/")
        if not url.startswith(("https://", "http://")):
            raise Failure("请粘贴软件源的完整 https:// 链接。")
        listed = sources.sources()
        if any(s["url"] == url for s in listed):
            raise Failure("你已经有这个软件源了。")
        listed.append({"url": url, "name": catalog.host_of(url), "error": ""})
        sources.save_sources(listed)
        with self.lock:
            self.i["sources"] = sources.sources()
        self.refresh_catalog()

    def remove_source(self, url):
        sources.save_sources([s for s in sources.sources() if s["url"] != url])
        with self.lock:
            self.i["sources"] = sources.sources()
        self.refresh_catalog()

    def source_download(self, key, index):
        """Downloads a source's version, then sets it up as Custom for the
        Install tab, as SideInstaller installs a source's app."""
        with self.lock:
            app = next((a for a in self.i["catalog"] if a["key"] == key), None)
            if app is None:
                raise Failure("那个应用已不在列表中。")
            if not 0 <= index < len(app["versions"]):
                raise Failure("那个版本已不在列表中。")
            v = dict(app["versions"][index])
        self._downloaded_custom(v["url"], v.get("sha256") or "")
        return "%s %s 已准备好安装。" % (app["name"], v["version"])

    # ------------------------------------------------------------ Settings

    def sign_out(self):
        self.apple_pair = None
        for f in ("account.plist", "team", "anisette-server"):
            try:
                os.remove(state.path(f))
            except OSError:
                pass
        with self.lock:
            self.i["account"] = {"email": "", "team": "", "team_name": "", "free": None}
            self.i["certs"] = self.i["app_ids"] = None

    def forget_team(self):
        try:
            os.remove(state.path("team"))
        except OSError:
            pass
        with self.lock:
            self.i["account"].update(team="", team_name="", free=None)

    def forget_pairing(self):
        self.drop_session()
        flow.forget()
        try:
            os.remove(state.path(lcapps.SAVED))
        except OSError:
            pass
        with self.lock:
            self.i["device"] = unpaired_device()
            self.i["targets"] = self.i["apps"] = self.i["jit_apps"] = self.i["lc_apps"] = None

    def developer_mode(self, turn_on):
        s = self.device_for_tool()
        if services.developer_mode(s) is True:
            return "开发者模式已经打开了。"
        try:
            services.developer_mode_request(s, services.TURN_ON_DEVELOPER_MODE if turn_on
                                            else services.SHOW_DEVELOPER_MODE)
        except services.ServiceError as e:
            if turn_on:
                raise Failure("iOS 只允许在没有密码时这样做（%s）。请改为在「设置」中显示它。" % e)
            raise
        if turn_on:
            return devicekind.word() + " 正在重启。解锁后点「打开」。"
        return "开发者模式现在位于「设置 › 隐私与安全性」。"

    def update_siboot(self):
        """About › Check for updates: the published build in place of this
        one, then siboot starts again into it at the same address (the page
        reloads by itself)."""
        from . import update
        version = update.run(self.status)
        if version is None:
            return "siboot V %s 已是最新版。" % VERSION

        def restart():
            time.sleep(1.5)     # time for the page to see the task's end
            log("更新：%s 已就位；正在启动它" % version)
            if self.on_updated:
                self.on_updated()

        threading.Thread(target=restart, daemon=True).start()
        return "已更新到 %s。siboot V 将重新启动；此页面会自动重新加载。" % version

    def open_app(self, url):
        """Hands an app's URL to iOS (a-Shell's `openurl`): whether it opened."""
        opened = ashell.open_url(url, lambda: self.hidden_at)
        log("打开：%s %s" % (url.split("?")[0], "已打开" if opened else "未打开"))
        return opened

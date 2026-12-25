"""The `siboot` command in a-Shell.

    siboot             open siboot
    siboot refresh     refresh the apps siboot installed
    siboot refresh ID  refresh one (its bundle ID)
    siboot openjit APP open APP with JIT
    siboot openjit lc APP
                       open an app inside LiveContainer with JIT
    siboot update      update siboot
    siboot log         print the log
    siboot --version

siboot runs in the a-Shell window it was started in and shows its page full
screen over that window (bridge.py, BariStore's way), or, where the bridge
cannot, in that window's own browser (`internalbrowser`) with its navigator
bar hidden where that can be: a-Shell keeps running only while it's in
front, or while a Picture in Picture it plays is shown (pairing), and
Safari would leave it in the background with nothing playing.
Typed in that window while it runs: `quit` quits, `log` prints the log,
`refresh` refreshes; an empty line does nothing. `siboot` typed in another
window finds the running one and shows its page there, and `sibootv refresh`
(a Shortcut's Execute Command, README) has it refresh, or refreshes without
the page when none runs, answering in one line as BariStore's `baristore
refresh` does; `siboot openjit` (siboot X's) opens an app with JIT the same
way, and without the page serves it until it lets go. As BariStore does, siboot makes its page's listener again when
iOS took it (web.py), and starts again into a new build after an update, at
the same address (the page reloads by itself)."""

import os
import queue
import socket
import sys
import textwrap
import threading
import time

from . import VERSION, ashell, held, state
from .log import line as log

UPDATED = 75        # main()'s answer when siboot is to start again into a new build

USAGE = """sibootv         打开 siboot V
sibootv refresh  续签你的应用
sibootv refresh BUNDLE-ID
                续签一个应用
sibootv openjit APP [script]
                用 JIT 打开 APP
                （填它的包名）
sibootv openjit lc APP [script]
                在 LiveContainer 里
                用 JIT 打开 APP
                （填它的标识）
sibootv update  更新 siboot V
sibootv log      打印日志
sibootv --version"""

BOLD, DIM, GREEN, RED, CYAN = "1", "2", "32", "31", "36"
# Terminal lines are 34 columns at most: the smallest iPhone upright.
COLUMNS = 34


def say(text=""):
    """A line for the terminal; never fails (a closed window)."""
    try:
        print(text, flush=True)
    except (OSError, ValueError):
        pass


def style(code, text):
    return "\x1b[%sm%s\x1b[0m" % (code, text)


def lines(text, how=None):
    for line in textwrap.wrap(text, COLUMNS) or [""]:
        say(style(how, line) if how else line)


# What to set once, before the first start: lines of 34 columns at most. The
# README says the same in more words. An iPhone on iOS 27 pairs with itself
# and is reached through Loopback; below it a computer makes the pairing file,
# and siboot asks for a network once it knows which one that takes.
def checklist(app=None):
    from .pairing import flow
    app = app or ashell.app_name()
    connection = ["2. 回环：开，连着 Wi-Fi",
                  "   （在 WireGuard 里开：",
                  "   siboot V 会告诉你怎么开）"] if flow.can_self_pair() else \
                 ["2. Wi-Fi，和一份在电脑上",
                  "   做好的配对文件",
                  "   （siboot V 会告诉你用哪种）"]
    keep = textwrap.wrap("siboot V 工作时请保持 %s 打开。配对时，画中画会让它继续运行并显示配对码。" % app,
                         COLUMNS - 3)
    return ["开始前：",
            "",
            "1. 开发者模式：开",
            "   设置 › 隐私与安全性",
            "   （没有这一项？它会在",
            "   siboot V 开始配对时出现）"] + connection + [
            "3. 本地网络：允许",
            "   （%s 询问时点允许）" % app] + ["4. " + keep[0]] + ["   " + l for l in keep[1:]]


def read_line():
    """A line typed in the window, None at the input's end."""
    try:
        line = sys.stdin.readline()
    except (OSError, ValueError, KeyboardInterrupt):
        return None
    return line if line else None


def first_start():
    """The checklist, the first time siboot starts, until Return."""
    seen = state.path("welcomed")
    if os.path.exists(seen):
        return
    for i, line in enumerate(checklist()):
        say(style(BOLD + ";" + CYAN, line) if i == 0 else line)
    say()
    say(style(BOLD, "按回车键打开 siboot V。"))
    read_line()
    try:
        state.write_private(seen, b"")
    except OSError:
        pass
    say()


def local_network_first():
    """Before the first pairing: pairing announces siboot on the local
    network, which iOS lets a-Shell do only once the user allowed it, and
    asks that only while a-Shell is in front. So, unpaired and on Wi-Fi, one
    mDNS question to this iPhone's own Wi-Fi address makes iOS ask now;
    refused, the window says where to allow it and waits for Return
    (BariStore's way)."""
    from .pairing import flow, netinfo
    if flow.load_record() is not None:
        return
    wifi = (netinfo.discover().get("wifi") or {}).get("addr")
    if not wifi:
        return
    if _ask_local_network(wifi):
        return
    say(style(BOLD + ";" + CYAN, "本地网络"))
    lines("配对需要本地网络权限：点「允许」，或到「设置 › 隐私与安全性 › 本地网络」里打开。")
    say()
    say(style(BOLD, "然后按回车键。"))
    read_line()
    if _ask_local_network(wifi):
        log("配对：本地网络已允许")
    else:
        say(style(RED, "! 还是没开：配对没法进行。"))
    say()


def _ask_local_network(addr):
    from .pairing import mdns
    question = mdns.header(0, flags=0, questions=1) + mdns.name("_remotepairing._tcp.local") + b"\x00\x0c\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(question, (addr, mdns.PORT))
        return True
    except OSError as e:
        log("配对：尚无本地网络访问权限（%s）" % e)
        return False
    finally:
        s.close()

class Running:
    """Where siboot answers: "<port> <key>" in ~/Documents/.siboot/running,
    kept from one run to the next (while the port is free), so a page left
    open, or restored by a-Shell after iOS ended it, finds the next run."""

    def __init__(self, port, key):
        self.port, self.key = port, key

    @classmethod
    def load(cls):
        parts = state.read_text("running").split()
        try:
            return cls(int(parts[0]), parts[1]) if len(parts) == 2 and len(parts[1]) == 32 else None
        except ValueError:
            return None

    def save(self):
        try:
            state.write_private(state.path("running"), "%d %s" % (self.port, self.key))
        except OSError:
            pass

    def url(self):
        return "http://127.0.0.1:%d/%s/" % (self.port, self.key)

    def answers(self):
        """Whether a siboot answers here (one running in another window)."""
        return (self.ask("api/ping") or {}).get("siboot") is True

    def ask(self, path, body=None, timeout=4):
        """The running siboot's JSON answer (a POST of `body`, else a GET),
        or None."""
        from . import http
        try:
            c = http.Client(timeout=timeout, fresh=True)
            r = c.post(self.url() + path, json=body) if body is not None else c.get(self.url() + path)
            return r.json() if r.ok else None
        except Exception:
            return None


def free_port(saved):
    """A port nothing on the iPhone listens on: the last one while it's free,
    so a page left open finds siboot again."""
    def taken(p):
        # Bound as the page's server binds (SO_REUSEADDR): the last run's
        # closed connections on that port don't make it taken.
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", p))
            return False
        except OSError:
            return True
        finally:
            s.close()

    if saved and not taken(saved):
        return saved
    while True:
        p = 49200 + int.from_bytes(os.urandom(2), "big") % 12000
        if p != 62078 and not taken(p):
            return p


def show_page(url):
    if not ashell.show_page(url):
        say("在浏览器里打开这个地址：")
        say(url)


def leave_group_folder():
    """A command a Shortcut runs starts in a-Shell's shared App Group folder:
    the window then stays there after siboot. Documents instead, where the
    terminal starts."""
    try:
        if "/Shared/AppGroup/" in os.getcwd():
            os.chdir(os.path.dirname(state.home()))
    except OSError:
        pass


def main(argv, restarted=False, kept=None):
    os.makedirs(state.home(), exist_ok=True)
    leave_group_folder()
    command = argv[0] if argv else None
    if command in ("--version", "-V"):
        say("siboot V %s" % VERSION)
        return 0
    lc = argv[1:2] == ["lc"]
    known = {None: 1, "update": 1, "log": 1, "refresh": 2, "openjit": 4 if lc else 3}
    if command in ("-h", "--help", "help") or command not in known or len(argv) > known[command] or \
            (command == "openjit" and len(argv) < (3 if lc else 2)):
        say(USAGE)
        return 0 if command in ("-h", "--help", "help") else 2
    if command == "log":
        text = state.read_text("siboot.log").rstrip()
        say(text or "siboot V 还没有运行过。")
        return 0
    running = Running.load()
    there = running if running and running.answers() else None
    if command == "refresh":
        only = argv[1] if len(argv) > 1 else None
        return refresh_there(there, only) if there else refresh_here(only)
    if command == "openjit" and lc:
        return open_jit_lc(argv[2], argv[3] if len(argv) > 3 else None, there)
    if command == "openjit":
        return open_jit(argv[1], argv[2] if len(argv) > 2 else None, there)
    if command == "update":
        if there:
            say(style(BOLD, "siboot V 正在运行：请从"))
            say(style(BOLD, "「关于 › 检查更新」里更新它。"))
            show_page(there.url())
            return 0
        return update()
    if there and not restarted:
        say(style(BOLD, "siboot V 已经在运行了。"))
        show_page(there.url())
        return 0
    return serve(running, restarted, {} if kept is None else kept)


def update():
    from . import update as updater
    try:
        version = updater.run(lambda step: say(step))
    except RuntimeError as e:
        say(style(RED, "! %s" % e))
        return 1
    if version is None:
        say("siboot V %s 已是最新版。" % VERSION)
    else:
        say(style(GREEN, "✓") + " " + style(BOLD, "已更新到 %s。" % version))
        say("输入 sibootv 打开它。")
    return 0


FAILING = "无法续签"


def one_line(text):
    return " ".join(str(text).split())


def ended(task, asked=None, failing=FAILING):
    """A task's answer in one plain line (a Shortcut gets the command's
    output: BariStore 1.2.4-alpha.1); whether it went well."""
    error = one_line(task.get("error") or "")
    if asked:
        where = "然后到「我的应用」里续签" if failing == FAILING else "再到那里重试"
        say("%s：%s 需要你在 siboot V 页面上确认。输入 sibootv，%s。" % (failing, asked, where))
    elif error:
        say("%s: %s" % (failing, error[:1].lower() + error[1:]))
    else:
        say(one_line(task.get("result") or "完成。"))
    return not error and not asked


def follow(snapshot, on_question, failing=FAILING):
    """A task (a refresh, a JIT launch) followed to its end: its answer said;
    0 when it went well. `snapshot()`: siboot's state, None when it didn't
    answer. `on_question(question)`: what to do with a question it asks;
    the title to report it by when it was answered with Cancel."""
    lost, seen, asked = 0, None, None
    while True:
        time.sleep(0.5)
        s = snapshot()
        if s is None:
            lost += 1
            if lost == 20:
                say("%s：siboot V 没有响应了。" % failing)
                return 1
            continue
        lost = 0
        q = s.get("question")
        if q and q.get("id") != seen:
            seen = q.get("id")
            asked = on_question(q) or asked
        task = s.get("task")
        if task is None:
            say("已结束：结果在 siboot V 页面上。")
            return 0
        if not task.get("running"):
            return 0 if ended(task, asked, failing) else 1


def run_there(running, request, failing):
    """A task of the siboot running in another window: started there, its
    page showing it too; a question it asks is answered on the page, shown
    here."""
    reply = running.ask("api/action", request, timeout=8)
    if not reply or reply.get("ok") is not True:
        say("%s: %s" % (failing, one_line((reply or {}).get("message") or "siboot V 没有响应。")))
        return 1
    return follow(lambda: running.ask("api/state", timeout=8), lambda q: show_page(running.url()), failing)


def refresh_there(running, only):
    """`sibootv refresh` while siboot runs (in another window): that one
    refreshes."""
    request = {"action": "refresh", "bundle_id": only} if only else {"action": "refresh"}
    return run_there(running, request, FAILING)


def loopback(on):
    """siboot's WireGuard server (device/wireguard.py) while siboot runs: on
    with siboot, off as it quits or updates, so the next build can take the
    port. Not with a stand-in iPhone (SIBOOT_DEVICE: tests)."""
    from .device import session, wireguard
    if not on:
        wireguard.stop()
    elif not session.override_endpoint():
        wireguard.start()


def run_here(tool, title, job, failing, wait=lambda: None):
    """A task with no siboot running: done in this window, without the page.
    A question it asks (a sign-in, a team, a download) needs the page: it's
    answered with Cancel, and said. Mobile Data Mode isn't offered
    (`headless`): on mobile data alone, it says so. `wait()`: what to wait
    for once it ended, before the tunnel closes (an app JIT serves)."""
    from . import app as app_mod
    held.start()
    loopback(True)
    app = app_mod.App()
    app.headless = True
    try:
        app.spawn_task(tool, title, job)

        def cancel(q):
            app.answer(q.get("id"), None)
            return q.get("title") or "一个问题"

        code = follow(app.snapshot, cancel, failing)
        wait()
        return code
    finally:
        app.drop_session()
        loopback(False)
        held.stop()


def refresh_here(only):
    """`sibootv refresh` with no siboot running: refreshed in this window."""
    log("siboot V %s 正在续签 %s（无页面，%s）" % (VERSION, only or "全部应用", ashell.about_device()))
    return run_here("apps", "正在续签", lambda x: x.refresh(only), FAILING)


def _serving_ends():
    """Waits for the apps JIT serves (an emulator's JIT requests) to let go or
    quit: `siboot openjit` without the page ends with them."""
    from .device import jit
    for t in jit.serving():
        t.join()


def open_jit(name, script, there):
    """`siboot openjit APP [script]` (siboot X's): a Shortcut on the Home
    Screen opens an app with JIT, through the running siboot or here. Here,
    an app that is served is served until it lets go or quits, before the
    command ends. `script`: one of jit.SCRIPTS, else the app's saved or
    Auto one."""
    from . import app as app_mod
    from .device import jit
    if script is not None and script not in jit.SCRIPTS:
        say(USAGE)
        return 2
    bundle_id, shown = app_mod.jit_target(name)
    failing = "无法用 JIT 打开 %s" % shown
    if there:
        return run_there(there, {"action": "jit", "bundle_id": bundle_id, "name": shown, "script": script or ""},
                         failing)
    log("siboot V %s 正在用 JIT 打开 %s（无页面，%s）" % (VERSION, bundle_id, ashell.about_device()))
    return run_here("jit", "%s 的 JIT" % shown, lambda x: x.enable_jit(bundle_id, shown, script), failing,
                    _serving_ends)


def open_jit_lc(bundle_id, script, there):
    """`siboot openjit lc APP [script]` (siboot X's): an app inside
    LiveContainer, by its identifier (Tools › JIT › In LiveContainer), opened
    with JIT at once: no page, no LiveContainer screen."""
    from . import lcapps
    from .device import jit
    if script is not None and script not in jit.SCRIPTS:
        say(USAGE)
        return 2
    bundle_id = bundle_id.strip()
    shown = lcapps.name_of(bundle_id)
    failing = "无法用 JIT 打开 %s" % shown
    if there:
        return run_there(there, {"action": "jit", "lc": True, "bundle_id": bundle_id, "name": shown,
                                 "script": script or ""}, failing)
    log("siboot V %s 正在用 JIT 打开 LiveContainer 里的 %s（无页面，%s）" % (VERSION, bundle_id,
                                                                             ashell.about_device()))
    return run_here("jit", "%s 的 JIT" % shown, lambda x: x.enable_jit_lc(bundle_id, script), failing,
                    _serving_ends)


def refresh_typed(app, running, parts):
    """`refresh` (or `sibootv refresh`, with a bundle ID or not) typed in
    siboot's window: the page's refresh, its answer said here at its end."""
    from .app import BUSY
    args = parts[2:] if parts[0] == "siboot" else parts[1:]
    only = args[0] if args else None
    if not app.spawn_task("apps", "正在续签", lambda x: x.refresh(only)):
        say("%s: %s" % (FAILING, BUSY))
        return
    threading.Thread(target=follow, args=(app.snapshot, lambda q: show_page(running.url())), daemon=True,
                     name="refresh").start()


def read_lines(typed):
    """The window's lines into `typed`, then None at the input's end."""
    while True:
        line = read_line()
        typed.put(line)
        if line is None:
            return


def serve(saved, restarted, kept):
    """siboot: serves its page until it's quit (Settings › Quit siboot, quit
    or Ctrl-C in its window) or updated (then main() answers UPDATED). The
    window's lines come from one reader kept across builds (launcher.py): a
    reader of the build before would take a Return meant for this one."""
    from . import app as app_mod
    from . import bridge as bridge_mod
    from . import web
    if not restarted:
        say(style(BOLD, "siboot V %s" % VERSION))
        say(style(DIM, "vaeann 的中文版 · 原作 FrizzleM"))
        say()
        first_start()
        local_network_first()
    port = free_port(saved.port if saved else None)
    running = Running(port, saved.key if saved else os.urandom(16).hex())
    held.start()
    loopback(True)
    app = app_mod.App()
    events = queue.Queue()
    app.on_updated = lambda: events.put("updated")
    # The full-screen bridge (bridge.py); an update's last build may have
    # handed its view over in `kept`, which this build then keeps.
    bridge = bridge_mod.Bridge.make(own=kept.pop("own", None))
    server = web.Web(app, port, running.key, lambda: events.put("quit"), bridge)
    try:
        server.start()
    except OSError as e:
        bridge.stop(to_terminal=True)
        loopback(False)
        say("siboot V 无法在端口 %d 上提供页面：%s" % (port, e))
        return 1
    running.save()
    threading.Thread(target=server.watch, daemon=True, name="watch").start()
    log("siboot V %s %s（端口 %d，%s）" % (VERSION, "已重新启动" if restarted else "正在启动", port,
                                            ashell.about_device()))
    if bridge.own is not None:
        bridge.load(running.url())      # handed over at an update: the same view, this build's page
    elif not bridge.present(running.url(), bridge_mod.context()):
        # No own view: a-Shell's browser as before, its navigator bar hidden
        # by the bridge as the page loads (web.py), where that can be.
        if not restarted:
            show_page(running.url())
        bridge.start(running.url())
    if not restarted:
        say(style(GREEN, "▶") + " " + style(BOLD, "siboot V 在这个窗口里运行。"))
        say(style(DIM, "输入 quit 关闭它，输入 log 看"))
        say(style(DIM, "日志，输入 refresh 续签你的"))
        say(style(DIM, "应用。"))
    app.refresh_catalog()

    typed = kept.get("lines")
    if typed is None:
        typed = kept["lines"] = queue.Queue()
        threading.Thread(target=read_lines, args=(typed,), daemon=True, name="stdin").start()
    try:
        while True:
            try:
                event = events.get(timeout=0.3)
                break
            except queue.Empty:
                pass
            try:
                line = typed.get_nowait()
            except queue.Empty:
                continue
            # "quit" quits, "log" prints the log, "refresh" refreshes, other
            # words get a hint; an empty line and the input's end do nothing
            # (a Shortcut's Execute Command can send one: BariStore 1.2.4-alpha.1).
            if line is None or not line.strip():
                continue
            word = line.strip()
            parts = word.split()
            if word in ("q", "quit", "exit"):
                event = "quit"
                break
            if word in ("log", "siboot log", "sibootv log"):
                say(state.read_text("siboot.log").rstrip())
            elif parts[:1] == ["refresh"] or parts[:2] == ["siboot", "refresh"]:
                refresh_typed(app, running, parts)
            else:
                lines("siboot V 在这里运行：输入 quit 关闭它，输入 log 打印日志，输入 refresh 续签你的应用。")
    except KeyboardInterrupt:
        event = "quit"
    except BaseException:
        bridge.stop(to_terminal=True)   # never leave the page over a-Shell with no siboot behind it
        raise
    if event == "updated":
        bridge.stop(keep=True)
        kept["own"] = bridge.hand_over()    # the next build keeps the view; None where there is none
    else:
        bridge.stop(to_terminal=True)
    server.stop()
    app.drop_session()
    loopback(False)
    held.stop()
    if event == "updated":
        say(style(GREEN, "✓") + " siboot V 已更新，正在启动它。")
        return UPDATED
    log("quit")
    say("siboot V 已关闭。输入 sibootv 重新打开它。")
    return 0

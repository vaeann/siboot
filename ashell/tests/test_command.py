"""The `siboot` command around its page: what Shortcuts' two actions need of
`siboot refresh` and `siboot openjit`, the siboot that runs already, and
siboot's start, quit and update with the page in a view of its own.

    python3 -I tests/test_command.py"""

import contextlib
import io
import os
import queue
import sys
import threading
import time
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401
from siboot import app as app_mod, ashell, bridge, held, launcher, main, state, web  # noqa: E402
from siboot.device import jit  # noqa: E402

WINDOW = "6A1C2B7E-0000-4000-8000-0123456789AB"     # a window's persistentIdentifier


class Clock:
    """`time` for main.py: a sleep takes next to no time, and the clock says
    it took all of it."""

    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds
        time.sleep(0.005)


class Case(unittest.TestCase):
    def setUp(self):
        self.saved = []
        self.env = {k: os.environ.get(k) for k in ("SIBOOT_DEVICE", "SIBOOT_IOS")}
        os.environ["SIBOOT_DEVICE"] = "127.0.0.1:9"     # no iPhone, and no WireGuard server on this computer
        self.clock = Clock()
        self.patch(main, "time", self.clock)
        self.patch(held, "start", lambda: None)
        self.ran_by("")

    def tearDown(self):
        for owner, name, value in reversed(self.saved):
            setattr(owner, name, value)
        for k, v in self.env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        with contextlib.suppress(OSError):
            os.remove(state.path("running"))

    def patch(self, owner, name, value):
        self.saved.append((owner, name, getattr(owner, name)))
        setattr(owner, name, value)

    def ran_by(self, context, asked=False):
        """What a-Shell says runs the command; `asked`: from the folder a
        Shortcut's command starts in."""
        self.patch(ashell, "context", lambda: context)
        self.patch(main, "leave_group_folder", lambda: asked)

    def siboot(self, *argv):
        """`siboot …`: (its exit status, what it printed)."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main.main(list(argv))
        return code, out.getvalue()

    def refreshes(self, job):
        """Has App.refresh be `job(app, only)`."""
        self.patch(app_mod.App, "refresh", job)


class FromShortcuts(Case):
    def test_what_runs_the_command(self):
        def modes(asked, context):
            s = main.Shortcut(asked, context)
            return s.brief, s.away, s.reports
        self.assertEqual(modes(False, WINDOW), (False, False, False), "typed")
        self.assertEqual(modes(True, WINDOW), (False, False, False), "Execute Command, opening a-Shell")
        self.assertEqual(modes(True, ashell.EXTENSION), (True, True, False), "Execute Command, not opening it")
        self.assertEqual(modes(True, ashell.LONG_COMMAND + "3"), (False, True, True), "Execute Long Command")
        self.assertEqual(modes(True, ""), (False, True, True), "a Shortcut's, but which can't be told")
        self.assertEqual(modes(False, ""), (False, False, False), "not a-Shell")

    def test_a_long_command_reports_what_it_does_and_grows(self):
        self.ran_by(ashell.LONG_COMMAND + "1", asked=True)
        reported, threads = [], set()

        def progress(done, total, text=""):
            reported.append((done, total, text))
            threads.add(threading.current_thread())
            return True
        self.patch(ashell, "progress", progress)

        def refresh(app, only):
            until = self.clock.now + 40
            app.status("Signing Quick's\nprofile")
            while self.clock.now < until:
                time.sleep(0.001)
            return "Refreshed Quick."
        self.refreshes(refresh)
        self.assertEqual(self.siboot("refresh"), (0, "Refreshed Quick.\n"))
        counts = [r[0] for r in reported]
        self.assertEqual(counts, sorted(set(counts)), "it only grows")
        self.assertEqual(reported[0], (1, main.Shortcut.TOTAL, ""), "at once: a-Shell knows it reports")
        self.assertTrue(35 <= len(reported) <= 45, "once a second: %d" % len(reported))
        self.assertTrue(main.Shortcut.TOTAL * .5 < counts[-1] < main.Shortcut.TOTAL * .65)
        self.assertIn("Signing Quick's profile", [r[2] for r in reported])
        self.assertEqual(threads, {threading.current_thread()}, "a-Shell finds the command by its thread")

    def test_an_a_shell_without_progress_is_asked_once(self):
        self.ran_by(ashell.LONG_COMMAND + "1", asked=True)
        asked = []
        self.patch(ashell, "progress", lambda *a: asked.append(a) and False)
        self.refreshes(lambda app, only: time.sleep(0.1) or "Refreshed Quick.")
        self.assertEqual(self.siboot("refresh"), (0, "Refreshed Quick.\n"))
        self.assertEqual(len(asked), 1)

    def test_a_shortcut_gets_what_went_wrong(self):
        """a-Shell drops the output of a command that failed."""
        def fail(app, only):
            raise app_mod.Failure("Turn on Loopback.")
        self.refreshes(fail)
        said = "Can't refresh: turn on Loopback.\n"
        self.assertEqual(self.siboot("refresh"), (1, said), "typed")
        self.ran_by(ashell.LONG_COMMAND + "1", asked=True)
        self.assertEqual(self.siboot("refresh"), (0, said))
        self.assertFalse(main.shortcut.away, "only while that command runs")

    def test_execute_command_is_answered_before_shortcuts_gives_up(self):
        """The bug: "The operation took too long to complete", 10 s in."""
        self.ran_by(ashell.EXTENSION, asked=True)
        ended = threading.Event()

        def refresh(app, only):
            app.local.cancel.wait(20)
            ended.set()
            app.status("")      # raises Cancelled
        self.refreshes(refresh)
        started = self.clock.now
        os.environ["SIBOOT_IOS"] = "27.1"
        code, said = self.siboot("refresh")
        self.assertEqual((code, said), (0, "Can't refresh: Shortcuts' Execute Command stops after 10 seconds. In the "
                                           "shortcut, use a-Shell's Execute Long Command.\n"))
        self.assertTrue(6 <= self.clock.now - started < 7.5)
        self.assertTrue(ended.wait(5), "the refresh is cancelled")
        os.environ["SIBOOT_IOS"] = "26.4"
        self.assertIn("set Open the app to execute the commands? to yes.", self.siboot("refresh")[1])
        self.patch(app_mod.App, "enable_jit", lambda app, *a: app.local.cancel.wait(20))
        os.environ["SIBOOT_IOS"] = "27.1"
        self.assertEqual(self.siboot("openjit", "a.b")[1], "Can't open a.b with JIT: Shortcuts' Execute Command stops "
                         "after 10 seconds. In the shortcut, set Open the app to execute the commands? to yes.\n")

    def test_a_quick_refresh_fits_in_execute_command(self):
        self.ran_by(ashell.EXTENSION, asked=True)
        self.refreshes(lambda app, only: "Refreshed Quick.")
        self.assertEqual(self.siboot("refresh"), (0, "Refreshed Quick.\n"))

    def test_jit_served_from_a_shortcut(self):
        class App(threading.Thread):
            def __init__(self):
                super().__init__(daemon=True)
                self.left = 3

            def is_alive(self):
                return self.left > 0

            def join(self, timeout=None):
                self.left -= 1
        self.patch(app_mod.App, "enable_jit", lambda app, *a: "Emu runs with JIT.")
        self.patch(jit, "serving", lambda: [App()])
        reported = []
        self.patch(ashell, "progress", lambda *a: reported.append(a[2]) or True)
        self.ran_by(ashell.EXTENSION, asked=True)
        self.assertEqual(self.siboot("openjit", "a.b"), (0, "Emu runs with JIT.\nIt needs siboot V for as long as it runs: "
                         "in the shortcut, set Open the app to execute the commands? to yes.\n"))
        self.ran_by(ashell.LONG_COMMAND + "2", asked=True)

        def tick(self_, timeout=None):
            self.clock.now += timeout
            self_.left -= 1
        self.patch(App, "join", tick)
        self.assertEqual(self.siboot("openjit", "a.b"), (0, "Emu runs with JIT.\n"))
        self.assertEqual(reported[-2:], ["JIT is on until the app quits"] * 2)

    def test_the_words_progress_gets(self):
        ran = []
        self.patch(ashell, "_run", lambda args, **k: ran.append(args) or 0)
        self.assertTrue(ashell.progress(3, 100, "Signing “Tom's $(app)”; `x` | y > z & 10% done…"))
        self.assertEqual(ran[0][:2], ["progress", "3/100"])
        self.assertEqual(" ".join(ran[0][2:]), "Signing Tom’s app x y z 10% done…")
        self.patch(ashell, "_run", lambda args, **k: 127)
        self.assertFalse(ashell.progress(4, 100))

    def test_loopback_has_a_few_seconds_to_come_up(self):
        """Set VPN just turned it on, and siboot only started: WireGuard
        shakes hands in a moment."""
        os.environ.pop("SIBOOT_DEVICE")
        answers = [False, False, True]
        said = []
        self.patch(app_mod.session_mod, "vpn_up", lambda tries=2, quiet=False: answers.pop(0) if answers else True)
        self.patch(app_mod.App, "wait_for_loopback", lambda app, cancelled: self.fail("no one is there to be asked"))
        self.patch(app_mod.App, "status", lambda app, text: said.append(text))
        self.patch(app_mod, "time", types.SimpleNamespace(monotonic=self.clock.monotonic, sleep=self.clock.sleep,
                                                          time=time.time))
        app = app_mod.App()
        done = threading.Event()
        self.assertTrue(app.spawn_task("apps", "Refreshing", lambda a: a.ensure_loopback() or done.set(), alone=True))
        self.assertTrue(done.wait(5))
        self.assertEqual((answers, said), ([], ["Waiting for Loopback"] * 2))
        # Off for good: it goes on after 8 s, and the route check says so.
        answers[:] = [False] * 100
        started = self.clock.now
        done.clear()
        for _ in range(100):
            if app.spawn_task("apps", "Refreshing", lambda a: a.ensure_loopback() or done.set(), alone=True):
                break
            time.sleep(0.01)
        self.assertTrue(done.wait(5))
        self.assertTrue(8 <= self.clock.now - started <= 9)


class Asked:
    """A siboot that runs already: `answers` {path: answer, or a list of them
    in turn}, and what it was asked."""

    def __init__(self, answers, pid=None):
        self.running = main.Running(1, "k" * 32, pid)
        self.running.ask = self.ask
        self.answers, self.log = answers, []

    def ask(self, path, body=None, timeout=4):
        self.log.append((path, body))
        a = self.answers[path]
        return a.pop(0) if isinstance(a, list) else a


class Already(Case):
    """The siboot that runs already, asked to do a command's task."""

    def taker(self, ping, pid=None):
        there = Asked({"api/ping": ping}, pid)
        taken = main.task_taker(there.running)
        return taken is not None, there

    def test_who_takes_the_task(self):
        me, other = os.getpid(), os.getpid() + 1
        ping = {"siboot": True}
        self.assertIsNone(main.task_taker(None))
        self.assertFalse(self.taker(None, other)[0], "it doesn't answer")
        self.assertFalse(self.taker({"other": 1})[0], "another server on its port")
        taken, there = self.taker(dict(ping, front=True, pid=other))
        self.assertTrue(taken and there.running.front)
        taken, there = self.taker(dict(ping, front=False, pid=me))
        self.assertTrue(taken and not there.running.front, "in this process: it runs while the command does")
        self.assertFalse(self.taker(dict(ping, front=False, pid=other))[0], "iOS would stop it, and the task")
        self.assertTrue(self.taker(ping)[0], "an older siboot doesn't say")

    def test_its_listener_may_be_coming_back(self):
        ping = {"siboot": True, "front": False, "pid": os.getpid()}
        taken, there = self.taker([None, None, ping], os.getpid())
        self.assertEqual((taken, len(there.log)), (True, 3))
        taken, there = self.taker([None] * 9, os.getpid())
        self.assertEqual((taken, len(there.log)), (False, 6))
        taken, there = self.taker([None, ping], os.getpid() + 1)
        self.assertEqual((taken, len(there.log)), (False, 1), "a siboot of another process: asked once")

    def follow_there(self, front, context, answers):
        there = Asked(dict({"api/action": {"ok": True}}, **answers))
        there.running.front = front
        shown, out = [], io.StringIO()
        self.patch(main, "show_page", shown.append)
        self.patch(main, "shortcut", main.Shortcut(bool(context), context))
        with contextlib.redirect_stdout(out):
            code = main.refresh_there(there.running, None)
        return code, out.getvalue(), there.log, shown

    def test_no_one_there_to_answer(self):
        question = {"id": 7, "title": "Which team signs?"}
        answers = lambda: {"api/state?command": [
            {"task": {"running": True}, "question": question}, {"task": {"running": True}, "question": question},
            {"task": {"running": False, "error": "Cancelled."}, "question": None}]}
        code, said, log, shown = self.follow_there(False, ashell.LONG_COMMAND + "1", answers())
        self.assertEqual(log[0], ("api/action", {"action": "refresh", "alone": True}))
        self.assertEqual([l for l in log[1:] if l[0] == "api/action"],
                         [("api/action", {"action": "answer", "id": 7, "value": None})], "answered with Cancel, once")
        self.assertIn("Which team signs? needs an answer on siboot V's page.", said)
        self.assertEqual(shown, [])
        # On the page in front, it's the user's to answer.
        code, said, log, shown = self.follow_there(True, ashell.LONG_COMMAND + "1", answers())
        self.assertEqual(log[0], ("api/action", {"action": "refresh"}))
        self.assertEqual((len([l for l in log if l[0] == "api/action"]), shown), (1, []))
        # Typed in another window: the page comes there.
        code, said, log, shown = self.follow_there(False, "", answers())
        self.assertEqual((log[0], len(shown)), (("api/action", {"action": "refresh"}), 1))

    def test_execute_command_leaves_it_running(self):
        os.environ["SIBOOT_IOS"] = "27.1"
        code, said, log, _ = self.follow_there(False, ashell.EXTENSION, {"api/state?command": {"task": {"running": True}}})
        self.assertEqual(said, "Not done yet, and siboot V goes on while a-Shell is open: Shortcuts' Execute Command stops "
                               "after 10 seconds. In the shortcut, use a-Shell's Execute Long Command.\n")
        self.assertNotIn(("api/action", {"action": "cancel_task"}), log)

    def test_where_it_answers(self):
        state.write_private(state.path("running"), "50000 " + "a" * 32)
        r = main.Running.load()
        self.assertEqual((r.port, r.key, r.pid), (50000, "a" * 32, None))
        r.save(1234)
        self.assertEqual(state.read_text("running"), "50000 %s 1234" % ("a" * 32))
        self.assertEqual(main.Running.load().pid, 1234)
        r.save()
        self.assertEqual(state.read_text("running"), "50000 " + "a" * 32, "ended")
        for broken in ("", "50000", "x " + "a" * 32, "50000 " + "a" * 31, "50000 %s 1 2" % ("a" * 32), "50000 %s x" % ("a" * 32)):
            state.write_private(state.path("running"), broken)
            self.assertIsNone(main.Running.load(), broken)


class View:
    """bridge.Bridge, as main.py and web.py use it."""

    def __init__(self, works=True, shown=False):
        self.works, self.on, self.log = works, shown, []

    def shown(self):
        return self.on

    def present(self, url, window):
        self.log.append(("present", url, window))
        self.on = self.works
        return self.works

    def load(self, url):
        self.log.append(("load", url))

    def stop(self):
        if self.on:
            self.log.append(("closed",))
        self.on = False

    def hand_over(self):
        if not self.on:
            return None
        self.on = False
        self.log.append(("handed over",))
        return {"view": self, "close": lambda: self.log.append(("closed",))}


class Serving(Case):
    """siboot from its start to its end, and the view its page is in."""

    def setUp(self):
        super().setUp()
        self.ran_by(WINDOW)
        self.patch(main, "first_start", lambda: None)
        self.patch(main, "local_network_first", lambda: None)
        self.browser = []
        self.patch(main, "show_page", self.browser.append)
        self.made = []

    def start(self, view, restarted=False, kept=None, saved=None, ends="quit"):
        """main.serve until `ends`: typed, or an update's end."""
        self.patch(bridge.Bridge, "make", classmethod(lambda cls, handed=None: self.made.append(handed) or view))
        kept = {} if kept is None else kept
        typed = kept.setdefault("lines", queue.Queue())
        self.patch(app_mod.App, "refresh_catalog", lambda app: self.started(app))
        self.started = ((lambda app: app.on_updated()) if ends == "updated"
                        else (lambda app: app.on_restart()) if ends == "restart" else lambda app: None)
        for line in [] if ends in ("updated", "restart") else ends if isinstance(ends, list) else [ends]:
            typed.put(line)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main.serve(saved, restarted, kept)
        return code, out.getvalue(), kept

    def test_the_page_is_full_screen_until_siboot_quits(self):
        view = View()
        code, said, _ = self.start(view)
        url = view.log[0][1]
        self.assertRegex(url, r"^http://127\.0\.0\.1:\d+/[0-9a-f]{32}/$")
        self.assertEqual((code, view.log, self.browser), (0, [("present", url, WINDOW), ("closed",)], []))
        self.assertIn("siboot V runs in this window.", said)
        self.assertNotIn("Type quit", said, "the terminal is under the page")
        self.assertTrue(said.endswith("siboot V closed. Type sibootv to open it again.\n"))
        self.assertIsNone(main.Running.load().pid, "it runs no more")

    def test_the_banner_speaks_the_pages_language(self):
        # Ann, 2026-12-30: commands answered in Chinese, the banner and the
        # window's own lines stayed English.
        self.patch(state, "spoken_language", lambda: "zh-Hans")
        code, said, _ = self.start(View())
        self.assertEqual(code, 0)
        # Ann, 2027-01-02: the running line, then the credit on its own line.
        lines = said.splitlines()
        running = [line for line in lines if "siboot V 运行中，请稍候！" in line]
        credit = [line for line in lines if "原作 FrizzleM · vaeann 维护" in line]
        self.assertEqual((len(running), len(credit)), (1, 1))
        self.assertNotIn("原作", running[0])
        self.assertEqual(lines.index(credit[0]), lines.index(running[0]) + 1)
        self.assertTrue(said.endswith("siboot V 已关闭。输入 sibootv 重新打开。\n"))
        # The restart line too: its styled tick kept say() from looking the
        # line up, and it stayed English (Ann's iPhone, 2026-12-30).
        code, said, _ = self.start(View(), ends="restart")
        self.assertEqual(code, main.RESTART)
        self.assertIn("siboot V 正在重启。", said)

    def test_a_shells_browser_where_that_cant_be(self):
        view = View(works=False)
        code, said, _ = self.start(view)
        self.assertEqual((code, self.browser), (0, [view.log[0][1]]))
        self.assertIn("Type quit to close it", said)
        self.assertNotIn(("closed",), view.log)

    def test_an_update_keeps_the_view(self):
        first = View()
        code, _, kept = self.start(first, ends="updated")
        self.assertEqual((code, first.log[-1]), (main.UPDATED, ("handed over",)))
        self.assertIs(kept["own"]["view"], first)
        # The next build takes it, at the same address: the page loads itself again.
        second = View(shown=True)
        saved = main.Running.load()
        code, _, kept = self.start(second, restarted=True, kept=kept, saved=saved)
        self.assertIs(self.made[-1]["view"], first)
        self.assertNotIn("own", kept)
        self.assertEqual((code, second.log, self.browser), (0, [("closed",)], []))
        # On another port, it's sent there.
        self.patch(main, "free_port", lambda port: 50123)
        third = View(shown=True)
        self.start(third, restarted=True, saved=saved)
        self.assertEqual(third.log, [("load", "http://127.0.0.1:50123/%s/" % saved.key), ("closed",)])

    def test_a_restart_keeps_the_view(self):
        first = View()
        code, said, kept = self.start(first, ends="restart")
        self.assertEqual((code, first.log[-1]), (main.RESTART, ("handed over",)))
        self.assertIn("siboot V restarting.", said)
        self.assertIs(kept["own"]["view"], first)

    def test_an_update_from_a_build_that_used_the_browser(self):
        self.start(View())
        saved = main.Running.load()
        view = View()
        self.start(view, restarted=True, saved=saved)
        self.assertEqual((view.log[0], self.browser), (("present", saved.url(), WINDOW), []))
        self.start(View(works=False), restarted=True, saved=saved)
        self.assertEqual(self.browser, [], "a-Shell's browser shows it already")

    def test_the_view_never_outlives_siboot(self):
        view = View()
        serving = main.serving

        def fail(*a):
            raise RuntimeError("broken")
        self.patch(main, "serving", fail)
        with self.assertRaises(RuntimeError):
            self.start(view)
        self.patch(main, "serving", serving)
        self.assertEqual(view.log[-1], ("closed",))
        # Handed over by an update, but the page can't be served.
        view = View(shown=True)

        def taken(server):
            raise OSError("taken")
        self.patch(web.Web, "start", taken)
        self.assertEqual(self.start(view, restarted=True)[0], 1)
        self.assertEqual(view.log, [("closed",)])

    def test_a_question_typed_for_shows_the_page(self):
        def refresh(app, only):
            app.choose("Which team signs?", "", ["One", "Two"])

        def ends(view):
            """Types refresh, then quits once its question was seen."""
            lines = queue.Queue()
            lines.put("refresh")
            seen = threading.Event()
            snapshot = app_mod.App.snapshot

            def spy(app):
                s = snapshot(app)
                if s["question"] and not seen.is_set():
                    seen.set()
                    threading.Timer(0.3, lambda: lines.put("quit")).start()
                return s
            self.patch(app_mod.App, "snapshot", spy)
            self.start(view, kept={"lines": lines}, ends=[])
        self.refreshes(refresh)
        ends(View())
        self.assertEqual(self.browser, [], "it's there, full screen")
        ends(View(works=False))
        self.assertEqual(len(self.browser), 2, "shown at the start, and brought back for the question")


class Launcher(unittest.TestCase):
    """The loop around main (launcher.py), with builds stood in for."""

    def run_builds(self, *builds):
        """Each build: what its main() does, given `kept`."""
        builds = list(builds)
        kept_modules = {m: sys.modules[m] for m in sys.modules if m == "siboot" or m.startswith("siboot.")}
        starts = []

        class Finder:
            @staticmethod
            def find_spec(name, path=None, target=None):
                if name not in ("siboot", "siboot.main"):
                    return None
                import importlib.machinery
                return importlib.machinery.ModuleSpec(name, Finder, is_package=name == "siboot")

            @staticmethod
            def create_module(spec):
                return None

            @staticmethod
            def exec_module(module):
                if module.__name__ == "siboot.main":
                    build = builds.pop(0)
                    if isinstance(build, Exception):
                        raise build
                    module.UPDATED = 75
                    module.RESTART = 76
                    module.main = lambda argv, restarted, kept: starts.append(restarted) or build(kept)
        sys.meta_path.insert(0, Finder)
        try:
            return launcher.run([]), starts
        finally:
            sys.meta_path.remove(Finder)
            for m in [m for m in sys.modules if m == "siboot" or m.startswith("siboot.")]:
                del sys.modules[m]
            sys.modules.update(kept_modules)

    def test_a_view_no_build_took_is_closed(self):
        closed = []

        def updated(kept):
            kept["own"] = {"close": lambda: closed.append(1)}
            return 75
        with self.assertRaises(SyntaxError):
            self.run_builds(updated, SyntaxError("a broken build"))
        self.assertEqual(closed, [1])
        # The next build takes it: it's that one's to close.
        self.assertEqual(self.run_builds(updated, lambda kept: kept.pop("own") and 0), (0, [False, True]))
        self.assertEqual(closed, [1])
        self.assertEqual(self.run_builds(lambda kept: 3), (3, [False]))
        # A restart starts it again too, as it is.
        self.assertEqual(self.run_builds(lambda kept: 76, lambda kept: 0), (0, [False, True]))


if __name__ == "__main__":
    unittest.main()

"""siboot's page full screen (bridge.py, objc.py) and how it's kept alive
(web.Web.watch), with UIKit stood in for; and Objective-C from Python for
real on a Mac, whose Foundation is the iPhone's.

    python3 -I tests/test_bridge.py"""

import ctypes
import os
import socket
import subprocess
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402
from siboot import app as app_mod, ashell, bridge, objc, state, web  # noqa: E402

URL = "http://127.0.0.1:50000/%s/" % ("k" * 32)
WINDOW = "6A1C2B7E-0000-4000-8000-0123456789AB"


class Obj:
    """An object of UIKit's, as far as the bridge asks it: `answers`
    {selector: answer, or a function of the arguments}. Everything sent to it
    is in the runtime's log."""

    def __init__(self, kind, **answers):
        self.kind, self.refs = kind, 1
        self.answers = {k.replace("_", ":"): v for k, v in answers.items()}

    def __repr__(self):
        return self.kind


class UIKit:
    """objc.ObjC over `Obj`s: one a-Shell window, or more."""

    def __init__(self, windows=(WINDOW,), active=(WINDOW,)):
        self.log, self.made, self.on_main, self.late = [], [], False, 0
        self.browsers = {w: self.view("http://localhost:8443/wasm.html") for w in windows}
        self.scenes = []
        for name in windows:
            root = Obj("root of " + name, presentedViewController=None)
            window = Obj("window " + name, rootViewController=root, endEditing_=True)
            delegate = Obj("delegate " + name, window=window)
            delegate.ivars = {"webView": self.browsers[name]}
            self.scenes.append(Obj("scene " + name, session=Obj("session", persistentIdentifier=name), delegate=delegate,
                                   activationState=0 if name in active else 2))
        self.missing = set()

    def view(self, url):
        v = Obj("WKWebView", URL=Obj("url", absoluteString=url) if url else None)
        v.answers["loadRequest:"] = lambda request: v.answers.update(URL=request)
        v.answers["loadHTMLString:baseURL:"] = lambda html, base: v.answers.update(
            URL=Obj("url", absoluteString="about:blank"))
        return v

    def root(self, name=WINDOW):
        scene = next(s for s in self.scenes if s.kind == "scene " + name)
        return scene.answers["delegate"].answers["window"].answers["rootViewController"]

    # ------------------------------------------------------------ objc.ObjC's

    def main(self, work, undo=None, must=False):
        if self.late:
            self.late -= 1
            if must:
                self._turn(work)
            raise objc.Late("a-Shell's main thread didn't answer")
        return self._turn(work)

    def _turn(self, work):
        self.on_main = True
        try:
            return work()
        finally:
            self.on_main = False

    def cls(self, name):
        if name in self.missing:
            raise OSError("no class %s" % name)
        return {"UIApplication": Obj("UIApplication", sharedApplication=Obj("app", connectedScenes=self.scenes)),
                "NSURL": Obj("NSURL", URLWithString_=lambda text: Obj("url", absoluteString=text)),
                "NSURLRequest": Obj("NSURLRequest", requestWithURL_=lambda url: url),
                "NSNotificationCenter": Obj("NSNotificationCenter", defaultCenter=Obj("center")),
                "UIColor": Obj("UIColor", colorWithRed_green_blue_alpha_=lambda *c: c, clearColor="clear"),
                }.get(name) or Obj(name)

    def new(self, name):
        if name in self.missing:
            return None
        if name == "WKWebView":
            made = self.view(None)
        else:
            view = Obj("view", window=None)
            view.answers["keyboardLayoutGuide"] = Obj("guide", setUsesBottomSafeArea_=None)
            made = Obj(name, view=view)
        self.made.append(made)
        return made

    def responds(self, obj, selector):
        return obj is not None and selector not in self.missing and selector in obj.answers

    def call(self, restype, obj, selector, *args):
        assert self.on_main, "%s sent off the main thread" % selector
        assert obj is not None and getattr(obj, "refs", 1) > 0, "%s sent to a view that's gone" % selector
        values = [v for _, v in args]
        self.log.append((obj.kind, selector) + tuple(values))
        if selector == "release":
            obj.refs -= 1
        if selector in self.missing:
            raise OSError("no method %s" % selector)
        if selector == "isKindOfClass:":
            return obj.kind == values[0].kind
        if selector == "presentViewController:animated:completion:":
            obj.answers["presentedViewController"] = values[0]
            values[0].answers["view"].answers["window"] = Obj("own window", windowScene=next(
                s for s in self.scenes if self.root(s.kind[6:]) is obj))
        if selector == "dismissViewControllerAnimated:completion:":
            for scene in self.scenes:
                root = self.root(scene.kind[6:])
                if root.answers["presentedViewController"] is obj:
                    root.answers["presentedViewController"] = None
        a = obj.answers.get(selector, Obj(selector))
        return a(*values) if callable(a) else a

    def string(self, text):
        return text

    def text(self, string):
        return string or ""

    def items(self, collection):
        return list(collection)

    def ivar(self, obj, name):
        return getattr(obj, "ivars", {}).get(name)

    # ------------------------------------------------------------ what happened

    def sent(self, selector):
        return [entry for entry in self.log if entry[1] == selector]


class FullScreen(unittest.TestCase):
    def setUp(self):
        self.ui = UIKit()
        self.bridge = bridge.Bridge(self.ui)

    def shown(self, name=WINDOW):
        return self.ui.root(name).answers["presentedViewController"]

    def test_shown_over_the_window_and_closed(self):
        self.assertFalse(self.bridge.shown() or self.bridge.in_front())
        self.assertTrue(self.bridge.present(URL, WINDOW))
        ui = self.ui
        web_view, controller = ui.made
        self.assertIs(self.shown(), controller)
        self.assertEqual(web_view.answers["URL"].answers["absoluteString"], URL)
        self.assertEqual([e[2:] for e in ui.sent("setModalPresentationStyle:")], [(0,)])
        self.assertEqual([e[2:] for e in ui.sent("setOverrideUserInterfaceStyle:")], [(0,)],
                         "a fresh install follows the system: no override")
        self.assertEqual(ui.sent("colorWithRed:green:blue:alpha:")[0][2:], (247 / 255, 238 / 255, 241 / 255, 1.0),
                         "mist's own #f7eef1")
        self.assertEqual(len(ui.sent("setActive:")), 4)
        self.assertEqual(ui.sent("setUsesBottomSafeArea:"), [("guide", "setUsesBottomSafeArea:", False)])
        order = [e[1] for e in ui.log]
        self.assertLess(order.index("endEditing:"), order.index("presentViewController:animated:completion:"))
        self.assertLess(order.index("loadRequest:"), order.index("presentViewController:animated:completion:"))
        self.assertTrue(self.bridge.shown() and self.bridge.in_front())
        self.assertFalse(self.bridge.present(URL, WINDOW), "once")
        self.bridge.stop()
        self.assertEqual((self.shown(), web_view.refs, controller.refs), (None, 0, 0))
        self.assertEqual(ui.sent("postNotificationName:object:"),
                         [("center", "postNotificationName:object:", "hideWebView", None)], "the terminal is back")
        self.assertFalse(self.bridge.shown() or self.bridge.in_front())
        said = len(ui.log)
        self.bridge.stop()
        self.bridge.load(URL)
        self.bridge.reload(URL)
        self.assertEqual(len(ui.log), said, "nothing's sent to a view that's gone")

    def test_restyle_fixed_and_following_appearance(self):
        # Fixed light/dark override the system in the view; following it
        # leaves the override unspecified (so the page keeps tracking the
        # system) and only the ground colour follows the reported scheme.
        before = state.settings()
        self.addCleanup(state.save_settings, before)
        self.assertTrue(self.bridge.present(URL, WINDOW))
        ui = self.ui
        state.save_settings({"theme": "original", "appearance": "dark"})
        self.bridge.restyle()
        self.assertEqual(ui.sent("setOverrideUserInterfaceStyle:")[-1][2:], (2,))
        self.assertEqual(ui.sent("colorWithRed:green:blue:alpha:")[-1][2:],
                         (5 / 255, 11 / 255, 24 / 255, 1.0))
        state.save_settings({"appearance": "light"})
        self.bridge.restyle()
        self.assertEqual(ui.sent("setOverrideUserInterfaceStyle:")[-1][2:], (1,))
        self.assertEqual(ui.sent("colorWithRed:green:blue:alpha:")[-1][2:],
                         (238 / 255, 244 / 255, 255 / 255, 1.0))
        state.save_settings({"appearance": "system"})
        self.bridge.restyle("dark")
        self.assertEqual(ui.sent("setOverrideUserInterfaceStyle:")[-1][2:], (0,))
        self.assertEqual(ui.sent("colorWithRed:green:blue:alpha:")[-1][2:],
                         (5 / 255, 11 / 255, 24 / 255, 1.0))
        # Picked colours: the ground follows the secondary colour as the
        # page draws it, not the built-in theme's pink (Ann's lake theme
        # flashed pink at startup).
        state.save_settings({"theme": "mist", "appearance": "light", "secondary_color": "0B8589"})
        self.bridge.restyle()
        self.assertEqual(ui.sent("colorWithRed:green:blue:alpha:")[-1][2:],
                         (231 / 255, 243 / 255, 243 / 255, 1.0))
        state.save_settings({"appearance": "dark"})
        self.bridge.restyle()
        self.assertEqual(ui.sent("colorWithRed:green:blue:alpha:")[-1][2:],
                         (22 / 255, 34 / 255, 34 / 255, 1.0))
        state.save_settings({"appearance": "system", "secondary_color": ""})
        # Asked what the window sees (the page's change event never
        # came): the override is dropped first, then the trait answers.
        view = ui.made[1].answers["view"]
        view.answers["window"].answers["traitCollection"] = Obj("trait", userInterfaceStyle=2)
        self.assertEqual(self.bridge.scheme(), "dark")
        self.assertEqual(ui.sent("setOverrideUserInterfaceStyle:")[-1][2:], (0,))

    def test_reload_restyles_the_ground_first(self):
        # A page loaded again (killed in the background) gets the ground
        # colour of the theme now saved, picked colours included, before
        # it loads -- not the colour from when the view was presented.
        before = state.settings()
        self.addCleanup(state.save_settings, before)
        self.assertTrue(self.bridge.present(URL, WINDOW))
        state.save_settings({"theme": "mist", "appearance": "light", "secondary_color": "0B8589"})
        self.bridge.reload_page()
        colours = [e[2:] for e in self.ui.sent("colorWithRed:green:blue:alpha:")]
        self.assertEqual(colours[-1], (231 / 255, 243 / 255, 243 / 255, 1.0))
        order = [e[1] for e in self.ui.log]
        self.assertLess(len(order) - 1 - order[::-1].index("setBackgroundColor:"),
                        len(order) - 1 - order[::-1].index("loadRequest:"),
                        "ground first, then the page")

    def test_the_window_it_goes_over(self):
        other = "0F000000-0000-4000-8000-000000000000"
        for windows, active, asked, where in (
                ((other, WINDOW), (other,), WINDOW, WINDOW),            # the command's own
                ((WINDOW,), (), "", WINDOW),                            # the only one
                ((other, WINDOW), (WINDOW,), "gone", WINDOW)):          # the one in front
            self.ui = UIKit(windows, active)
            self.assertTrue(bridge.Bridge(self.ui).present(URL, asked))
            self.assertIsNotNone(self.shown(where))
        self.assertFalse(bridge.Bridge(UIKit((other, WINDOW), ())).present(URL, "gone"))
        self.assertFalse(bridge.Bridge(UIKit(())).present(URL, ""))

    def test_not_for_a_command_without_a_window(self):
        for context in (ashell.EXTENSION, ashell.LONG_COMMAND + "4"):
            self.assertFalse(self.bridge.present(URL, context))
        self.assertEqual(self.ui.log, [])
        self.assertFalse(bridge.Bridge().present(URL, WINDOW), "outside a-Shell")
        self.assertFalse(bridge.Bridge.make().present(URL, WINDOW))

    def test_a_step_that_fails_leaves_nothing(self):
        for gone in ("WKWebView", "UIViewController", "keyboardLayoutGuide", "UIColor", "NSURL",
                     "presentViewController:animated:completion:"):
            self.ui = UIKit()
            self.ui.missing.add(gone)
            b = bridge.Bridge(self.ui)
            self.assertFalse(b.present(URL, WINDOW), gone)
            self.assertFalse(b.shown())
            self.assertIsNone(self.shown(), gone)
            self.assertTrue(all(made.refs == 0 for made in self.ui.made), "%s: %s" % (gone, self.ui.made))
        # a-Shell shows something itself (a file picker, an alert).
        self.ui = UIKit()
        self.ui.root().answers["presentedViewController"] = Obj("a picker", isBeingDismissed=False)
        self.assertFalse(bridge.Bridge(self.ui).present(URL, WINDOW))
        self.assertEqual((self.shown().kind, self.ui.made), ("a picker", []))
        self.ui.late = 1
        self.assertFalse(bridge.Bridge(self.ui).present(URL, WINDOW), "a main thread that's stuck")

    def test_waits_for_the_last_view_to_be_gone(self):
        was, bridge.APART = bridge.APART, .01
        try:
            root = self.ui.root()
            root.answers["presentedViewController"] = Obj("the last siboot's", isBeingDismissed=True)
            threading.Timer(.05, lambda: root.answers.update(presentedViewController=None)).start()
            self.assertTrue(self.bridge.present(URL, WINDOW))
            self.assertIs(self.shown(), self.ui.made[1])
            # One that never goes: a-Shell's browser shows the page.
            self.ui = UIKit()
            self.ui.root().answers["presentedViewController"] = Obj("one that stays", isBeingDismissed=True)
            self.assertFalse(bridge.Bridge(self.ui).present(URL, WINDOW))
            self.assertEqual((len(self.ui.sent("isBeingDismissed")), self.ui.made), (bridge.LOOKS, []))
        finally:
            bridge.APART = was

    def test_ios_15_and_16_keep_the_home_indicators_strip(self):
        self.ui.missing.add("setUsesBottomSafeArea:")
        self.assertTrue(self.bridge.present(URL, WINDOW))

    def test_a_shells_browser_lets_go_of_the_page(self):
        shows = self.ui.browsers[WINDOW] = self.ui.view(URL + "#about")
        self.ui.scenes[0].answers["delegate"].ivars["webView"] = shows
        self.assertTrue(self.bridge.present(URL, WINDOW))
        self.assertEqual(shows.answers["URL"].answers["absoluteString"], "about:blank")
        # Another page there stays.
        self.ui = UIKit()
        self.assertTrue(bridge.Bridge(self.ui).present(URL, WINDOW))
        self.assertEqual(self.ui.sent("loadHTMLString:baseURL:"), [])

    def test_loaded_again_where_it_was(self):
        # Loaded afresh at its #route, never WKWebView reload: a killed
        # page process may not answer to reload (the white page).
        self.bridge.present(URL, WINDOW)
        view = self.ui.made[0]
        view.answers["URL"] = Obj("url", absoluteString=URL + "#tools/jit")
        self.bridge.reload(URL)
        self.assertEqual(self.ui.sent("reload"), [])
        self.assertEqual(view.answers["URL"].answers["absoluteString"], URL + "#tools/jit")
        self.assertEqual(self.bridge.page_url, URL + "#tools/jit")
        view.answers["URL"] = None
        self.bridge.reload(URL)
        self.assertEqual(len(self.ui.sent("loadRequest:")), 3)

    def test_handed_to_the_next_build(self):
        self.bridge.present(URL, WINDOW)
        web_view, controller = self.ui.made
        handed = self.bridge.hand_over()
        self.assertEqual((handed["controller"], handed["web"], handed["window"]), (controller, web_view, WINDOW))
        self.assertEqual(handed["url"], URL, "the address goes with the view")
        self.assertFalse(self.bridge.shown())
        self.bridge.stop()
        self.assertIs(self.shown(), controller, "it's the next build's")
        self.assertIsNone(self.bridge.hand_over())
        # The next build: here with no UIKit, so it's closed at once.
        self.assertFalse(bridge.Bridge.make(handed).shown())
        self.assertEqual((self.shown(), web_view.refs, controller.refs), (None, 0, 0))
        # In a-Shell, it's taken.
        ui, was = UIKit(), (ashell.is_ashell, bridge.ObjC)
        first = bridge.Bridge(ui)
        first.present(URL, WINDOW)
        ashell.is_ashell, bridge.ObjC = lambda: True, lambda *frameworks: ui
        try:
            second = bridge.Bridge.make(first.hand_over())
        finally:
            ashell.is_ashell, bridge.ObjC = was
        self.assertTrue(second.shown() and second.in_front())
        self.assertEqual(second.page_url, URL, "and the next build has it, to load at once")
        second.stop()
        self.assertEqual([made.refs for made in ui.made], [0, 0])

    def test_closed_once_by_whoever_comes_first(self):
        for _ in range(50):
            self.ui = UIKit()
            b = bridge.Bridge(self.ui)
            b.present(URL, WINDOW)
            lock = threading.Lock()
            turn = self.ui.main

            def main(work, undo=None, must=False):
                with lock:
                    return turn(work)
            self.ui.main = main
            threads = [threading.Thread(target=f) for f in (b.stop, b.stop, lambda: b.reload(URL), b.in_front)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual([made.refs for made in self.ui.made], [0, 0])

    def test_closed_even_when_the_main_thread_is_slow(self):
        self.bridge.present(URL, WINDOW)
        self.ui.late = 1
        self.bridge.stop()
        self.assertIsNone(self.shown())


class View:
    """The bridge, as Web.watch uses it."""

    def __init__(self, shown=True, front=True):
        self.on, self.front, self.log = shown, front, []

    def shown(self):
        return self.on

    def in_front(self):
        return self.front

    def reload(self, url):
        self.log.append("reload")

    def stop(self):
        self.on = False
        self.log.append("stop")


class Watch(unittest.TestCase):
    """The page's server looked after: its times are shortened a hundredfold."""

    def setUp(self):
        self.device = os.environ.get("SIBOOT_DEVICE")
        os.environ["SIBOOT_DEVICE"] = "127.0.0.1:9"
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.view = View()
        self.web = web.Web(app_mod.App(), port, "k" * 32, lambda: None, self.view)
        self.web.tick, self.web.gap, self.web.every, self.web.silent, self.web.back = .005, .25, .03, .12, .05
        self.browser = []
        self.show_page, ashell.show_page = ashell.show_page, self.browser.append
        self.web.start()
        self.asking = threading.Event()
        threading.Thread(target=self.page, daemon=True).start()

    def tearDown(self):
        self.web.stop()
        ashell.show_page = self.show_page
        if self.device is None:
            os.environ.pop("SIBOOT_DEVICE")
        else:
            os.environ["SIBOOT_DEVICE"] = self.device

    def page(self):
        """The page, asking while `asking` is set."""
        while not self.web.stopped.wait(.01):
            if self.asking.is_set():
                self.web.heard(shown=True)

    def watch(self):
        threading.Thread(target=self.web.watch, daemon=True).start()

    def until(self, what, seconds=5):
        end = time.time() + seconds
        while time.time() < end:
            if what():
                return True
            time.sleep(.005)
        return False

    def test_a_page_that_asks_is_left_alone(self):
        self.asking.set()
        self.watch()
        time.sleep(.6)
        self.assertEqual((self.view.log, self.browser), ([], []))

    def test_a_page_that_went_blank_is_loaded_again(self):
        self.asking.set()
        self.watch()
        time.sleep(.1)
        self.asking.clear()
        self.assertTrue(self.until(lambda: self.view.log == ["reload"]))
        self.asking.set()               # it works again
        time.sleep(.3)
        self.assertEqual(self.view.log, ["reload"])
        self.assertEqual(self.web.revived, 0)

    def test_then_a_shells_browser(self):
        self.watch()
        self.assertTrue(self.until(lambda: self.browser))
        self.assertEqual((self.view.log, self.browser), (["reload"] * 3 + ["stop"], [self.web.url()]))
        time.sleep(.3)
        self.assertEqual(len(self.browser), 1, "that browser has a button for it")

    def test_behind_another_app_its_silence_is_right(self):
        self.view.front = False
        self.watch()
        time.sleep(.4)
        self.assertEqual(self.view.log, [])
        self.view.front = True
        self.assertTrue(self.until(lambda: self.view.log == ["reload"]), "back in front, and still blank")

    def test_a_shells_browser_is_left_alone(self):
        self.view.on = False
        self.watch()
        time.sleep(.4)
        self.assertEqual((self.view.log, self.browser), ([], []))

    def test_after_a_stop_it_has_less_time(self):
        """iOS stopped a-Shell: the listener is asked at once, and a page
        that was ended meanwhile is loaded again 0.8 s later."""
        self.web.silent = 60
        self.asking.set()
        answers, asked = web.Web.answers, []
        self.web.answers = lambda timeout=3: asked.append(timeout) or answers(self.web, timeout)
        wait, slept = self.web.stopped.wait, []

        def tick(seconds):
            if seconds == self.web.tick and not slept and self.web.asked_at:
                slept.append(1)
                self.asking.clear()     # iOS stopped a-Shell here, the page with it, and ended the page
                time.sleep(.3)
                self.web.asked_at -= 1
            return wait(seconds)
        self.web.stopped = type("Stopped", (), {"wait": staticmethod(tick), "is_set": self.web.stopped.is_set,
                                                "set": self.web.stopped.set})()
        self.watch()
        self.assertTrue(self.until(lambda: self.view.log == ["reload"], 2))
        self.assertEqual(asked[0], .5)

    def test_a_listener_ios_took_is_made_again(self):
        self.asking.set()
        self.web.server.shutdown()
        self.web.server.server_close()
        self.assertFalse(self.web.answers())
        self.watch()
        self.assertTrue(self.until(self.web.answers))

    def test_its_name_isnt_looked_up(self):
        """A DNS that doesn't answer held the page back for 20 s."""
        def lookup(*a):
            raise AssertionError("looked up")
        was = socket.getfqdn, socket.gethostbyaddr
        socket.getfqdn = socket.gethostbyaddr = lookup
        try:
            self.web.make_again()
        finally:
            socket.getfqdn, socket.gethostbyaddr = was
        self.assertTrue(self.web.answers())
        self.assertEqual(self.web.server.server_port, self.web.port)

    def test_none_is_made_once_siboot_ends(self):
        self.web.stop()
        self.web.make_again()
        self.assertFalse(self.web.answers())

    def test_whether_the_page_is_in_front(self):
        self.assertFalse(self.web.front())
        self.web.heard(shown=False)
        self.assertFalse(self.web.front())
        self.web.heard(shown=True)
        self.assertTrue(self.web.front())
        self.web.app.hidden_at = time.time() + .01
        self.assertFalse(self.web.front(), "it went away since")
        self.web.app.hidden_at = 0
        self.web.shown_at -= 4
        self.assertFalse(self.web.front(), "it doesn't ask any more")


FOUNDATION = r"""
import ctypes, sys, threading, time
sys.path.insert(0, %r)
from siboot import objc
from siboot.objc import ID

o = objc.ObjC("Foundation")
out = {}

def work():
    # On the main thread: numbers, text, a collection, a nil, a method that isn't there.
    main = o.call(ctypes.c_bool, o.cls("NSThread"), "isMainThread")
    pair = o.call(ID, o.cls("NSArray"), "arrayWithObject:", (ID, o.string("één ✓")))
    texts = [o.text(x) for x in o.items(pair)]
    number = o.call(ID, o.cls("NSNumber"), "numberWithDouble:", (ctypes.c_double, 2.5))
    return main, texts, o.call(ctypes.c_double, number, "doubleValue"), o.items(None), o.text(None), \
        o.responds(number, "doubleValue"), o.responds(number, "presentedViewController"), o.responds(None, "x")

def asks():
    out["here"] = o.call(ctypes.c_bool, o.cls("NSThread"), "isMainThread")
    out["work"] = o.main(work)
    try:
        o.main(lambda: 1 / 0)
    except ZeroDivisionError:
        out["raises"] = True
    try:
        o.cls("NoSuchClass")
    except OSError as e:
        out["missing"] = str(e)
    # The main thread is busy for longer than a call waits.
    objc.MAIN_WAIT = 0.2
    late = {}
    o.main(lambda: None)
    threading.Thread(target=lambda: o.main(lambda: time.sleep(0.8), must=True) , daemon=True).start()
    time.sleep(0.1)
    for name, extra in (("dropped", {}), ("must", {"must": True})):
        try:
            o.main(lambda name=name: late.__setitem__(name, True), **extra)
        except objc.Late:
            out["late " + name] = True
    objc.MAIN_WAIT = 3
    o.main(lambda: None)
    out["ran late"] = sorted(late)
    # One that was running as its wait gave up: its answer is undone.
    objc.MAIN_WAIT = 0.2
    undone = []
    try:
        o.main(lambda: time.sleep(0.5) or "made", undo=undone.append)
    except objc.Late:
        pass
    objc.MAIN_WAIT = 3
    o.main(lambda: None)
    out["undone"] = undone
    print(repr(out), flush=True)
    import os
    os._exit(0)

threading.Thread(target=asks, daemon=True).start()
loop = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
loop.CFRunLoopRunInMode.argtypes = [ctypes.c_void_p, ctypes.c_double, ctypes.c_bool]
mode = ctypes.c_void_p.in_dll(loop, "kCFRunLoopDefaultMode")
end = time.time() + 20
while time.time() < end:
    loop.CFRunLoopRunInMode(mode, 0.5, False)
    time.sleep(0.01)
"""


class ObjectiveC(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "darwin", "needs a Mac")
    def test_on_this_macs_main_thread(self):
        r = subprocess.run([sys.executable, "-I", "-c", FOUNDATION % helpers.ROOT], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = eval(r.stdout)
        self.assertEqual(out["work"], (True, ["één ✓"], 2.5, [], "", True, False, False))
        self.assertFalse(out["here"])
        self.assertTrue(out["raises"] and out["late dropped"] and out["late must"])
        self.assertEqual((out["missing"], out["ran late"], out["undone"]), ("no class NoSuchClass", ["must"], ["made"]))

    def test_none_off_a_mac_or_an_iphone(self):
        with self.assertRaises(OSError):
            objc.ObjC("NoSuchFramework")


if __name__ == "__main__":
    unittest.main()

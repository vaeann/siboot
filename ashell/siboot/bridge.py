"""The a-Shell bridge: siboot's page full screen, without a-Shell's
"a-Shell navigator" bar.

Adapted from BariStore's `baristore/bridge.py` (1.5.0/1.5.1, the owner's
S1/S6), MIT licence, Copyright (c) 2026 BariStore contributors; see
THIRD_PARTY_NOTICES.md. Only the full-screen core is taken: presenting the
page in a web view of siboot's own over a-Shell's root view controller, the
fallback of hiding the navigator bar in a-Shell's own browser, putting
everything back as siboot quits, and handing the view to the next build at
an update. BariStore's link catching, Home Screen icon, background task and
iPad window handling are not taken; siboot's page has no edge swipe of its
own, so WebKit's swipes and a-Shell's history are left as they are (in the
fallback they are still a way back to the terminal).

siboot runs inside a-Shell's own process, so Python reaches the web view
that shows the page through the Objective-C runtime (ctypes), while siboot
runs, and puts back what it changed as it quits. Read in holzschu/a-shell
(master, 2026-12-15, by BariStore) and WebKit:

* The browser is one WKWebView per window, SceneDelegate's `webView` ("The
  WkWebView used for browsing", SceneDelegate.swift:5352).
* The "a-Shell navigator" bar (a SwiftUI NavigationView, its four buttons)
  is hidden in the fallback; SwiftUI may show it again, so the page asks
  for it again when its size changes (`bridge_bar`), a few times at most.
* "hideWebView", a-Shell's own notification (ContentView.swift:1523-1528),
  takes every window back to its terminal.

On an iPhone a-Shell lays its browser's web view out itself: at each
keyboard note it sets a height of the screen less the keyboard and moves
the view while SwiftUI animates the keyboard (ContentView.swift:1322-1545),
and at a turn of the device it computes nothing. The page jumps up as the
keyboard comes and stays at the old size after a turn; nothing the page
does can mend it, the web view itself moves. So (`present`, BariStore
1.5.1) the page is shown in a web view of siboot's own, in a plain view
controller presented full screen over a-Shell's root one, its web view
pinned to the top and sides and to the top of the view's
`keyboardLayoutGuide`: UIKit sizes it above the keyboard and turns it with
the device, as in any app, and a-Shell's layout never touches it. a-Shell's
browser is not opened (its keyboard code returns at once), and a-Shell
gives its terminal no keyboard while something is presented over its root
(SceneDelegate.swift:6029-6110). Public UIKit and WebKit API only. It is
the page's one view: closed at every end of siboot with the terminal back,
and handed over to the next build at an update (`hand_over`). a-Shell's
browser, its navigator bar hidden, is the fallback only where the own view
cannot be presented (no runtime, a step that fails); where even that
fails, siboot opens its page as it always did (`internalbrowser`, bar and
all) rather than not at all.

Public calls only: the Objective-C runtime (objc_getClass, sel_registerName,
objc_msgSend, class_getInstanceVariable, object_getIvar), NSInvocation and
performSelectorOnMainThread:withObject:waitUntilDone: (UIKit and WebKit are
changed on the main thread only, and WebKit read there too, through an
NSPredicate that answers yes or no) and NSNotificationCenter. Nothing calls
back into Python. Each step is checked; one that fails undoes what was
done and is written to the log. Off a device (Linux, the tests) there is
no runtime and the bridge does nothing. iOS keeps its system libraries in
the shared cache, not as files: the runtime is opened, never looked for on
disk (BariStore alpha.1 looked, so it never started).

The page's background is the theme picked in its settings (mist light by
default), so the own view takes that colour and interface style too:
nothing of another colour shows before the page paints, and the status
bar's letters stay readable. A theme picked while the page is open
recolours the page at once; the native side follows at the next open."""

import ctypes
import itertools
import threading

from . import ashell
from .log import line as log

MAIN_WAIT = 3.0         # seconds a call on the main thread may take; later, the bridge is let go
NAV_AGAIN = 6           # how many times the navigator bar is hidden again (SwiftUI showing it each time)

_id, _sel, _bool, _long, _ulong = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_bool, ctypes.c_long,
                                    ctypes.c_ulong)
# The callbacks made, for good: a call may be running on the main thread as one is put back. Kept on ctypes, which
# outlives an update's restart (launcher.py lets siboot's own modules go).
_kept = vars(ctypes).setdefault("_siboot_imps", [])
_turn = ctypes.CFUNCTYPE(None, ctypes.c_void_p)         # dispatch_sync_f's work function (its context)
LIGHT = 1               # UIUserInterfaceStyle.light
DARK = 2                # UIUserInterfaceStyle.dark
# The page themes' backgrounds (web.html): name -> (style, red, green, blue).
THEMES = {"mist": (LIGHT, 0xF7, 0xEE, 0xF1), "warm": (DARK, 0x24, 0x1A, 0x1E),
          "cocoa": (DARK, 0x2A, 0x1E, 0x1A)}


class Missing(Exception):
    """What the bridge needs is not there (a class, a method, the web view)."""


class Runtime:
    """The Objective-C runtime, through ctypes. Each message is sent with its
    own prototype (arm64 needs the exact one)."""

    FRAMEWORKS = ("/System/Library/Frameworks/Foundation.framework/Foundation",
                  "/System/Library/Frameworks/UIKit.framework/UIKit",
                  "/System/Library/Frameworks/WebKit.framework/WebKit")

    def __init__(self):
        self.objc = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
        for path in self.FRAMEWORKS:
            ctypes.CDLL(path)
        o = self.objc
        o.objc_getClass.restype, o.objc_getClass.argtypes = _id, [ctypes.c_char_p]
        o.sel_registerName.restype, o.sel_registerName.argtypes = _sel, [ctypes.c_char_p]
        o.object_getClass.restype, o.object_getClass.argtypes = _id, [_id]
        o.class_getInstanceVariable.restype, o.class_getInstanceVariable.argtypes = _id, [_id, ctypes.c_char_p]
        o.object_getIvar.restype, o.object_getIvar.argtypes = _id, [_id, _id]
        self.send_at = ctypes.cast(o.objc_msgSend, ctypes.c_void_p).value
        self.protos = {}
        self.stuck = False
        self.jobs = {}                  # the turns waiting for the main thread, by the context they are sent with
        self.keys = itertools.count(1)
        self.dispatch = self.main_queue = self.callback = None

    def cls(self, name):
        c = self.objc.objc_getClass(name.encode())
        if not c:
            raise Missing("no class %s" % name)
        return c

    def sel(self, name):
        return self.objc.sel_registerName(name.encode())

    def send(self, obj, name, *args, restype=_id, argtypes=()):
        """[obj name args…] on this thread."""
        key = (restype, tuple(argtypes))
        fn = self.protos.get(key)
        if fn is None:
            fn = self.protos[key] = ctypes.CFUNCTYPE(restype, _id, _sel, *argtypes)(self.send_at)
        return fn(obj, self.sel(name), *args)

    def responds(self, obj, name):
        return bool(obj) and self.send(obj, "respondsToSelector:", self.sel(name), restype=_bool, argtypes=[_sel])

    def kind_of(self, obj, class_name):
        try:
            return bool(obj) and self.send(obj, "isKindOfClass:", self.cls(class_name), restype=_bool, argtypes=[_id])
        except Missing:
            return False

    def string(self, text):
        return self.send(self.cls("NSString"), "stringWithUTF8String:", text.encode(), argtypes=[ctypes.c_char_p])

    def text(self, obj):
        if not obj:
            return ""
        raw = self.send(obj, "UTF8String", restype=ctypes.c_char_p)
        return raw.decode("utf-8", "replace") if raw else ""

    def ivar(self, obj, name):
        """A stored property of a Swift class made for Objective-C (its ivar)."""
        v = self.objc.class_getInstanceVariable(self.objc.object_getClass(obj), name.encode())
        return self.objc.object_getIvar(obj, v) if v else None

    def items(self, collection):
        """The objects of an NSArray or NSSet."""
        if not collection:
            return []
        if self.responds(collection, "allObjects"):
            collection = self.send(collection, "allObjects")
        n = self.send(collection, "count", restype=_ulong)
        return [self.send(collection, "objectAtIndex:", i, argtypes=[_ulong]) for i in range(n)]

    def pool(self):
        return Pool(self)

    def on_main(self, obj, name, args=(), ret=None):
        """[obj name args…] on the main thread, its answer when `ret` (a
        ctypes scalar type) is given. `args`: (ctypes type, value) each. A
        call that does not come back in MAIN_WAIT leaves the bridge stuck."""
        if self.stuck:
            raise Missing("the main thread did not answer before")
        sel = self.sel(name)
        sig = self.send(obj, "methodSignatureForSelector:", sel, argtypes=[_sel])
        if not sig:
            raise Missing("no method %s" % name)
        inv = self.send(self.cls("NSInvocation"), "invocationWithMethodSignature:", sig, argtypes=[_id])
        self.send(inv, "setTarget:", obj, restype=None, argtypes=[_id])
        self.send(inv, "setSelector:", sel, restype=None, argtypes=[_sel])
        kept = []
        for i, (kind, value) in enumerate(args):
            buf = kind(value)
            kept.append(buf)
            self.send(inv, "setArgument:atIndex:", ctypes.addressof(buf), i + 2, restype=None, argtypes=[_id, _long])
        self.send(inv, "retainArguments", restype=None)
        self.send(inv, "retain")
        done = threading.Event()

        def perform():
            self.send(inv, "performSelectorOnMainThread:withObject:waitUntilDone:", self.sel("invoke"), None, True,
                      restype=None, argtypes=[_sel, _id, _bool])
            done.set()

        threading.Thread(target=perform, daemon=True, name="bridge-main").start()
        if not done.wait(MAIN_WAIT):
            self.stuck = True       # the invocation stays kept: the main thread may still run it
            raise Missing("the main thread did not answer %s" % name)
        try:
            if ret is None:
                return None
            buf = ret()
            self.send(inv, "getReturnValue:", ctypes.addressof(buf), restype=None, argtypes=[_id])
            return buf.value
        finally:
            self.send(inv, "release", restype=None)

    def main(self, fn, late=None, always=False):
        """`fn()` on the main thread, in one turn of it and inside an autorelease pool, so a sequence of calls
        sent with `send` runs together and what it makes lives until it returns; its answer, or what it raised.
        The main thread is asked through dispatch_sync_f from a thread of its own, as `on_main` is, and a turn
        that does not come in MAIN_WAIT leaves the bridge stuck and is not run if the main thread gets to it
        later; one that was running then answers to `late(answer)` there instead (what it made is undone).
        `always`: asked even when the bridge is stuck (siboot's own view is never left over a-Shell). `fn`
        never takes the bridge's lock: the thread that waits may hold it."""
        if self.stuck and not always:
            raise Missing("the main thread did not answer before")
        self._prepare()
        key = next(self.keys)
        job = self.jobs[key] = Turn(fn)
        job.late = late
        done = threading.Event()

        def ask():
            try:
                self._sync(key)
            finally:
                done.set()

        threading.Thread(target=ask, daemon=True, name="bridge-main").start()
        if not done.wait(MAIN_WAIT):
            self.stuck = True
            job.skip = True
            raise Missing("the main thread did not answer")
        if job.error is not None:
            raise job.error
        return job.answer

    def _prepare(self):
        if self.dispatch is not None:
            return
        try:
            libc = ctypes.CDLL(None)
            queue_at = ctypes.addressof(ctypes.c_char.in_dll(libc, "_dispatch_main_q"))
            dispatch = libc.dispatch_sync_f
        except (OSError, AttributeError, ValueError) as e:
            raise Missing("no dispatch_sync_f (%s)" % e)
        dispatch.restype, dispatch.argtypes = None, [ctypes.c_void_p, ctypes.c_void_p, _turn]
        self.callback = _turn(self._run)
        _kept.append(self.callback)
        self.main_queue, self.dispatch = queue_at, dispatch

    def _sync(self, key):
        self.dispatch(self.main_queue, key, self.callback)

    def _run(self, key):
        """The turn `key`, on the main thread; nothing raised into native code."""
        job = self.jobs.pop(key, None)
        if job is None or job.skip:
            return
        try:
            with self.pool():
                job.answer = job.fn()
                if job.skip and job.late is not None:
                    job.late(job.answer)        # the caller gave up while it ran
        except BaseException as e:
            job.error = e


class Turn:
    """What `Runtime.main` waits for."""

    def __init__(self, fn):
        self.fn, self.answer, self.error, self.skip, self.late = fn, None, None, False, None


class Pool:
    """An autorelease pool around what one call of the bridge makes."""

    def __init__(self, rt):
        self.rt = rt

    def __enter__(self):
        self.pool = self.rt.send(self.rt.send(self.rt.cls("NSAutoreleasePool"), "alloc"), "init")
        return self

    def __exit__(self, *exc):
        self.rt.send(self.pool, "drain", restype=None)


def context():
    """This thread's a-Shell window (its scene session's identifier), from
    ios_system's context, which a-Shell sets for a command's own thread
    (SceneDelegate.swift:5247-5253); "" elsewhere (one of Python's threads,
    off a device)."""
    if not ashell.is_ashell():
        return ""
    try:
        get = ctypes.CDLL(None).ios_getContext
    except (OSError, AttributeError):
        return ""
    get.restype, get.argtypes = ctypes.c_void_p, []
    at = get()
    return ctypes.string_at(at).decode("utf-8", "replace") if at else ""


class View:
    """A web view that shows the page, as the bridge changed it."""

    def __init__(self, web_view):
        self.web_view = web_view        # retained while kept
        self.nav = None                 # the navigation controller whose bar is hidden (retained)
        self.nav_again = 0


class Own:
    """siboot's own view: the view controller that is presented, its web view
    (both retained while kept) and the window it is in (its scene session's
    identifier)."""

    def __init__(self, vc, wv, window):
        self.vc, self.wv, self.window = vc, wv, window


class Bridge:
    """What the bridge changed in a-Shell, to put it back. `on`: it holds
    the web views that show the page, or siboot's own."""

    def __init__(self, runtime=None):
        self.rt = runtime
        self.lock = threading.RLock()
        self.on = False
        self.views = []
        self.page_url = ""
        self.given_up = False           # a step failed: a-Shell is left as it is
        self.own = None                 # siboot's own view (Own)

    @classmethod
    def make(cls, own=None):
        """The bridge where it can be (a-Shell on iOS), else one that does
        nothing. `own`: the view an update's last build handed over
        (`hand_over`), which this one keeps now."""
        if not ashell.is_ashell():
            return cls(None)
        try:
            bridge = cls(Runtime())
        except (OSError, AttributeError, Missing) as e:
            log("bridge: no Objective-C runtime (%s): the page goes on alone" % e)
            if own:
                own["close"]()
            return cls(None)
        if own:
            bridge.own, bridge.on = Own(own["vc"], own["wv"], own["window"]), True
        return bridge

    def _bar(self):
        """Whether a-Shell's navigator bar is hidden on every web view held
        (siboot's own has none)."""
        return self.on and (self.own is not None or all(v.nav is not None for v in self.views))

    # ------------------------------------------------------------ the fallback: a-Shell's browser, bar hidden
    def start(self, page_url):
        """Hides the navigator bar on each of a-Shell's web views that shows
        `page_url`, those it did not yet, and answers whether it holds them
        (siboot's own view is always held). Asked again as the page loads
        and comes in front (another window may show it now). A step that
        fails puts everything back, for good; the page itself is never at
        stake, it is already open."""
        if self.rt is None:
            return False
        if self.own is not None:        # a-Shell's browsers were blanked as it came (`present`)
            return True
        if self.given_up:
            return False
        with self.lock:
            self.page_url = page_url
            try:
                with self.rt.pool():
                    found = self._find_web_views()
                    if not found and not self.views:
                        return False        # not shown yet: asked again
                    for wv in found:
                        view = next((v for v in self.views if v.web_view == wv), None)
                        if view is None:
                            view = self._take(wv)
                        self._hide_nav(view)
                if not self.on:
                    log("bridge: on%s" % (" (navigator bar hidden)" if self._bar() else ""))
                self.on = True
                return True
            except Exception as e:      # a runtime that is not as read: never a crash of siboot
                log("bridge: could not start (%s): a-Shell is left as it is" % e)
                self.given_up = True
                self._undo()
                return False

    def _find_web_views(self):
        """Each window's browser (SceneDelegate's `webView`) that shows the
        page: asked on the main thread whether its address is the page's."""
        rt = self.rt
        app = rt.send(rt.cls("UIApplication"), "sharedApplication")
        shows = self._shows(self.page_url)
        out = []
        for scene in rt.items(rt.send(app, "connectedScenes")):
            wv = self._browser(scene)
            if wv and rt.on_main(shows, "evaluateWithObject:", [(_id, wv)], ret=_bool):
                out.append(wv)
        return out

    def _predicate(self, text):
        return self.rt.send(self.rt.cls("NSPredicate"), "predicateWithFormat:", self.rt.string(text), argtypes=[_id])

    def _shows(self, url):
        """A predicate that answers whether a web view's address is the page's."""
        return self._predicate("URL.absoluteString BEGINSWITH '%s'" % url)

    def _browser(self, scene):
        delegate = self.rt.send(scene, "delegate")
        wv = self.rt.ivar(delegate, "webView") if delegate else None
        return wv if wv and self.rt.kind_of(wv, "WKWebView") else None

    def _take(self, wv):
        if not self.rt.responds(wv, "reload"):
            raise Missing("the web view is not one")
        self.rt.send(wv, "retain")
        view = View(wv)
        self.views.append(view)
        return view

    def hide_nav(self):
        """The navigator bar hidden again where SwiftUI showed it (the page
        asks as its size changes); whether it is hidden everywhere."""
        if self.rt is None or not self.on:
            return False
        with self.lock:
            try:
                with self.rt.pool():
                    for view in self.views:
                        self._hide_nav(view)
            except Exception as e:
                log("bridge: the navigator bar stays (%s)" % e)
            return self._bar()

    def _hide_nav(self, view):
        """Hides the "a-Shell navigator" bar over `view`; left as it is when
        it cannot be, or keeps coming back."""
        rt = self.rt
        if view.nav_again > NAV_AGAIN:
            return
        nav = view.nav or self._navigation(view.web_view)
        if nav is None:
            return
        if not rt.on_main(nav, "isNavigationBarHidden", ret=_bool):
            if view.nav is not None:
                view.nav_again += 1
                if view.nav_again > NAV_AGAIN:
                    log("bridge: the navigator bar keeps coming back: left as it is")
                    self._show_bar(view)
                    return
            rt.on_main(nav, "setNavigationBarHidden:animated:", [(_bool, True), (_bool, False)])
            if not rt.on_main(nav, "isNavigationBarHidden", ret=_bool):
                log("bridge: the navigator bar could not be hidden")
                return
        if view.nav is None:
            rt.send(nav, "retain")
            view.nav = nav

    def _navigation(self, web_view):
        """The navigation controller over the web view (its responders up)."""
        rt = self.rt
        r = web_view
        for _ in range(64):
            r = rt.send(r, "nextResponder")
            if not r:
                return None
            if rt.kind_of(r, "UIViewController"):
                nav = r if rt.kind_of(r, "UINavigationController") else rt.send(r, "navigationController")
                if nav:
                    return nav
        return None

    def _show_bar(self, view):
        nav, view.nav = view.nav, None
        if nav is not None:
            try:
                self.rt.on_main(nav, "setNavigationBarHidden:animated:", [(_bool, False), (_bool, False)])
            finally:
                self.rt.send(nav, "release", restype=None)

    def stop(self, to_terminal=False, keep=False):
        """Puts back all that was changed; with `to_terminal`, a-Shell's
        terminal comes back in front (every window's). siboot's own view is
        closed with the terminal, whatever the reason (never left over
        a-Shell with no siboot behind it), unless `keep`: an update hands
        it to the next build (`hand_over`)."""
        if self.rt is None:
            return
        with self.lock:
            try:
                with self.rt.pool():
                    closed = not keep and self._close_own()
                    self._undo()
                    if to_terminal and not closed:
                        center = self.rt.send(self.rt.cls("NSNotificationCenter"), "defaultCenter")
                        self.rt.on_main(center, "postNotificationName:object:",
                                        [(_id, self.rt.string("hideWebView")), (_id, None)])
                        log("bridge: back to the terminal")
            except Exception as e:
                log("bridge: could not put everything back (%s)" % e)

    def _undo(self):
        errors = []
        views, self.views = self.views, []
        for view in views:
            for step in (self._show_bar, self._release):
                try:
                    step(view)
                except Exception as e:
                    errors.append(str(e))
        if self.on and not errors and views:
            log("bridge: a-Shell's bar put back")
        self.on = self.own is not None
        if errors:
            log("bridge: putting back: %s" % "; ".join(errors))

    def _release(self, view):
        wv, view.web_view = view.web_view, None
        if wv:
            self.rt.send(wv, "release", restype=None)

    # ------------------------------------------------------------ siboot's own view
    def present(self, url, window):
        """The page in a web view of siboot's own, presented over a-Shell's
        window `window` (the command's; else the only one, else the one in
        front); whether it is shown. a-Shell's browsers that still show the
        page (an update from a build that used one, a page left by an
        earlier run) are blanked, so the hidden page stops asking. A step
        that fails undoes what was done: nothing is presented, and a-Shell's
        browser is used (the caller's)."""
        if self.rt is None or self.own is not None:
            return False
        with self.lock:
            try:
                vc, wv, where = self.rt.main(lambda: self._present(url, window),
                                             late=lambda made: self._dismiss(*made[:2], False))
            except Exception as e:
                log("bridge: no own view (%s): a-Shell's browser" % e)
                return False
            self.own, self.on, self.page_url = Own(vc, wv, where), True, url
            self._blank()
        log("bridge: the page in siboot's own view")
        return True

    def _present(self, url, window):
        """On the main thread (`Runtime.main`, so no lock here): a web view in a view controller, presented over
        the root one of the window. (the view controller, the web view, the window's identifier), each retained."""
        rt = self.rt

        def identifier(scene):
            return rt.text(rt.send(rt.send(scene, "session"), "persistentIdentifier"))

        app = rt.send(rt.cls("UIApplication"), "sharedApplication")
        scenes = rt.items(rt.send(app, "connectedScenes"))
        scene = next((c for c in scenes if window and identifier(c) == window), None)
        if scene is None:
            scene = scenes[0] if len(scenes) == 1 else next(
                (c for c in scenes if rt.send(c, "activationState", restype=_long) == 0), None)
        if scene is None:
            raise Missing("no window")
        delegate = rt.send(scene, "delegate")
        top = rt.send(delegate, "window") if rt.responds(delegate, "window") else None
        root = rt.send(top, "rootViewController") if top else None
        if not root:
            raise Missing("no root view controller")
        if rt.send(root, "presentedViewController"):
            raise Missing("a-Shell shows something over its window")
        wv = vc = None
        try:
            wv = rt.send(rt.send(rt.cls("WKWebView"), "alloc"), "init")
            vc = rt.send(rt.send(rt.cls("UIViewController"), "alloc"), "init")
            if not wv or not vc:
                raise Missing("no web view made")     # UIKit throws at a nil it is given: never sent one
            colours = rt.cls("UIColor")
            rt.send(top, "endEditing:", True, restype=_bool, argtypes=[_bool])     # a-Shell's terminal's keyboard
            rt.send(wv, "setTranslatesAutoresizingMaskIntoConstraints:", False, restype=None, argtypes=[_bool])
            rt.send(wv, "setOpaque:", False, restype=None, argtypes=[_bool])
            rt.send(wv, "setBackgroundColor:", rt.send(colours, "clearColor"), restype=None, argtypes=[_id])
            if rt.responds(wv, "setInspectable:"):
                rt.send(wv, "setInspectable:", True, restype=None, argtypes=[_bool])
            view = rt.send(vc, "view")
            if not view:
                raise Missing("no view")
            # The page theme's own background: nothing else shows before it paints.
            from . import state
            style, red, green, blue = THEMES.get(state.settings()["theme"], THEMES["mist"])
            back = rt.send(colours, "colorWithRed:green:blue:alpha:",
                           red / 255, green / 255, blue / 255, 1.0,
                           argtypes=[ctypes.c_double] * 4)
            rt.send(view, "setBackgroundColor:", back, restype=None, argtypes=[_id])
            rt.send(view, "addSubview:", wv, restype=None, argtypes=[_id])
            if not rt.responds(view, "keyboardLayoutGuide"):
                raise Missing("no keyboard layout guide")
            guide = rt.send(view, "keyboardLayoutGuide")
            if not guide:
                raise Missing("no keyboard layout guide")
            if rt.responds(guide, "setUsesBottomSafeArea:"):
                rt.send(guide, "setUsesBottomSafeArea:", False, restype=None, argtypes=[_bool])
            for edge, to in (("topAnchor", rt.send(view, "topAnchor")),
                             ("leadingAnchor", rt.send(view, "leadingAnchor")),
                             ("trailingAnchor", rt.send(view, "trailingAnchor")),
                             ("bottomAnchor", rt.send(guide, "topAnchor"))):
                fix = rt.send(rt.send(wv, edge), "constraintEqualToAnchor:", to, argtypes=[_id])
                rt.send(fix, "setActive:", True, restype=None, argtypes=[_id])
            rt.send(vc, "setModalPresentationStyle:", 0, restype=None, argtypes=[_long])      # full screen
            rt.send(vc, "setModalTransitionStyle:", 2, restype=None, argtypes=[_long])        # cross dissolve
            rt.send(vc, "setOverrideUserInterfaceStyle:", style, restype=None, argtypes=[_long])
            self._load(wv, url)
            where = identifier(scene)
            rt.send(root, "presentViewController:animated:completion:", vc, True, None, restype=None,
                    argtypes=[_id, _bool, _id])
            return vc, wv, where
        except BaseException:
            for made in (wv, vc):
                if made:
                    rt.send(made, "release", restype=None)
            raise

    def _close_own(self):
        """siboot's own view closed, a-Shell's terminal coming back first (its own handler of hideWebView gives
        it the keyboard and resets its browser's state). Whether there was one."""
        own, self.own = self.own, None
        if own is None:
            return False
        self._close(own)
        return True

    def _close(self, own):
        try:
            self.rt.main(lambda: self._dismiss(own.vc, own.wv, True), always=True)
            log("bridge: siboot's own view closed, back to the terminal")
        except Exception as e:
            log("bridge: could not close siboot's own view (%s): a-Shell may need to be closed from the app "
                "switcher" % e)

    def _dismiss(self, vc, wv, terminal):
        """On the main thread: the own view's controller dismissed and both let go; with `terminal`, a-Shell's
        terminal comes back first."""
        rt = self.rt
        if terminal:
            rt.send(rt.send(rt.cls("NSNotificationCenter"), "defaultCenter"), "postNotificationName:object:",
                    rt.string("hideWebView"), None, restype=None, argtypes=[_id, _id])
        rt.send(vc, "dismissViewControllerAnimated:completion:", True, None, restype=None, argtypes=[_bool, _id])
        for made in (wv, vc):       # on the main thread: the views go with them
            rt.send(made, "release", restype=None)

    def hand_over(self):
        """siboot's own view for the next build of an update, and forgotten
        here: the view controller, the web view, the window, and `close`
        (with the terminal) for a build that does not start."""
        own, self.own = self.own, None
        if own is None:
            return None
        self.on = False
        return {"vc": own.vc, "wv": own.wv, "window": own.window, "close": lambda: self._close(own)}

    def load(self, url):
        """The page's address in siboot's own view (an update's build that
        serves it on another port)."""
        if self.own is not None:
            self.page_url = url
            try:
                self.rt.main(lambda: self._load(self.own.wv, url))
            except Exception as e:
                log("bridge: the own view could not load the page (%s)" % e)

    def reload_page(self):
        """The page's address loaded again in the web view that shows it
        (siboot's own, else a-Shell's browsers held): iOS may kill a
        backgrounded page's web process and leave it white, its own code
        gone with it, so only this side can bring it back. Whether it was
        asked. The address is loaded afresh rather than `reload`, whose
        page a killed process may no longer name."""
        if self.rt is None or not self.page_url or (self.own is None and not self.views):
            return False
        with self.lock:
            own, views, url = self.own, list(self.views), self.page_url
            if own is None and not views:
                return False
            try:
                if own is not None:
                    self.rt.main(lambda: self._load(own.wv, url))
                else:
                    self.rt.main(lambda: [self._load(v.web_view, url) for v in views])
            except Exception as e:
                log("bridge: the page could not be loaded again (%s)" % e)
                return False
            return True

    def _load(self, wv, url):
        rt = self.rt
        address = rt.send(rt.cls("NSURL"), "URLWithString:", rt.string(url), argtypes=[_id])
        if not address:
            raise Missing("not an address")
        rt.send(wv, "loadRequest:", rt.send(rt.cls("NSURLRequest"), "requestWithURL:", address, argtypes=[_id]),
                argtypes=[_id])

    def _blank(self):
        """a-Shell's browsers that show the page (those the bridge took too),
        blank, and put back."""
        try:
            with self.rt.pool():
                shown = [v.web_view for v in self.views]
                shown += [wv for wv in self._find_web_views() if wv not in shown]
                for wv in shown:
                    self.rt.on_main(wv, "loadHTMLString:baseURL:", [(_id, self.rt.string("")), (_id, None)])
        except Exception as e:
            log("bridge: a-Shell's browser keeps the page (%s)" % e)
        self._undo()

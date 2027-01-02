"""siboot's page full screen: in a view of siboot's own over a-Shell, as
BariStore shows its store (its bridge.py; MIT, THIRD_PARTY_NOTICES.md).

a-Shell's browser keeps a bar of its own above the page ("a-Shell navigator")
and lays the page out itself: it jumps as the keyboard comes and keeps its old
size after a turn of the iPhone (ContentView.swift). siboot runs inside
a-Shell's process, so it can show the page itself: a web view in a plain view
controller, presented full screen over the window's root one and pinned to its
edges, the lower one to the top of the keyboard. UIKit then sizes and turns it
as in any app. These are public UIKit and WebKit calls, all on the main
thread, in one go (objc.py).

The view closes as siboot ends, whatever the reason, and the terminal comes
back; an update hands it to the next build (`hand_over`, launcher.py). When a
step fails nothing stays of it, and a-Shell's browser shows the page
(main.serve). Outside a-Shell there is no UIKit, and that's what happens."""

import ctypes
import threading
import time

from . import ashell, state
from .log import line as log
from .objc import ID, ObjC

BOOL, LONG, DOUBLE = ctypes.c_bool, ctypes.c_long, ctypes.c_double
FULL_SCREEN = 0                 # UIModalPresentationFullScreen
CROSS_DISSOLVE = 2              # UIModalTransitionStyleCrossDissolve
DARK = 2                        # UIUserInterfaceStyleDark: the status bar's text is light
LIGHT = 1                       # UIUserInterfaceStyleLight: dark text
UNSPECIFIED = 0                 # UIUserInterfaceStyleUnspecified: follow the system
IN_FRONT = 0                    # UISceneActivationStateForegroundActive
# The page ground in effect (state.page_colour: the saved theme, picked
# colours included), behind the page until it paints and under it.
LOOKS, APART = 20, .15          # how often, and how many s apart, it's looked whether the window is free


class Closing(OSError):
    """What's over a-Shell's window is on its way out: the last siboot's view, when it's typed again at once."""


class Own:
    """The view as it's shown: its controller and web view (each retained),
    and the a-Shell window it's in."""

    def __init__(self, controller, web, window):
        self.controller, self.web, self.window = controller, web, window


class Bridge:
    """siboot's own view, once it's shown (`own`). Whoever takes it from here
    first closes it or hands it over, and only once; what's asked of it runs
    on the main thread, where it's looked at again, so nothing touches a view
    that closed meanwhile."""

    def __init__(self, objc=None, own=None, page_url=""):
        self.o, self.own = objc, own
        self.lock = threading.Lock()
        self.page_url = page_url    # the page's address, for `reload_page`

    @classmethod
    def make(cls, handed=None):
        """`handed`: the view of the build before, after an update
        (`hand_over`)."""
        if ashell.is_ashell():
            try:
                objc = ObjC("UIKit", "WebKit")
                return cls(objc, Own(handed["controller"], handed["web"], handed["window"]) if handed else None,
                           handed.get("url", "") if handed else "")
            except (OSError, AttributeError) as e:
                log("page: no view of siboot V's own (%s)" % e)
        if handed:
            handed["close"]()
        return cls()

    def _take(self):
        with self.lock:
            own, self.own = self.own, None
        return own

    def shown(self):
        return self.own is not None

    def present(self, url, window):
        """The page over a-Shell's window `window` (`ashell.context`), or the
        only one, or the one in front; whether it's shown."""
        if self.o is None or self.own is not None:
            return False
        if window == ashell.EXTENSION or window.startswith(ashell.LONG_COMMAND):
            return False
        for left in reversed(range(LOOKS)):
            try:
                self.own = self.o.main(lambda: self._present(url, window), undo=lambda own: self._dismiss(own, False))
                break
            except Exception as e:
                if not (left and isinstance(e, Closing)):
                    log("page: not full screen (%s)" % e)
                    return False
            time.sleep(APART)
        self.page_url = url
        log("page: full screen")
        try:
            self.o.main(lambda: self._blank(url))
        except Exception as e:
            log("page: a-Shell's browser keeps it too (%s)" % e)
        return True

    def in_front(self):
        """Whether the view is what the user sees: its window's scene is in
        the front, and active."""
        def active(own):
            call = self.o.call
            window = call(ID, call(ID, own.controller, "view"), "window")
            scene = call(ID, window, "windowScene") if window else None
            return bool(scene) and call(LONG, scene, "activationState") == IN_FRONT
        return self._ask("couldn't tell what's in front", active) or False

    def load(self, url):
        self.page_url = url
        self._ask("couldn't load", lambda own: self._load_styled(own, url))

    def reload_page(self):
        """The page's address loaded again in siboot's own view: iOS may
        kill a backgrounded page's web process and leave it white, its
        own code gone with it, so only this side can bring it back.
        Whether it was asked. The address is loaded afresh rather than
        `reload`, whose page a killed process may no longer name. Who
        checks, and how soon after coming back in front, is web.py's."""
        if not self.page_url or self.own is None:
            return False
        url = self.page_url
        return self._ask("the page could not be loaded again",
                         lambda own: self._load_styled(own, url) or True) is True

    def reload(self, url):
        """The page again, at the #route it was at when the view still knows
        it. The address is loaded afresh, never WKWebView `reload`: a page
        whose process iOS killed may no longer answer to it (see
        `reload_page`), and this is the white page's way back."""
        def again(own):
            here = self._address(own.web)
            target = here if here.startswith(url) else url
            self.page_url = target
            self._load_styled(own, target)
        self._ask("couldn't load again", again)

    def restyle(self, scheme=None):
        """The view's interface style and ground colour for the saved theme
        and appearance: fixed light/dark overrides the system, following it
        leaves the override unspecified so the page's own
        prefers-color-scheme keeps tracking the system (an override would
        freeze it). `scheme`: what the page now shows, when it reports a
        system change; only the ground colour follows that."""
        self._ask("couldn't restyle", lambda own: self._restyle(own, scheme))

    def scheme(self):
        """The scheme the window itself sees, for a page following the
        system whose change event never came; None with no view of
        siboot's own (a-Shell's browser, Safari). Restyling first drops
        any fixed override just left, so the trait read after it is the
        system's own, and the ground colour lands with it."""
        return self._ask("couldn't read the scheme", lambda own: self._restyle(own))

    def _ask(self, failing, work):
        """What `work(own)` answers on the main thread; None when there's no
        view, or no answer."""
        def turn():
            own = self.own
            return work(own) if own is not None else None
        try:
            return self.o.main(turn) if self.own is not None else None
        except Exception as e:
            log("page: %s (%s)" % (failing, e))
            return None

    def stop(self):
        """Closes the view, the terminal back."""
        own = self._take()
        if own is not None:
            self._close(own)

    def hand_over(self):
        """The view for the next build of an update, as plain values, and
        `close`, for when there's none; forgotten here. None when siboot has
        no view of its own."""
        # The address it is at (#route and all) goes with it, read before
        # it's taken: the next build loads it at once instead of waiting
        # for the page to notice the new boot and reload itself.
        here = self._ask("couldn't read the page's address", lambda own: self._address(own.web))
        own = self._take()
        if own is None:
            return None
        return {"controller": own.controller, "web": own.web, "window": own.window,
                "url": here or self.page_url, "close": lambda: self._close(own)}

    def _close(self, own):
        try:
            self.o.main(lambda: self._dismiss(own, True), must=True)
            log("page: closed, the terminal is back")
        except Exception as e:
            log("page: couldn't close (%s)" % e)

    # ------------------------------------------------------------ on the main thread

    def _windows(self):
        """a-Shell's windows: (the scene, its delegate)."""
        o = self.o
        app = o.call(ID, o.cls("UIApplication"), "sharedApplication")
        scenes = o.items(o.call(ID, app, "connectedScenes"))
        return [(scene, o.call(ID, scene, "delegate")) for scene in scenes]

    def _name(self, scene):
        """A window's identifier, as `ashell.context` gives it."""
        o = self.o
        return o.text(o.call(ID, o.call(ID, scene, "session"), "persistentIdentifier"))

    def _present(self, url, window):
        o, call = self.o, self.o.call
        windows = self._windows()
        found = [w for w in windows if self._name(w[0]) == window] or (windows if len(windows) == 1 else [
            w for w in windows if call(LONG, w[0], "activationState") == IN_FRONT])
        if not found:
            raise OSError("no window")
        scene, delegate = found[0]
        top = call(ID, delegate, "window") if o.responds(delegate, "window") else None
        root = call(ID, top, "rootViewController") if top else None
        if not root:
            raise OSError("no root view controller")
        over = call(ID, root, "presentedViewController")
        if over:
            raise (Closing if call(BOOL, over, "isBeingDismissed") else OSError)("a-Shell shows something over its window")
        web = controller = None
        try:
            web, controller = o.new("WKWebView"), o.new("UIViewController")
            view = call(ID, controller, "view") if web and controller else None
            guide = call(ID, view, "keyboardLayoutGuide") if o.responds(view, "keyboardLayoutGuide") else None
            if not guide:
                raise OSError("no view")            # UIKit throws at a nil it's given, and a-Shell would end
            call(BOOL, top, "endEditing:", (BOOL, True))                # the terminal's keyboard
            style, page = self._look(top)
            colour = call(ID, o.cls("UIColor"), "colorWithRed:green:blue:alpha:",
                          *((DOUBLE, c / 255) for c in page), (DOUBLE, 1.0))
            call(None, view, "setBackgroundColor:", (ID, colour))       # until the page is drawn, and under it
            call(None, web, "setOpaque:", (BOOL, False))
            call(None, web, "setBackgroundColor:", (ID, call(ID, o.cls("UIColor"), "clearColor")))
            call(None, call(ID, web, "scrollView"), "setBounces:", (BOOL, False))
            call(None, web, "setAllowsBackForwardNavigationGestures:", (BOOL, True))    # as in a-Shell's browser
            call(None, web, "setTranslatesAutoresizingMaskIntoConstraints:", (BOOL, False))
            call(None, view, "addSubview:", (ID, web))
            if o.responds(guide, "setUsesBottomSafeArea:"):             # iOS 17: down to the screen's edge
                call(None, guide, "setUsesBottomSafeArea:", (BOOL, False))
            for edge, to, its in (("topAnchor", view, "topAnchor"), ("leadingAnchor", view, "leadingAnchor"),
                                  ("trailingAnchor", view, "trailingAnchor"), ("bottomAnchor", guide, "topAnchor")):
                pin = call(ID, call(ID, web, edge), "constraintEqualToAnchor:", (ID, call(ID, to, its)))
                call(None, pin, "setActive:", (BOOL, True))
            call(None, controller, "setModalPresentationStyle:", (LONG, FULL_SCREEN))
            call(None, controller, "setModalTransitionStyle:", (LONG, CROSS_DISSOLVE))
            call(None, controller, "setOverrideUserInterfaceStyle:", (LONG, style))
            self._load(web, url)
            own = Own(controller, web, self._name(scene))
            call(None, root, "presentViewController:animated:completion:", (ID, controller), (BOOL, True), (ID, None))
            return own
        except BaseException:
            for made in (web, controller):
                if made:
                    call(None, made, "release")
            raise

    def _system_scheme(self, obj):
        """The system's own scheme as `obj` (a window or view) sees it."""
        o, call = self.o, self.o.call
        trait = call(ID, obj, "traitCollection") if obj and o.responds(obj, "traitCollection") else None
        style = call(LONG, trait, "userInterfaceStyle") if trait and o.responds(trait, "userInterfaceStyle") else LIGHT
        return "dark" if style == DARK else "light"

    def _look(self, window=None, scheme=None):
        """(override style, page colour) for the saved theme and appearance.
        Following the system: no override, and the ground in the scheme the
        page reports or the window already sees."""
        saved = state.settings()
        appearance = saved["appearance"]
        if appearance in ("light", "dark"):
            return (LIGHT if appearance == "light" else DARK), state.page_colour(saved, appearance)
        shown = scheme if scheme in ("light", "dark") else self._system_scheme(window)
        return UNSPECIFIED, state.page_colour(saved, shown)

    def _restyle(self, own, scheme=None):
        o, call = self.o, self.o.call
        saved = state.settings()
        appearance = saved["appearance"]
        style = LIGHT if appearance == "light" else DARK if appearance == "dark" else UNSPECIFIED
        # The override first: leaving a fixed scheme for the system's, the
        # trait only tells the system's own once the override is gone.
        call(None, own.controller, "setOverrideUserInterfaceStyle:", (LONG, style))
        view = call(ID, own.controller, "view")
        window = call(ID, view, "window") if view and o.responds(view, "window") else None
        shown = appearance if appearance in ("light", "dark") else \
            scheme if scheme in ("light", "dark") else self._system_scheme(window or view)
        page = state.page_colour(saved, shown)
        colour = call(ID, o.cls("UIColor"), "colorWithRed:green:blue:alpha:",
                      *((DOUBLE, c / 255) for c in page), (DOUBLE, 1.0))
        call(None, view, "setBackgroundColor:", (ID, colour))
        return shown

    def _dismiss(self, own, terminal):
        """`terminal`: a-Shell's own "hideWebView" first, which gives its
        terminal the keyboard and forgets its browser was used
        (ContentView.swift)."""
        o, call = self.o, self.o.call
        if terminal:
            center = call(ID, o.cls("NSNotificationCenter"), "defaultCenter")
            call(None, center, "postNotificationName:object:", (ID, o.string("hideWebView")), (ID, None))
        call(None, own.controller, "dismissViewControllerAnimated:completion:", (BOOL, True), (ID, None))
        call(None, own.web, "release")
        call(None, own.controller, "release")

    def _load_styled(self, own, url):
        """The ground colour brought up to the saved theme first, then the
        page loaded: a reload after picked colours changed (or a system
        scheme change while the page was gone) must not leave the old
        colour under a page whose top half WebKit hasn't repainted yet."""
        self._restyle(own)
        self._load(own.web, url)

    def _load(self, web, url):
        o = self.o
        address = o.call(ID, o.cls("NSURL"), "URLWithString:", (ID, o.string(url)))
        if not address:
            raise OSError("not an address")
        request = o.call(ID, o.cls("NSURLRequest"), "requestWithURL:", (ID, address))
        o.call(ID, web, "loadRequest:", (ID, request))

    def _address(self, web):
        url = self.o.call(ID, web, "URL")
        return self.o.text(self.o.call(ID, url, "absoluteString")) if url else ""

    def _blank(self, url):
        """a-Shell's browsers that show the page too (an earlier siboot's, or
        one a-Shell restored) let go of it: it would go on asking, unseen."""
        o = self.o
        for _, delegate in self._windows():
            web = o.ivar(delegate, "webView") if delegate else None
            if web and o.call(BOOL, web, "isKindOfClass:", (ID, o.cls("WKWebView"))) and \
                    self._address(web).startswith(url):
                o.call(ID, web, "loadHTMLString:baseURL:", (ID, o.string("")), (ID, None))


"""A test native notification, to learn whether a-Shell's process may post
one at all (Ann, 2026-12-31; the button is temporary and meant to be deleted
once this is known).

a-Shell gives scripts no notification API, but siboot's Python runs in its
process and already reaches native frameworks through ctypes (objc.py,
photos.py). UNUserNotificationCenter is one more: request authorization,
then queue one notification at once and one 15 s later, so the first can be
found in Notification Center (the app is in front, so no banner) and the
second seen as a banner by locking the phone or switching apps.

Its three calls answer through completion blocks, and objc.py builds no
blocks. A block is only a struct the runtime copies: isa, flags, an invoke
function and a descriptor saying how big it is. That standard layout is
built here directly -- no Objective-C class is created (a dynamic class is
what wedged a-Shell on relaunch once, bridge.py). The Python callback and
the struct are kept for the process's life: the system copies the block,
but the invoke trampoline must not be collected under it, and a test button
tapped a few times leaks a few hundred bytes.

The notification carries a-Shell's name and icon, not siboot V's, and
tapping it only brings a-Shell forward: there is no delegate to route it.
"""

import ctypes
import threading

from . import ashell, language, state
from .log import line as log
from .objc import ID, ObjC

ALERT, SOUND, BADGE = 4, 2, 1           # UNAuthorizationOptions
ASK_WAIT = 90                           # s for the permission question, as photos.py
ADD_WAIT = 10                           # s for a queued notification to be taken
NOW, LATER = "siboot-v-test-now", "siboot-v-test-later"
LATER_AFTER = 15.0

_kept = []                              # block structs and their callbacks, never let go
_lock = threading.Lock()


class _Descriptor(ctypes.Structure):
    _fields_ = [("reserved", ctypes.c_ulong), ("size", ctypes.c_ulong)]


class _Block(ctypes.Structure):
    _fields_ = [("isa", ID), ("flags", ctypes.c_int), ("reserved", ctypes.c_int),
                ("invoke", ID), ("descriptor", ID)]


def _block(signature, work):
    """A completion block calling `work(*args)`: `signature` is the
    CFUNCTYPE of (block, *args)."""
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    isa = ctypes.addressof(ctypes.c_void_p.in_dll(lib, "_NSConcreteStackBlock"))
    callback = signature(lambda _block, *args: _guard(work, args))
    descriptor = _Descriptor(0, ctypes.sizeof(_Block))
    block = _Block(isa, 0, 0, ctypes.cast(callback, ID).value, ctypes.addressof(descriptor))
    _kept.append((block, descriptor, callback))
    return ctypes.addressof(block)


def _guard(work, args):
    try:
        work(*args)
    except Exception as e:              # never raise into the system queue that called us
        log("notify: the answer couldn't be read (%s)" % e)


def _error(o, error):
    if not error:
        return ""
    text = o.text(o.call(ID, error, "localizedDescription"))
    return text or "error %d" % o.call(ctypes.c_long, error, "code")


def _ask(o, center):
    """(granted, error text); granted None when the question went unanswered."""
    answer = {}
    done = threading.Event()

    def answered(granted, error):
        answer["granted"], answer["error"] = bool(granted), _error(o, error)
        done.set()

    block = _block(ctypes.CFUNCTYPE(None, ID, ctypes.c_bool, ID), answered)
    o.main(lambda: o.call(None, center, "requestAuthorizationWithOptions:completionHandler:",
                          (ctypes.c_ulong, ALERT | SOUND | BADGE), (ID, block)))
    if not done.wait(ASK_WAIT):
        return None, ""
    return answer["granted"], answer["error"]


def _queue(o, center, identifier, body, after):
    """One test notification queued; "" or the error text."""
    pool = o.pool()
    try:
        content = o.new("UNMutableNotificationContent")   # +1, released below
        say = lambda text: language.translate(text, state.spoken_language())
        o.call(None, content, "setTitle:", (ID, o.string(say("siboot V test notification"))))
        o.call(None, content, "setBody:", (ID, o.string(say(body))))
        o.call(None, content, "setSound:",
               (ID, o.call(ID, o.cls("UNNotificationSound"), "defaultSound")))
        trigger = None
        if after:
            trigger = o.call(ID, o.cls("UNTimeIntervalNotificationTrigger"),
                             "triggerWithTimeInterval:repeats:",
                             (ctypes.c_double, after), (ctypes.c_bool, False))
            o.call(None, trigger, "retain")
        request = o.call(ID, o.cls("UNNotificationRequest"),
                         "requestWithIdentifier:content:trigger:",
                         (ID, o.string(identifier)), (ID, content), (ID, trigger))
        o.call(None, request, "retain")
    finally:
        o.drain(pool)
    answer = {}
    done = threading.Event()

    def answered(error):
        answer["error"] = _error(o, error)
        done.set()

    block = _block(ctypes.CFUNCTYPE(None, ID, ID), answered)
    try:
        o.main(lambda: o.call(None, center, "addNotificationRequest:withCompletionHandler:",
                              (ID, request), (ID, block)))
        if not done.wait(ADD_WAIT):
            return "the notification center didn't answer"
        return answer["error"]
    finally:
        for obj in (request, trigger, content):
            if obj:
                o.call(None, obj, "release")


def _clear(o, center):
    """Last test's two, pending and delivered, so taps don't pile up."""
    pool = o.pool()
    try:
        names = o.new("NSMutableArray")
        for identifier in (NOW, LATER):
            o.call(None, names, "addObject:", (ID, o.string(identifier)))
        # names is +1 from new, released below
    finally:
        o.drain(pool)
    try:
        o.main(lambda: (o.call(None, center, "removePendingNotificationRequestsWithIdentifiers:",
                               (ID, names)),
                        o.call(None, center, "removeDeliveredNotificationsWithIdentifiers:",
                               (ID, names))))
    finally:
        o.call(None, names, "release")


def test():
    """The test button: (ok, message for the page's toast)."""
    if not ashell.is_ashell():
        return False, "Native notifications need a-Shell."
    if not _lock.acquire(blocking=False):
        return False, "siboot V is busy."
    try:
        o = ObjC("UserNotifications")
        center = o.call(ID, o.cls("UNUserNotificationCenter"), "currentNotificationCenter")
        if not center:
            return False, "Native notification failed: no notification center."
        o.call(None, center, "retain")
        try:
            granted, error = _ask(o, center)
            if granted is None:
                log("notify: the permission question went unanswered")
                return False, "The notification permission question went unanswered."
            if error:
                log("notify: asking failed (%s)" % error)
                return False, "Native notification failed: %s" % error
            if not granted:
                log("notify: not authorized")
                return False, ("Notifications are off for %s. Turn them on in Settings."
                               % ashell.app_name())
            _clear(o, center)
            for identifier, body, after in (
                    (NOW, "Native notifications work. This one was sent at once; "
                          "tap to see where it lands.", 0),
                    (LATER, "Native notifications work. This one was sent 15 seconds later; "
                            "tap to see where it lands.", LATER_AFTER)):
                error = _queue(o, center, identifier, body, after)
                if error:
                    log("notify: queueing %s failed (%s)" % (identifier, error))
                    return False, "Native notification failed: %s" % error
            log("notify: test notifications queued")
            return True, ("Authorized. One is in Notification Center now, one comes in "
                          "15 seconds: lock the phone or switch apps to see it.")
        finally:
            o.call(None, center, "release")
    except Exception as e:
        log("notify: the test failed (%s)" % e)
        return False, "Native notification failed: %s" % e
    finally:
        _lock.release()

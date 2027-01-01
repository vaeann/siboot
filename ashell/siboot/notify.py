"""Refresh reminders: native notifications queued ahead of apps expiring
(Ann, 2026-12-31; the test button proved a-Shell's process may post them).

a-Shell gives scripts no notification API, but siboot's Python runs in its
process and already reaches native frameworks through ctypes (objc.py,
photos.py). UNUserNotificationCenter is one more: ask once, then queue
reminders the system itself delivers on the Lock Screen days later, with
siboot long gone. The notification carries a-Shell's name and icon, not
siboot V's, and tapping it only brings a-Shell forward: there is no
delegate to route it, so the words say to open siboot V.

Its calls answer through completion blocks, and objc.py builds no blocks.
A block is only a struct the runtime copies: isa, flags, an invoke
function and a descriptor saying how big it is. That standard layout is
built here directly -- no Objective-C class is created (a dynamic class
is what wedged a-Shell on relaunch once, bridge.py), and no host class is
touched. The Python callback and the struct are kept for the process's
life: the system copies the block, but the invoke trampoline must not be
collected under it.

What is queued is remembered in notify-scheduled.json, so a replan can
take back the old ones, pending and delivered, instead of piling up.
"""

import ctypes
import json
import threading
import time
import unicodedata

from . import ashell, language, state
from .log import line as log
from .objc import ID, ObjC

ALERT, SOUND, BADGE = 4, 2, 1           # UNAuthorizationOptions
ASK_WAIT = 90                           # s for the permission question, as photos.py
ADD_WAIT = 10                           # s for a queued notification to be taken
TEST_ID = "siboot-v-test"
OLD_TEST_IDS = ("siboot-v-test-now", "siboot-v-test-later")
LEADS = (24, 12, 6, 1)                  # hours before expiry, Ann's picks
BATCH_WITHIN = 12 * 3600                # expiries this close remind together
MAX_BATCHES = 4

_kept = []                              # block structs and their callbacks, never let go
_lock = threading.Lock()


# ------------------------------------------------------------ the plan

def _night(at, expires):
    """A 24/12-hour reminder planned for 23:00-08:00 moves to 08:00, so it
    doesn't wake anyone; if that leaves under 3 hours to expiry it moves
    to the evening before at 23:00 instead. Never past the expiry."""
    local = time.localtime(at)
    if 8 <= local.tm_hour < 23:
        return at
    morning = time.mktime((local.tm_year, local.tm_mon, local.tm_mday, 8, 0, 0,
                           0, 0, -1))
    if local.tm_hour >= 23:
        morning += 86400
    if expires - morning >= 3 * 3600:
        return int(morning)
    evening = morning - 9 * 3600        # the 23:00 before that morning
    return int(evening)


def _width(text):
    """Half-width units: a Chinese character counts two."""
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def _short(name, limit):
    name = " ".join(str(name or "").split()) or "App"
    if _width(name) <= limit:
        return name
    out = ""
    for c in name:
        if _width(out + c) > limit - 1:
            break
        out += c
    return out.rstrip() + "…"


def _shown(names):
    """The names a reminder writes: two at most, and together no wider
    than about 30 half-width units, so "open siboot V to refresh" still
    shows in the two lines a banner gives it unlocked (the Lock Screen
    gives four). Too wide: one name fewer, and the words say "and N apps
    in all" instead; a single long name is shortened to fit."""
    shown = [_short(n, 24 if len(names) == 1 else 14) for n in names[:2]]
    while len(shown) > 1 and _width("、".join(shown)) > 30:
        shown.pop()
    if shown and _width(shown[0]) > 30:
        shown[0] = _short(shown[0], 30)
    return shown


def plan(entries, leads, now=None, first_enable=False, keep=()):
    """The reminders to queue: [{id, at, count, names, lead, expires}].

    `entries` is (expiry, name) for every refreshable app. Apps expiring
    within 12 hours of the batch's first remind together, one notification
    per picked lead time, at most four batches ahead. A lead time already
    past is skipped, never made up -- except the first time the switch
    goes on with expiry inside a day (but over 2 hours away), when one
    reminder 30 minutes out says the switch works. `keep` is the last
    plan: a catch-up still ahead of its batch stays. Names are capped at
    two and shortened, so a banner doesn't cut the words off.
    """
    now = int(time.time()) if now is None else int(now)
    leads = [h for h in LEADS if h in (leads or [])] or [24, 6]
    batches = []
    pairs = sorted((e, n) for e, n in ((x if isinstance(x, (tuple, list)) else (x, ""))
                                        for x in entries) if e and e > now)
    for expires, name in pairs:
        if batches and expires - batches[-1][0] <= BATCH_WITHIN:
            batches[-1][1].append(name)
        elif len(batches) < MAX_BATCHES:
            batches.append([expires, [name]])
    items = []
    for expires, names in batches:
        shown = _shown(names)
        planned = []
        for lead in leads:
            at = expires - lead * 3600
            if lead >= 12:
                at = _night(at, expires)
            if at <= now or at >= expires:
                continue
            planned.append({"id": "siboot-v-expiry-%d-%dh" % (expires, lead),
                            "at": int(at), "count": len(names), "names": shown,
                            "lead": lead, "expires": int(expires),
                            # What the words say: the hours actually left
                            # when it rings, which a night move changes.
                            "hours": max(1, int((expires - at + 1800) // 3600))})
        # One batch's reminders, in ringing order, each saying fewer
        # hours than the one before: a night move can land two on the
        # same morning, or make the 12-hour one ring after the 6-hour
        # one saying the same -- the later duplicate is dropped, never
        # queued twice. The id of the one kept is the lead it came
        # from, as before, so a replan takes the old plan back by the
        # same names (sync).
        planned.sort(key=lambda i: (i["at"], i["lead"]))
        for item in planned:
            if items and items[-1]["expires"] == expires \
                    and item["hours"] >= items[-1]["hours"]:
                continue
            items.append(item)
    catch = next((dict(i) for i in keep if i.get("lead") == 0
                  and i.get("at", 0) > now
                  and any(i.get("expires") == e and e - now > 2 * 3600
                          for e, _ in batches)), None)
    if catch is not None:
        # Kept for its time, not its words: an app deleted since it was
        # queued must not stay in the names or the count.
        names = next(names for e, names in batches if e == catch["expires"])
        catch["count"], catch["names"] = len(names), _shown(names)
    if catch is None and first_enable and batches:
        expires, names = batches[0]
        if 2 * 3600 < expires - now <= 24 * 3600:
            catch = {"id": "siboot-v-expiry-%d-catchup" % expires,
                     "at": now + 1800, "count": len(names),
                     "names": _shown(names),
                     "lead": 0, "expires": int(expires)}
    if catch is not None and not any(i["expires"] == catch["expires"]
                                     and i["at"] == catch["at"] for i in items):
        items.append(catch)
    return sorted(items, key=lambda i: i["at"])


# The words by form (one app, the names, the names and the count): the
# hours are the ones actually left when it rings (plan's `hours`), so
# one template per form, not one per lead time a night move can falsify.
WORDS = {
    "hours": ("%@ expires in %@ hours. Open siboot V to refresh it.",
              "%@ expire in %@ hours. Open siboot V to refresh them.",
              "%@ and %@ apps in all expire in %@ hours. Open siboot V to refresh them."),
    1: ("%@ expires in 1 hour. Open siboot V to refresh it.",
        "%@ expire in 1 hour. Open siboot V to refresh them.",
        "%@ and %@ apps in all expire in 1 hour. Open siboot V to refresh them."),
    0: ("%@ expires soon. Open siboot V to refresh it.",
        "%@ expire soon. Open siboot V to refresh them.",
        "%@ and %@ apps in all expire soon. Open siboot V to refresh them."),
}


def body(item):
    """One reminder's words, in the page's language. Short on purpose
    (Ann): the apps by name -- two at most, then the count -- when,
    open siboot V and refresh."""
    lang = state.spoken_language()
    names = item.get("names") or []
    joined = ("、" if lang in ("zh-Hans", "ja") else ", ").join(names)
    form = 0 if item["count"] == 1 else 1 if len(names) >= item["count"] else 2
    hours = item.get("hours") or item.get("lead") or 0
    key = 0 if not item.get("lead") else 1 if hours == 1 else "hours"
    words = language.translate(WORDS[key][form], lang)
    values = [joined] + ([str(item["count"])] if form == 2 else []) \
        + ([str(hours)] if key == "hours" else [])
    parts = words.split("%@")
    return "".join(part + (values[i] if i < len(values) else "")
                   for i, part in enumerate(parts))


def scheduled():
    """The last plan queued, as saved; [] when there is none."""
    try:
        with open(state.path("notify-scheduled.json"), "rb") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return []
    if not isinstance(raw, list):
        return []
    return [i for i in raw if isinstance(i, dict) and isinstance(i.get("id"), str)
            and isinstance(i.get("at"), int)]


def _save_scheduled(items):
    try:
        state.write_private(state.path("notify-scheduled.json"), json.dumps(items))
    except OSError as e:
        log("notify: the queued list couldn't be saved (%s)" % e)


# ------------------------------------------------------------ the center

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


def _center(o):
    center = o.call(ID, o.cls("UNUserNotificationCenter"), "currentNotificationCenter")
    if center:
        o.call(None, center, "retain")
    return center


def _permission(o, center):
    """'allowed', 'denied' or 'not_asked', without asking."""
    answer = {}
    done = threading.Event()

    def answered(settings):
        # UNAuthorizationStatus: 0 not asked, 1 denied, 2 allowed,
        # 3 provisional, 4 ephemeral -- the last three all deliver.
        status = o.call(ctypes.c_long, settings, "authorizationStatus") if settings else 0
        answer["status"] = "denied" if status == 1 else "allowed" if status >= 2 else "not_asked"
        done.set()

    block = _block(ctypes.CFUNCTYPE(None, ID, ID), answered)
    o.main(lambda: o.call(None, center, "getNotificationSettingsWithCompletionHandler:",
                          (ID, block)))
    return answer.get("status", "unavailable") if done.wait(ADD_WAIT) else "unavailable"


def _ask(o, center):
    """Asks, once: 'allowed', 'denied', or 'unavailable' unanswered."""
    answer = {}
    done = threading.Event()

    def answered(granted, error):
        answer["granted"], answer["error"] = bool(granted), _error(o, error)
        done.set()

    block = _block(ctypes.CFUNCTYPE(None, ID, ctypes.c_bool, ID), answered)
    o.main(lambda: o.call(None, center, "requestAuthorizationWithOptions:completionHandler:",
                          (ctypes.c_ulong, ALERT | SOUND | BADGE), (ID, block)))
    if not done.wait(ASK_WAIT):
        log("notify: the permission question went unanswered")
        return "unavailable"
    if answer.get("error"):
        log("notify: asking failed (%s)" % answer["error"])
        return "unavailable"
    return "allowed" if answer.get("granted") else "denied"


def _queue(o, center, identifier, title, text, after):
    """One notification queued; "" or the error text."""
    pool = o.pool()
    request = trigger = content = None
    try:
        content = o.new("UNMutableNotificationContent")   # +1, released below
        o.call(None, content, "setTitle:", (ID, o.string(title)))
        o.call(None, content, "setBody:", (ID, o.string(text)))
        o.call(None, content, "setSound:",
               (ID, o.call(ID, o.cls("UNNotificationSound"), "defaultSound")))
        if after:
            trigger = o.call(ID, o.cls("UNTimeIntervalNotificationTrigger"),
                             "triggerWithTimeInterval:repeats:",
                             (ctypes.c_double, float(after)), (ctypes.c_bool, False))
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


def _clear(o, center, identifiers):
    """These notifications, pending and delivered, so nothing piles up."""
    if not identifiers:
        return
    pool = o.pool()
    try:
        names = o.new("NSMutableArray")
        for identifier in identifiers:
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


def _with_center(work):
    """`work(o, center)` in a-Shell, or None where there is no center."""
    if not ashell.is_ashell():
        return None
    o = ObjC("UserNotifications")
    center = _center(o)
    if not center:
        log("notify: no notification center")
        return None
    try:
        return work(o, center)
    finally:
        o.call(None, center, "release")


# ------------------------------------------------------------ what app.py calls

def permission():
    """'allowed', 'denied', 'not_asked' or 'unavailable'. Never asks."""
    with _lock:
        try:
            return _with_center(_permission) or "unavailable"
        except Exception as e:
            log("notify: reading permission failed (%s)" % e)
            return "unavailable"


def request():
    """Asks for permission (the switch going on, the test button)."""
    with _lock:
        try:
            return _with_center(_ask) or "unavailable"
        except Exception as e:
            log("notify: asking failed (%s)" % e)
            return "unavailable"


def sync(items):
    """The queued reminders become `items`: the old plan is taken back
    first. Returns the items actually queued."""
    with _lock:
        old = [i["id"] for i in scheduled()] + [TEST_ID] + list(OLD_TEST_IDS)
        queued = []

        def work(o, center):
            _clear(o, center, old)
            say = lambda text: language.translate(text, state.spoken_language())
            now = time.time()
            for item in items:
                error = _queue(o, center, item["id"], say("Apps expiring soon"),
                               body(item), max(1.0, item["at"] - now))
                if error:
                    log("notify: queueing %s failed (%s)" % (item["id"], error))
                else:
                    queued.append(item)
            return queued

        try:
            done = _with_center(work)
        except Exception as e:
            log("notify: queueing failed (%s)" % e)
            done = None
        if done is None:
            return []
        _save_scheduled(done)
        log("notify: %d reminder(s) queued" % len(done))
        return done


def test():
    """The test button: (ok, message for the page's toast). One
    notification 15 seconds out, worded exactly as a real reminder with
    the soonest batch's names (Ann: no "test" in it), so locking the
    phone shows what a reminder will look like."""
    status = permission()
    if status == "not_asked":
        status = request()
    if status == "denied":
        return False, ("Notifications are off for %s. Turn them on in Settings."
                       % ashell.app_name())
    if status != "allowed":
        return False, "Native notifications need a-Shell."
    from . import install
    now = int(time.time())
    entries = sorted((e.expires, e.name) for e in install.installed()
                     if e.expires and e.expires > now)
    if entries:
        batch = [name for expires, name in entries
                 if expires - entries[0][0] <= BATCH_WITHIN]
        item = {"names": _shown(batch),
                "count": len(batch), "lead": 24}
    else:
        item = {"names": ["LiveContainer"], "count": 1, "lead": 24}
    with _lock:
        def work(o, center):
            _clear(o, center, [TEST_ID] + list(OLD_TEST_IDS))
            say = lambda text: language.translate(text, state.spoken_language())
            return _queue(o, center, TEST_ID, say("Apps expiring soon"),
                          body(item), 15.0)
        try:
            error = _with_center(work)
        except Exception as e:
            log("notify: the test failed (%s)" % e)
            error = str(e)
    if error:
        log("notify: queueing the test failed (%s)" % error)
        return False, "Native notification failed: %s" % error
    log("notify: test notification queued")
    return True, "Test notification sent. It arrives in 15 seconds: lock the phone to see it."

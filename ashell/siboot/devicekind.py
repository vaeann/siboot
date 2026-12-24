"""Which Apple device siboot is running on, for words shown to the user.

The model identifier decides it (`iPhone14,3`, `iPad13,1`): first the host
itself (`os.uname().machine` in a-Shell), then a pairing record's model or a
connected device's ProductType when the host does not say. Until one of those
is known the word is the neutral 设备, never a guessed iPhone.
"""

import os
import threading

IPHONE, IPAD, UNKNOWN = "iPhone", "iPad", "设备"

_lock = threading.Lock()
_current = None


def kind_of_model(model):
    """IPHONE/IPAD for a model identifier, else None."""
    text = str(model or "")
    if text.startswith(IPHONE):
        return IPHONE
    if text.startswith(IPAD):
        return IPAD
    return None


def host_kind():
    """The host's kind from its model identifier, or None when a-Shell does
    not report one (tests, a computer, an unrecognised machine string).
    `$SIBOOT_MODEL` stands in for it in tests, as `$SIBOOT_IOS` does for iOS."""
    model = os.environ.get("SIBOOT_MODEL")
    if model:
        return kind_of_model(model)
    try:
        u = os.uname()
    except (OSError, AttributeError):
        return None
    if getattr(u, "sysname", "") != "Darwin":
        return None
    return kind_of_model(getattr(u, "machine", ""))


def remember(model=None, kind=None):
    """Note a known kind (from a model identifier when given). A kind already
    known is kept: the host siboot runs on does not change, and an imported
    pairing file for another device must not rename this one. Returns the
    current kind."""
    found = kind if kind in (IPHONE, IPAD) else kind_of_model(model)
    global _current
    with _lock:
        if _current is None:
            _current = found or host_kind()
        return _current or UNKNOWN


def reset():
    """Forget a remembered kind (tests; forgetting a pairing keeps the host)."""
    global _current
    with _lock:
        _current = None


def current():
    """IPHONE, IPAD, or UNKNOWN when no model has said yet."""
    return remember()


def word():
    """The device's name for a sentence: iPhone, iPad, or 设备."""
    return current()


def this():
    """这台 iPhone / 这台 iPad / 这台设备, spaced as Chinese writes it."""
    kind = current()
    return "这台设备" if kind == UNKNOWN else "这台 " + kind


def this_spaced():
    """this() with the space Chinese leaves after an English word, for a
    Chinese word following it: 这台 iPhone 支持… / 这台设备支持…"""
    kind = current()
    return "这台设备" if kind == UNKNOWN else "这台 " + kind + " "


def mine():
    """我的 iPhone / 我的 iPad / 我的设备: the Files app location's name."""
    kind = current()
    return "我的设备" if kind == UNKNOWN else "我的 " + kind

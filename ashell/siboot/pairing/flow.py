"""One pairing run in a-Shell: announce siboot as a pairable host through
the ways a-Shell has (announcer.py; BariStore's docs/pairing.md) and wait for
Settings to connect. The code is made when the iPhone asks for it (after
"Pair with siboot" and the passcode), as Open Minis and rootshell did, and
shown in the page's Picture in Picture over Settings: a-Shell posts no
notifications, and the Picture in Picture is also what keeps a-Shell running
behind Settings. Up to five tries, each with a new code."""

import os
import threading
import time

from .. import ashell, state
from ..log import line as log
from . import announcer, identity, imported, ways

DISPLAY_NAME = "siboot V"
# Wrong codes in a row that end it: a mistyped digit, or the device's
# passcode typed for the code, shouldn't.
TRIES = 5
WAIT_FOR_DEVICE = 10 * 60
# The first sends happen with a-Shell in front (the tap on Pair), where iOS
# asks for Local Network access; nothing sent by then means it was refused.
LOCAL_NETWORK_WAIT = 20
CANCELLED = "配对已取消。"
LOCAL_NETWORK = "%s 无权使用本地网络：请在「设置 › 隐私与安全性 › 本地网络」中开启。" % \
    ashell.app_name()


# iOS 27 is the first to list a pairable host (Pair with siboot) in Settings;
# below it a pairing file made on a computer is imported (imported.py).
SELF_PAIRING_IOS = (27, 0)
# From iOS 26.4 on lockdownd hangs up on the loopback (device/lockdown.py).
LOCKDOWN_CLOSED_IOS = (26, 4)
REMOTE, LOCKDOWN = "RemotePairing", "lockdown"


def record_path():
    return state.path("pairing.plist")


def load_record():
    """The pairing siboot connects with: its own (pairing.plist, from pairing
    this iPhone with itself), else a pairing file imported from Files
    (imported.py). None without either."""
    try:
        with open(record_path(), "rb") as f:
            own = identity.PairingRecord.from_bytes(f.read())
    except OSError:
        own = None
    return own if own is not None else imported.load_record()


def can_self_pair():
    """Whether Settings lists Pair with siboot on this iPhone: iOS 27 and
    later. When iOS can't be told, yes, as before there was an import."""
    v = ashell.ios_version()
    return v is None or v >= SELF_PAIRING_IOS


def lockdown_works():
    """Whether lockdownd still takes a connection through the loopback: below
    iOS 26.4 (SideInstaller's lockdownWorksOverLoopback). No when iOS can't
    be told."""
    v = ashell.ios_version()
    return v is not None and v < LOCKDOWN_CLOSED_IOS


def opens_directly(record):
    """Whether siboot V connects with no VPN, on Wi-Fi or Personal Hotspot
    (session.direct_endpoints): with a lockdown record in the pairing file,
    which a computer makes. A device that paired with itself has none. With
    no pairing yet: below iOS 27, where a file is imported, so that nothing
    is asked for before it's known."""
    if record is None:
        return not can_self_pair()
    return record.lockdown is not None


def backup_opens(record):
    """Whether the loopback opens a tunnel with `record` on this iOS: with
    RemotePairing keys, or while lockdownd still takes it (`lockdown_works`)."""
    return record.host is not None or lockdown_works()


def routes(record):
    """The ways `record` opens a tunnel through the loopback, the likeliest
    first: RemotePairing with its RemotePairing keys, lockdown with a lockdown
    record (an imported file); with both, lockdown first below iOS 26.4, where
    lockdownd still takes the loopback (SideInstaller's
    DeviceConnection.connect). With no VPN, lockdown is the one way
    (`opens_directly`)."""
    out = [REMOTE] if record.host is not None else []
    if record.lockdown is not None:
        out.insert(0 if lockdown_works() else len(out), LOCKDOWN)
    return out


def import_file(data, name):
    """Makes a pairing file from Files the pairing siboot connects with, in
    place of the one before (its own too); its imported.Kind. Raises
    ValueError when it isn't a pairing file."""
    k = imported.save(data, name)
    try:
        os.remove(record_path())
    except OSError:
        pass
    return k


def forget():
    """No pairing left: siboot's own and an imported file."""
    for f in (record_path(), state.path("device-port")):
        try:
            os.remove(f)
        except OSError:
            pass
    imported.clear()


class Failed(Exception):
    pass


def run(on_event, cancelled=None):
    """Pairs; the PairingRecord. `on_event(kind, value)`: ("waiting", None),
    ("code", (code, attempt)), ("wrong", tries_left), ("paired", name),
    ("suspended", seconds): iOS stopped a-Shell that long (no Picture in
    Picture played), announced again since. `cancelled` (an Event): the
    page's Cancel, within a second."""
    done = threading.Event()
    seen = {"wrong": 0}

    def on_state(st, text):
        if st == "announcing":
            on_event("waiting", None)
        elif st == "code":
            on_event("code", (text, ann.tries))
        elif st == "wrong":
            seen["wrong"] += 1
            on_event("wrong", TRIES - seen["wrong"])
            if seen["wrong"] >= TRIES:
                done.set()
        elif st in ("paired", "failed", "stopped"):
            done.set()

    ann = announcer.Announcer(state.home(), DISPLAY_NAME, ways.DEFAULT, on_state=on_state,
                              on_log=lambda line: log("pair: %s" % line),
                              on_suspend=lambda seconds: on_event("suspended", int(seconds)))
    if not ann.start():
        raise Failed(_why(ann.error))
    try:
        started = time.monotonic()
        while not done.wait(1):
            if cancelled is not None and cancelled.is_set():
                raise Failed(CANCELLED)
            waited = time.monotonic() - started
            if waited > LOCAL_NETWORK_WAIT and ann.state == "announcing" and not ann.sent_once:
                log("pair: nothing could be sent (%s): no Local Network access" % "; ".join(
                    w.last_error for w in ann.ways if w.last_error))
                raise Failed(LOCAL_NETWORK)
            if waited > WAIT_FOR_DEVICE and ann.state == "announcing":
                raise Failed("「设置」在 10 分钟内未连接")
        if ann.state == "paired" and ann.record:
            state.write_private(record_path(), ann.record.to_xml())
            # Pairing with itself replaces a file imported before.
            imported.clear()
            on_event("paired", ann.record.peer.name)
            return ann.record
        if seen["wrong"] >= TRIES:
            raise Failed("在「设置」里输入的不是 siboot V 显示的配对码，已经连错 %d 次。"
                         "它不是设备的解锁密码：siboot V 每次都会显示一个新的 6 位配对码。" % TRIES)
        raise Failed(_why(ann.error) if ann.error else "配对已停止")
    finally:
        ann.stop()


def _why(error):
    if "Wi-Fi" in error:
        return "配对需要 Wi-Fi：请加入 Wi-Fi 后重试。"
    return error

"""One pairing run in a-Shell: announce siboot as a pairable host through
the ways a-Shell has (announcer.py; BariStore's docs/pairing.md) and wait for
Settings to connect. The code is made when the iPhone asks for it (after
"Pair with siboot V" and the passcode), as Open Minis and rootshell did, and
shown in the page's Picture in Picture over Settings: a-Shell posts no
notifications, and the Picture in Picture is also what keeps a-Shell running
behind Settings. Up to five tries, each with a new code."""

import os
import socket
import threading
import time

from .. import ashell, state
from ..log import line as log
from . import announcer, identity, imported, mdns, netinfo, verify, ways

DISPLAY_NAME = "siboot V"
# What someone else's Settings lists for Side by Side, apart from this
# iPhone's own: the subnet's broadcast reaches both.
THEIR_NAME = "siboot V (Side by Side)"
# Wrong codes in a row that end it: a mistyped digit, or the iPhone's passcode
# typed for the code, shouldn't (SideInstaller's MAX_WRONG_CODES).
TRIES = 5
WAIT_FOR_DEVICE = 10 * 60
# The first sends happen with a-Shell in front (the tap on Pair), where iOS
# asks for Local Network access; nothing sent by then means it was refused.
LOCAL_NETWORK_WAIT = 20
CANCELLED = "Pairing cancelled."
LOCAL_NETWORK = "%s may not use the local network: turn it on in Settings › Privacy & Security › Local Network." % \
    ashell.app_name()


# iOS 27 is the first to list a pairable host (Pair with siboot V) in Settings;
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


def ask_local_network():
    """One mDNS question to this iPhone's own Wi-Fi address, which makes iOS
    ask for Local Network access while a-Shell is in front (BariStore's way):
    at startup before the first pairing (main.local_network_first) and again
    when Pair is tapped (app.pair_now), for a pairing after one already
    exists, when the startup ask is skipped. True when it went out, False
    when iOS refused it (already refused once: iOS never asks again, and
    Settings is the only way), None with no Wi-Fi address to ask through."""
    info = netinfo.discover()
    question = mdns.header(0, flags=0, questions=1) + mdns.name("_remotepairing._tcp.local") + b"\x00\x0c\x00\x01"
    wifi = (info.get("wifi") or {}).get("addr")
    if wifi:
        family, dest = socket.AF_INET, (wifi, mdns.PORT)
    elif info.get("v6"):
        # A Wi-Fi that gave only IPv6: its link-local address, by interface.
        ifindex = (info.get("wifi6") or {}).get("ifindex") or 0
        family, dest = socket.AF_INET6, (info["v6"], mdns.PORT, 0, ifindex)
    else:
        return None
    s = socket.socket(family, socket.SOCK_DGRAM)
    try:
        s.sendto(question, dest)
        return True
    except OSError as e:
        log("配对：尚无本地网络访问权限（%s）" % e)
        return False
    finally:
        s.close()


def can_self_pair():
    """Whether Settings lists Pair with siboot V on this iPhone: iOS 27 and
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
    """Whether siboot connects with no VPN, on Wi-Fi or Personal Hotspot
    (session.direct_endpoints): with a lockdown record in the pairing file,
    which a computer makes. An iPhone that paired with itself has none. With
    no pairing yet: below iOS 27, where a file is imported, so that nothing
    is asked for before it's known (SideInstaller's Engine.opensDirectly)."""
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
    verify.clear()          # a new file inherits no verdict from the old one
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
    verify.clear()


class Failed(Exception):
    pass


def run(on_event, cancelled=None):
    """Pairs this iPhone with itself; the PairingRecord, which siboot connects
    with from then on. `on_event(kind, value)`: ("waiting", None),
    ("code", (code, attempt)), ("wrong", tries_left), ("paired", name),
    ("suspended", seconds): iOS stopped a-Shell that long (no Picture in
    Picture played), announced again since. `cancelled` (an Event): the
    page's Cancel, within a second."""
    record = _pair(on_event, cancelled).record
    state.write_private(record_path(), record.to_xml())
    # Pairing with itself replaces a file imported before.
    imported.clear()
    verify.clear()
    verify.remember_device(record.peer.udid)
    on_event("paired", record.peer.name)
    return record


def run_theirs(on_event, cancelled=None, address=""):
    """Pairs someone else's iPhone from its own Settings, for Side by Side:
    (its PairingRecord, the address it paired from). The record is saved
    nowhere. `address`: where that iPhone is, when it's known: the
    announcement then goes straight there too."""
    ann = _pair(on_event, cancelled, address, theirs=True)
    on_event("paired", ann.record.peer.name)
    return ann.record, ann.address


def _pair(on_event, cancelled, address="", theirs=False):
    """The Announcer, once an iPhone paired with it."""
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

    ann = announcer.Announcer(state.home(), THEIR_NAME if theirs else DISPLAY_NAME,
                              ways.THEIRS if theirs else ways.DEFAULT, on_state=on_state,
                              on_log=lambda line: log("pair: %s" % line),
                              on_suspend=lambda seconds: on_event("suspended", int(seconds)), theirs=address)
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
                raise Failed("Settings did not connect within 10 minutes")
        if ann.state == "paired" and ann.record:
            return ann
        if seen["wrong"] >= TRIES:
            raise Failed("The code typed in Settings wasn't the one siboot V showed, %d times in a row. It isn't the "
                         "iPhone's passcode: siboot V shows a new 6-digit code each time." % TRIES)
        raise Failed(_why(ann.error) if ann.error else "pairing stopped")
    finally:
        ann.stop()


def _why(error):
    if "Wi-Fi" in error:
        return "Pairing needs Wi-Fi: join Wi-Fi and try again."
    return error

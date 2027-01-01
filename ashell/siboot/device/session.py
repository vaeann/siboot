"""One live connection to this device: control channel + TLS-PSK CDTunnel +
our TCP stack + RSD service map.

With a pairing file that holds a lockdown record it needs no VPN: the tunnel
opens straight to this iPhone's own lockdownd, on Wi-Fi or Personal Hotspot
(`DirectAt`, `direct_endpoints`; lockdown.py says how). The loopback is the
backup then, for where that doesn't open (App._dial). It's the only way for
any other file, an iPhone's that paired with itself (iOS 27) included: the
RemotePairing service resets every connection from the iPhone's own
addresses (SideInstaller's NOTES.md, "A VPN-free route to lockdownd").

The loopback hands every connection for
10.7.0.1 back to the device with source and destination swapped, so it
reaches the device's own RemotePairing service (port 49152, or another
dynamic port) from outside, as a computer's would. WireGuard does that
through siboot's own WireGuard server (wireguard.py), and LocalDevVPN, gone
from the App Store in December 2026, still does where it's installed.

a-Shell can run `ifconfig` whenever it likes, so Wi-Fi and mobile data are
read at every check (rootshell could only note them at the start; Open Minis
could not read them at all): on mobile data alone the loopback carries the
connection but iOS refuses every new one, so that is said at once, before any
port is knocked on. In Airplane Mode the device takes them again, which
Mobile Data Mode (app.py, mobiledata.py) has the user turn on. WireGuard
stops in Airplane Mode (the app pauses with no network), so Mobile Data Mode
works only through LocalDevVPN."""

import collections
import errno
import json
import os
import queue
import selectors
import socket
import struct
import threading
import time
import uuid

from .. import state
from ..log import line as log
from ..pairing import flow, mdns, netinfo, verify
from . import lockdown, rppairing, tls_psk, wireguard, xpc
from .tcp import Reassembler, Stack, TcpError

LOOPBACK = "10.7.0.1"
PAIRING_PORT = 49152


def loopback():
    """Where the loopback finds this iPhone: `LOOPBACK`, or Settings' Device
    IP, for a LocalDevVPN whose addresses were changed."""
    return state.settings()["device_ip"] or LOOPBACK


# The apps that loop 10.7.0.1 back to this iPhone.
WIREGUARD, LOCALDEVVPN = "WireGuard", "LocalDevVPN"

# Route reasons are stable codes, never the words shown: app.py decides by
# code, and route_message() gives the page's English sentence for it (the
# page looks it up in its language table).
NO_VPN, WIREGUARD_TAKEN = "no_vpn", "wireguard_taken"
MOBILE_DATA, MOBILE_DATA_WIREGUARD = "mobile_data", "mobile_data_wireguard"
ROUTE_CODES = (NO_VPN, WIREGUARD_TAKEN, MOBILE_DATA, MOBILE_DATA_WIREGUARD)
# Settings' Device IP is this device's own address (not_up_why): a message,
# not a code, as it names the address.
OWN_ADDRESS = ("Device IP is %s, one of this iPhone's own addresses, and iOS won't let an app connect to those. In "
               "Settings, under iPhone, set Device IP back to 10.7.0.1, the default: the tunnel's other end, not its own.")
NO_ROUTE = "No connection to the device. Join Wi-Fi and turn on Loopback in WireGuard."


def route_message(code):
    """A route code in words for the page; '' for None or an unknown code.
    A message that isn't a code (OWN_ADDRESS) is returned as it is."""
    return {
        NO_VPN: "Loopback isn't on. Turn it on in WireGuard, then try again.",
        WIREGUARD_TAKEN: ("WireGuard is on, but another app answers it (SideStore or SideInstaller), so siboot V can't. Close "
                          "that app: swipe it away in the App Switcher. Then try again."),
        MOBILE_DATA: ("This iPhone is on mobile data, not Wi-Fi, and iOS doesn't accept new connections through the "
                      "loopback then. Join Wi-Fi, or try Mobile Data Mode (beta) from siboot V's page."),
        MOBILE_DATA_WIREGUARD: ("This iPhone is on mobile data, not Wi-Fi, and iOS doesn't accept new connections through the "
                                "loopback then. Join Wi-Fi: WireGuard stops in Airplane Mode, so Mobile Data Mode "
                                "can't use it."),
    }.get(code, code if isinstance(code, str) and code not in ROUTE_CODES else "")


REFUSED_ON_MOBILE_DATA = ("This iPhone is on mobile data, and iOS keeps its pairing port closed then, so %s:%d "
                          "refused the connection. Turn on Airplane Mode, keep Loopback on, then try again.")


def refused_on_mobile_data(host, port):
    return REFUSED_ON_MOBILE_DATA % (host, port)


NO_ANSWER = "The device stopped answering. Turn Loopback off and on, then try again."
# With a pairing file that needs no VPN (`direct_endpoints`).
NO_NETWORK = ("siboot V connects to this iPhone over Wi-Fi. Join a network, or turn on Personal Hotspot, then try "
              "again.")
OTHER_NETWORK = ("Try the other network: Personal Hotspot if you're on Wi-Fi, or Wi-Fi if you're on Personal "
                 "Hotspot.")
NOT_REACHED = "siboot V couldn't connect to this iPhone. " + OTHER_NETWORK
NOT_REACHED_BACKUP = (NOT_REACHED + " If that doesn't work either, set up the backup connection: it's in siboot V's "
                      "Settings, under Backup connection.")
# No port answered as the pairing service: on an iPhone that pairs with itself,
# and on one with an imported pairing file.
NOT_FOUND = ("This iPhone's pairing service isn't answering, on any port. Close any other pairing or sideloading app, "
             "pair this iPhone again under Tools › Pairing, then try again. If it still fails, restart the iPhone and "
             "check that Loopback is the VPN that's on.")
NOT_FOUND_IMPORTED = ("This iPhone's pairing service isn't answering, on any port. Check that Loopback is the VPN "
                      "that's on and that Developer Mode is on (Settings › Privacy & Security › Developer Mode), then "
                      "try again. If it still fails, restart the iPhone.")
MOVED = "This iPhone's pairing service moved to another port. Try again."
SEARCHING = "Looking for the device's pairing service (%d%%)."


LOCKDOWN_CLOSED = ("This iPhone hung up on the connection as soon as it opened. From iOS 26.4 on it does that to "
                   "lockdown pairing files, like this one, when they come through Loopback. siboot V connects with "
                   "this file over Wi-Fi or Personal Hotspot instead, with no VPN: turn one on, then try again.")


def lockdown_closed():
    return LOCKDOWN_CLOSED


LOCKDOWN_REFUSED = "lockdownd refused the connection: %s"


class OpenError(Exception):
    pass


class NoRoute(OpenError):
    """The loopback doesn't answer, or the iPhone is on mobile data alone:
    the message says which."""


class NoService(OpenError):
    """The loopback answers, but no port as the pairing service, or not the
    one that did a moment ago."""


class RefusedOnMobileData(NoRoute):
    """The pairing port refused the dial while this iPhone was on mobile data
    alone: Airplane Mode, not another port, is what it takes."""


class NotPaired(OpenError):
    def __str__(self):
        return "this device no longer accepts siboot V's pairing; pair again"


class LockdownClosed(OpenError):
    """lockdownd hung up at once, as iOS 26.4 and later do through the
    loopback: with no VPN, or with a RemotePairing file, it doesn't."""


def host_uuid():
    """The host UUID every RemoteXPC handshake presents (fixed per install)."""
    try:
        return uuid.UUID(state.read_text("host-uuid").strip()).bytes
    except ValueError:
        u = uuid.uuid4()
        try:
            state.write_private(state.path("host-uuid"), str(u))
        except OSError:
            pass
        return u.bytes


def override_endpoint():
    """SIBOOT_DEVICE=host:port points at a mock device in tests."""
    v = os.environ.get("SIBOOT_DEVICE", "")
    host, _, port = v.rpartition(":")
    return (host, int(port)) if host and port.isdigit() else None


# Where lockdownd answers, for the lockdown route (a pairing file with a
# lockdown record): `Tunnel` takes it in place of the RemotePairing
# service's (host, port). `source` (interface, IPv4) is a direct attempt
# (lockdown.direct_socket); None is through the loopback.
LockdownAt = collections.namedtuple("LockdownAt", "host port source", defaults=[None])


def lockdown_endpoint(source=None):
    """lockdownd direct from `source`, else through the loopback
    (`loopback()`: 10.7.0.1, or Settings' Device IP; its port is fixed);
    SIBOOT_LOCKDOWN=host:port points at a mock in tests, direct or not."""
    v = os.environ.get("SIBOOT_LOCKDOWN", "")
    host, _, port = v.rpartition(":")
    if host and port.isdigit():
        return LockdownAt(host, int(port))
    if source:
        return LockdownAt(source[1], lockdown.PORT, source)
    return LockdownAt(loopback(), lockdown.PORT)


# lockdownd with no VPN, at this iPhone's own address on `iface`.
DirectAt = collections.namedtuple("DirectAt", "iface host port")


def direct_endpoints():
    """Where lockdownd is reached with no VPN: this iPhone's own addresses on
    Wi-Fi and Personal Hotspot, the likeliest first. [] with neither on. Only
    a pairing file with a lockdown record opens anything there
    (flow.opens_directly). SIBOOT_DIRECT=address:port points at a mock in
    tests; empty, there are none, as with a stand-in iPhone."""
    v = os.environ.get("SIBOOT_DIRECT")
    if v is not None:
        host, _, port = v.rpartition(":")
        return [DirectAt("lo0", host, int(port))] if host and port.isdigit() else []
    if override_endpoint():
        return []
    return [DirectAt(iface, address, lockdown.PORT)
            for iface, address in netinfo.direct_addresses()]


_failed_from = []       # the endpoints no tunnel opened from the last time
_opened_from = None     # the endpoint a tunnel with no VPN last opened from


def direct_ended(opened, tried=()):
    """Keeps whether a tunnel with no VPN opened, and from where: `tried`
    is the one that opened, or every one that didn't. Opening without
    naming one (a new pairing file) forgets the failures and keeps the
    last opening, which the page only trusts while it's still there."""
    global _failed_from, _opened_from
    _failed_from = [] if opened else list(tried)
    if opened and tried:
        _opened_from = tried[0]
    elif not opened:
        _opened_from = None


def direct_opened():
    """The endpoint a tunnel with no VPN last opened from, or None."""
    return _opened_from


def direct_probe(timeout=3):
    """真的拨一次免回环直连（lockdownd 62078）：通 True、拨不通 False、
    没有 Wi-Fi/热点地址可拨 None。结果记进 direct_failed 的账，
    页面状态跟着这次实测走，不再只靠推算。"""
    ways = direct_endpoints()
    if not ways:
        return None
    for at in ways:
        try:
            if at.iface == "lo0":
                sock = socket.create_connection((at.host, at.port), timeout=timeout)
            else:
                sock = lockdown.DirectDial(at.host).connect(at.port, timeout)
        except OSError as e:
            log("免回环检查：%s 直连拨不通（%s）" % (at.host, e))
            continue
        sock.close()
        direct_ended(True, [at])
        log("免回环检查：直连就绪（%s）" % at.host)
        return True
    direct_ended(False, ways)
    return False


def verify_lockdown(record, ways=None):
    """Proves the lockdown record belongs to this iPhone, or that it doesn't:
    (state, udid) -- verify.VERIFIED with the UDID lockdownd itself reports,
    verify.REFUSED when StartSession answers InvalidHostID, verify.PENDING
    when nothing could be proved (no Wi-Fi/hotspot address, a timeout, a
    refusal to connect: Ann's rule is those never read as another iPhone's
    file). QueryType, StartSession and one GetValue, then closed: no
    heartbeat is started for a check."""
    if record is None or record.lockdown is None:
        return verify.PENDING, ""
    ways = direct_endpoints() if ways is None else ways
    if not ways:
        return verify.PENDING, ""
    for at in ways:
        way = lockdown.Dial(at.host) if at.iface == "lo0" else lockdown.DirectDial(at.host)
        try:
            client = lockdown.Client.open(way, at.port, record.lockdown)
        except lockdown.NotPaired:
            log("配对验证：lockdownd 不认识这个 lockdown 记录（不是本机）")
            return verify.REFUSED, ""
        except Exception as e:
            log("配对验证：%s 没验成（%s）" % (at.host, e))
            continue
        try:
            udid = client.get_value("UniqueDeviceID")
        except Exception as e:
            # StartSession itself was accepted: the record is this iPhone's
            # even when the UDID read doesn't come back.
            log("配对验证：会话已接受，UDID 没读到（%s）" % e)
            udid = ""
        finally:
            client.conn.close()
        direct_ended(True, [at])
        log("配对验证：lockdown 记录已验证本机")
        return verify.VERIFIED, udid if isinstance(udid, str) else ""
    return verify.PENDING, ""


def verify_remote(record):
    """The same proof for the RemotePairing record, through the loopback
    when it's on: pair-verify accepted is verified, the pairing service
    refusing the record is refused, anything else (loopback off, no answer)
    is pending."""
    if record is None or record.host is None or not vpn_up(quiet=True):
        return verify.PENDING, ""
    try:
        host, port = endpoint()
        control = rppairing.Control.open(host, port, record)
    except rppairing.NotPaired:
        log("配对验证：配对服务不认识这个远程记录（不是本机）")
        return verify.REFUSED, ""
    except Exception as e:
        log("配对验证：远程记录没验成（%s）" % e)
        return verify.PENDING, ""
    info = control.peer_info if isinstance(control.peer_info, dict) else {}
    udid = info.get("remotepairing_udid") or info.get("udid") or ""
    control.close()
    log("配对验证：远程记录已验证本机")
    return verify.VERIFIED, udid if isinstance(udid, str) else ""


def direct_failed(now):
    """Whether none did the last time from any address this iPhone has now
    (`now`): another Wi-Fi, or the hotspot coming on, starts afresh. The
    backup goes first then while it's on, and the page offers it: dialling
    the same address in vain can take ten seconds each time
    (SideInstaller's DirectLockdownTransport.failedHere)."""
    return bool(now) and set(now) <= set(_failed_from)


def tcp_echo(host, wait):
    """Whether a connection to host:P reaches siboot's own listener on P: the
    loopback hands every connection for 10.7.0.1 back to this device with
    the addresses swapped and the ports unchanged (LocalDevVPN's
    PacketTunnelProvider, read 2026-11-28; siboot's WireGuard server). Without it nothing answers. The
    connection taken has to come from `host`: on a network whose own
    10.7.0.1 answered, nothing reaches the listener."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dial = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("0.0.0.0", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        dial.settimeout(wait)
        try:
            dial.connect((host, port))
        except (socket.timeout, OSError):
            return False
        listener.settimeout(0.5)
        try:
            taken, peer = listener.accept()
        except (socket.timeout, OSError):
            return False
        taken.close()
        return peer[0] == host
    finally:
        dial.close()
        listener.close()


_miss_logged = {}       # host -> when a miss was last logged (Ann: no spam)


def _log_miss(host, text):
    """A loopback miss, logged at most once a minute per host: the page
    rechecks every few seconds while the loopback popup is open, and each
    miss used to write a line (Ann's log, 2026-12-31)."""
    now = time.monotonic()
    if now - _miss_logged.get(host, -60) >= 60:
        _miss_logged[host] = now
        log(text)


def vpn_up(tries=2, quiet=False):
    """Whether the loopback answers (a connection to 10.7.0.1 comes back).
    `quiet`: a miss isn't logged (a popup asks every second)."""
    # Two tries: back in the foreground, the first can go nowhere while the
    # VPN comes back (BariStore 1.1.0's logs). Through WireGuard the second
    # waits longer: the WireGuard app waits up to 5 s before it shakes hands
    # again with a server that hadn't answered (siboot not running yet).
    host = loopback()
    if _own_address(host):
        return False        # it would answer itself
    for at in range(tries):
        if at:
            time.sleep(0.3)
        wait = 5.0 if at and (netinfo.discover_vpn() or {}).get("kind") == WIREGUARD else 0.8
        try:
            if tcp_echo(host, wait):
                _miss_logged.pop(host, None)
                return True
            if not quiet:
                _log_miss(host, "device: nothing came back from %s" % host)
        except OSError as e:
            if not quiet:
                _log_miss(host, "device: %s: %s" % (host, e))
    return False


def _own_address(host):
    """Whether Settings' Device IP is this iPhone's own address."""
    return host != LOOPBACK and netinfo.is_own(host)


def loopback_kind():
    """Which app the loopback is: WIREGUARD when siboot's WireGuard server
    carried something lately, else by the address the tunnel has
    (Loopback.conf's is siboot's own; LocalDevVPN's are its defaults); None
    when it can't be told."""
    if wireguard.recently(15):
        return WIREGUARD
    vpn = netinfo.discover_vpn()
    return vpn["kind"] if vpn else None


def not_up_why():
    """Why the loopback doesn't answer: WIREGUARD_TAKEN when WireGuard is on
    but siboot's server hasn't its port (another app holds it),
    OWN_ADDRESS when Device IP can't be it, else NO_VPN."""
    if _own_address(loopback()):
        return OWN_ADDRESS % loopback()
    held = wireguard.status()
    if held and held["error"] and (netinfo.discover_vpn() or {}).get("kind") == WIREGUARD:
        return WIREGUARD_TAKEN
    return NO_VPN


def route():
    """None when the device can be reached through the loopback, else why
    not: NO_VPN (WIREGUARD_TAKEN when WireGuard is on but another app holds
    its port), or MOBILE_DATA on mobile data without Wi-Fi (the loopback
    answers then too, but iOS refuses the dial; MOBILE_DATA_WIREGUARD through
    WireGuard, which Mobile Data Mode can't use). With neither Wi-Fi nor
    mobile data (Airplane Mode), the loopback alone decides."""
    if override_endpoint():
        return None
    if not vpn_up():
        return not_up_why()
    links = netinfo.links()
    if links.mobile_only:
        log("device: on mobile data, not Wi-Fi (%s)" % links.summary())
        return MOBILE_DATA_WIREGUARD if loopback_kind() == WIREGUARD else MOBILE_DATA
    return None


ANSWERED, CLOSED, SILENT = "answered", "closed", "silent"


def knock(host, port, answer):
    """Does `port` answer an RPPairing handshake as the device's RemotePairing
    service does? ANSWERED; CLOSED (refused, or something else took it: look
    elsewhere); SILENT (nothing came back: the loopback is not carrying it).
    The loopback hands a packet for 10.7.0.1:P back to this device's own port
    P, so a socket whose own port is P (or two of ours, each on the other's)
    connects to itself and reads its own handshake: not an answer (BariStore
    1.3.2 took one for the service, saved its port and never connected again:
    a user's log, port 49943; siboot X, iamgasgass/sibootX)."""
    try:
        s = socket.create_connection((host, port), timeout=3)
    except (ConnectionRefusedError, ConnectionResetError):
        return CLOSED
    except OSError:
        return SILENT
    try:
        if s.getsockname()[1] == port:
            return CLOSED
        s.sendall(rppairing.frame({"message": {"plain": {"_0": rppairing.handshake()}}, "originatedBy": "host",
                                   "sequenceNumber": 0}))
        s.settimeout(answer)
        head = rppairing.read_exact(s, 11)
        if head[:9] != b"RPPairing":
            return CLOSED
        reply = json.loads(rppairing.read_exact(s, int.from_bytes(head[9:], "big")))
        return ANSWERED if rppairing.answers_handshake(reply) else CLOSED
    except (OSError, ValueError, rppairing.VerifyError):
        return CLOSED
    finally:
        s.close()


def _saved_port():
    try:
        p = int(state.read_text("device-port").strip())
        return p if p != PAIRING_PORT and 0 < p < 65536 else None
    except ValueError:
        return None


def _save_port(port):
    try:
        state.write_private(state.path("device-port"), str(port))
    except OSError:
        pass


def _forget_port():
    try:
        os.remove(state.path("device-port"))
    except OSError:
        pass


SERVICE = "_remotepairing._tcp.local"


def advertised_ports(wait=1.0, at=None):
    """The ports this device's mDNSResponder gives for its RemotePairing
    service (`_remotepairing._tcp`, which StikDebug browses for): a question
    sent as a legacy unicast one (from a port other than 5353, answered to
    it) to this device's own Wi-Fi address, the way the pairing announcement
    reaches mDNSResponder; or another iPhone's, at its address `at`. [] when
    nothing answers, or off Wi-Fi."""
    if at is None:
        wifi = netinfo.discover()["wifi"]
        if not wifi:
            return []
        at = wifi["addr"]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ports, instances = [], set()
    try:
        s.bind(("0.0.0.0", 0))

        def ask(name, kind):
            s.sendto(mdns.header(0, flags=0, questions=1) + mdns.name(name) + struct.pack(">HH", kind, 1),
                     (at, mdns.PORT))

        ask(SERVICE, mdns.PTR)
        end, asked = time.monotonic() + wait, False
        while True:
            left = end - time.monotonic()
            if left <= 0:
                if asked or not instances:
                    break
                # PTR answers without their SRV: ask for each instance's.
                for i in instances:
                    ask(i, mdns.SRV)
                end, asked = time.monotonic() + wait, True
                continue
            s.settimeout(left)
            try:
                packet = s.recv(9000)
            except socket.timeout:
                continue
            try:
                _, _, records = mdns.parse(packet)
            except (struct.error, IndexError, UnicodeDecodeError):
                continue
            for _, owner, kind, _, _, rdata, target in records:
                owner = owner.lower()
                if kind == mdns.PTR and owner == SERVICE and target:
                    instances.add(target.lower())
                elif kind == mdns.SRV and owner.endswith("." + SERVICE) and len(rdata) >= 6:
                    port = struct.unpack(">H", rdata[4:6])[0]
                    if port and port not in ports:
                        ports.append(port)
            if ports:
                break
    except OSError as e:
        log("device: mDNS question: %s" % e)
    finally:
        s.close()
    return ports


def reach(host, port=lockdown.PORT, timeout=6):
    """Whether anything is at `host`, another iPhone's address, within
    `timeout` seconds: ANSWERED, CLOSED (it's there, and refuses the port) or
    SILENT."""
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return ANSWERED
    except (ConnectionRefusedError, ConnectionResetError):
        return CLOSED
    except OSError:
        return SILENT


def service_at(host):
    """Where another iPhone's RemotePairing service answers, over the network:
    (host, 49152), or the port its mDNSResponder gives. NoRoute when nothing
    answers there, NoService when the iPhone does but not the service."""
    k = knock(host, PAIRING_PORT, 5)
    if k == ANSWERED:
        return host, PAIRING_PORT
    for port in advertised_ports(at=host):
        if port != PAIRING_PORT and knock(host, port, 5) == ANSWERED:
            log("device: their pairing service answers on %d (mDNS)" % port)
            return host, port
    if k == SILENT:
        raise NoRoute("nothing answers at %s" % host)
    raise NoService("the pairing service doesn't answer at %s" % host)


def endpoint(progress=lambda pct: None):
    """Where the RemotePairing service answers. Usually 49152, but iOS takes
    the first free dynamic port at boot: then mDNSResponder is asked, then
    every other dynamic port is tried (_sweep), and the port found is
    remembered; restarting the device gives it 49152 again. A closed port
    refuses at once; on mobile data alone every port does, so then nothing
    more is searched (RefusedOnMobileData). `progress(pct)` while the ports
    are searched, each step once. As BariStore 1.3.3 looks for it, by way of
    siboot X (iamgasgass/sibootX)."""
    e = override_endpoint()
    if e:
        return e
    shown, host = [None], loopback()

    def report(pct):
        if pct != shown[0]:
            shown[0] = pct
            progress(pct)

    tried, saved = [], _saved_port()
    for port in [p for p in (saved, PAIRING_PORT) if p]:
        k = knock(host, port, 5)
        if k == ANSWERED:
            if port == PAIRING_PORT and saved:
                _forget_port()
            return host, port
        if k == SILENT:
            raise NoRoute(NO_ROUTE)
        log("device: port %d refused" % port)
        # On mobile data alone every port refuses (`route` says so first, but
        # mobile data can come back while the dial waits): Airplane Mode, not
        # the other ports, is what it takes.
        links = netinfo.links()
        if links.mobile_only:
            log("device: on mobile data, not Wi-Fi (%s): not searching the other ports" % links.summary())
            raise RefusedOnMobileData(refused_on_mobile_data(host, port))
        tried.append(port)
    for port in advertised_ports():
        if port not in tried and knock(host, port, 5) == ANSWERED:
            log("device: the pairing service answers on %d (mDNS)" % port)
            _save_port(port)
            return host, port
        tried.append(port)
    log("device: %d is not the pairing service; searching the other dynamic ports" % PAIRING_PORT)
    started = time.monotonic()
    ports = [p for p in range(PAIRING_PORT + 1, 65536) if p != 62078 and p not in tried]
    report(0)
    found = _sweep(ports, report)
    log("device: searched %d ports in %.0f s" % (len(ports), time.monotonic() - started))
    if found is None:
        raise NoService(NOT_FOUND if flow.can_self_pair() else NOT_FOUND_IMPORTED)
    log("device: the pairing service answers on %d" % found)
    _save_port(found)
    return host, found


def _sweep(ports, progress, window=64, rate=250, wait=2.0):
    """The first of `ports` (on 10.7.0.1) that answers as the RemotePairing
    service, or None. Connections are opened without waiting for each,
    `window` at a time and at most `rate` a second (iOS answers at most a few
    hundred connections to closed ports a second); one that accepts is asked
    the handshake (knock). Those that got no answer in `wait` seconds are
    tried again at the end, slower. Raises NoRoute when no port answered at
    all. siboot 2.3.0 waited for 32 at a time, gave up after 90 s and so never
    saw most of them, then said to join Wi-Fi though both Wi-Fi and the
    loopback were on (BariStore 1.3.2 did the same: a user's log)."""
    total, answered, host = len(ports), [False], loopback()

    def accepted(batch, window, rate, offset):
        silent = []
        for port in _connects(batch, window, rate, wait, silent, answered,
                              lambda n: progress(min(99, (offset + n) * 100 // max(total, 1)))):
            if knock(host, port, 3) == ANSWERED:
                return port, silent
        return None, silent

    found, silent = accepted(ports, window, rate, 0)
    if found is None and silent:
        log("device: %d ports did not answer; trying them again" % len(silent))
        found, silent = accepted(silent, 16, 50, total - len(silent))
    if found is None and not answered[0]:
        raise NoRoute(NO_ROUTE)
    return found


def _connects(ports, window, rate, wait, silent, answered, done):
    """Yields the ports that accept a connection; `silent` gets those that
    did not answer, `answered[0]` turns True when any did. A connection that
    reached itself (its own port is the one dialled) doesn't count."""
    sel = selectors.DefaultSelector()
    pending = {}
    left, host = iter(ports), loopback()
    started, finished, more = 0, 0, True
    begun = time.monotonic()
    try:
        while more or pending:
            now = time.monotonic()
            while more and len(pending) < window and started < (now - begun) * rate + window:
                port = next(left, None)
                if port is None:
                    more = False
                    break
                started += 1
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setblocking(False)
                err = s.connect_ex((host, port))
                if err not in (0, errno.EINPROGRESS, errno.EAGAIN, errno.EWOULDBLOCK):
                    s.close()
                    finished += 1
                    answered[0] = answered[0] or err == errno.ECONNREFUSED
                    continue
                sel.register(s, selectors.EVENT_WRITE)
                pending[s] = (port, now + wait)
            ready = sel.select(0.05) if pending else []
            for key, _ in ready:
                s = key.fileobj
                port, _ = pending.pop(s)
                sel.unregister(s)
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                try:
                    itself = err == 0 and s.getsockname()[1] == port
                except OSError:
                    itself = True
                s.close()
                finished += 1
                answered[0] = answered[0] or err in (0, errno.ECONNREFUSED)
                if err == 0 and not itself:
                    yield port
            now = time.monotonic()
            for s, (port, deadline) in list(pending.items()):
                if now >= deadline:
                    pending.pop(s)
                    sel.unregister(s)
                    s.close()
                    finished += 1
                    silent.append(port)
            done(finished)
    finally:
        for s in pending:
            sel.unregister(s)
            s.close()
        sel.close()


class Tunnel:
    """The CDTunnel to the device and our TCP stack on it, by one of three
    routes. `where` a DirectAt (`direct_endpoints`) or a LockdownAt
    (`lockdown_endpoint`): a lockdown session with the record's lockdown
    keys, direct with no VPN when it carries a source, else through the
    loopback, then CoreDeviceProxy in TLS, under lockdownd's heartbeat
    (lockdown.py). `where` the RemotePairing service's (host, port), as
    `endpoint` found it: pair-verify, createListener, then TLS-PSK."""

    def __init__(self, record, where):
        self.heartbeat = None
        if isinstance(where, DirectAt):
            where = LockdownAt(where.host, where.port, (where.iface, where.host))
        if isinstance(where, LockdownAt):
            self.route = "direct" if where.source else "lockdown"
            reader, writer = self._open_lockdown(record, where)
        else:
            self.route = "RemotePairing"
            reader, writer = self._open_rppairing(record, where)
        self._start(reader, writer)

    def _open_lockdown(self, record, where):
        if record.lockdown is None:
            raise OpenError("this pairing has no lockdown record")
        way = lockdown.DirectDial(where.source[1]) if where.source else lockdown.Dial(where.host)
        try:
            stream, self.heartbeat = lockdown.core_device_proxy(way, where.port, record.lockdown)
        except lockdown.NotPaired as e:
            log("device: %s" % e)
            raise NotPaired()
        except lockdown.HungUp as e:
            log("device: %s" % e)
            if where.source:
                # Direct, not the loopback hang-up LOCKDOWN_CLOSED names:
                # app.py falls back to the loopback routes on any OpenError.
                raise OpenError("lockdownd hung up on the direct connection: %s" % e)
            raise LockdownClosed(lockdown_closed())
        except lockdown.Refused as e:
            log("device: %s" % e)
            if where.source:
                raise OpenError("lockdownd refused the direct connection: %s" % e)
            links = netinfo.links()
            if links.mobile_only:
                log("device: on mobile data, not Wi-Fi (%s)" % links.summary())
                raise RefusedOnMobileData(refused_on_mobile_data(where.host, where.port))
            raise OpenError(LOCKDOWN_REFUSED % e)
        except socket.timeout:
            if where.source:
                raise OpenError("the direct connection to lockdownd timed out")
            raise NoRoute(NO_ROUTE)
        except (lockdown.LockdownError, OSError) as e:
            raise OpenError("lockdown: %s" % e)
        self.sock = stream.sock
        if where.source:
            log("设备：免回环直连已打开（源地址 %s %s，%s）" % (where.source[0], where.source[1],
                                                                "TLS" if isinstance(stream, lockdown.TlsStream)
                                                                else "明文"))
        else:
            log("device: CoreDeviceProxy up through lockdownd (%s)" % ("TLS" if isinstance(stream, lockdown.TlsStream)
                                                                        else "plain"))
        return stream, stream

    def _open_rppairing(self, record, where):
        if record.host is None:
            raise OpenError("this pairing has no RemotePairing record")
        host, pairing_port = where
        try:
            self.control = rppairing.Control.open(host, pairing_port, record)
        except rppairing.NotPaired:
            raise NotPaired()
        except rppairing.Refused as e:
            log("device: %s" % e)
            # Mobile data came back since `endpoint` knocked: Airplane Mode,
            # as there, not another port (app.py asks for it again).
            links = netinfo.links()
            if links.mobile_only:
                log("device: on mobile data, not Wi-Fi (%s)" % links.summary())
                raise RefusedOnMobileData(refused_on_mobile_data(host, pairing_port))
            # It answered a moment ago (endpoint): the next time it is looked for again.
            _forget_port()
            raise NoService(MOVED)
        except rppairing.VerifyError as e:
            if rppairing.NO_ANSWER in str(e):
                log("device: %s" % e)
                raise NoRoute(NO_ROUTE)
            raise OpenError("pair-verify: %s" % e)
        log("device: pair-verify ok")
        try:
            port = self.control.create_tcp_listener()
        except rppairing.VerifyError as e:
            self.control.close()
            raise OpenError("tunnel listener: %s" % e)
        try:
            self.sock = socket.create_connection((host, port), timeout=15)
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.sock.settimeout(None)
            reader, writer = tls_psk.connect(self.sock, self.control.psk)
        except (OSError, tls_psk.TlsError) as e:
            self.control.close()
            raise OpenError("tunnel port %d: %s" % (port, e))
        log("device: TLS-PSK tunnel up on port %d" % port)
        return reader, writer

    def _start(self, reader, writer):
        """The CDTunnel handshake on the stream, then our TCP stack on it."""
        try:
            request = json.dumps({"mtu": 16000, "type": "clientHandshakeRequest"}, separators=(",", ":")).encode()
            writer.write(b"CDTunnel" + len(request).to_bytes(2, "big") + request)
            got = b""
            while True:
                got += reader.read()
                if len(got) >= 10:
                    if got[:8] != b"CDTunnel":
                        raise OpenError("CDTunnel answer without its magic")
                    n = int.from_bytes(got[8:10], "big")
                    if len(got) >= 10 + n:
                        info, rest = json.loads(got[10:10 + n]), got[10 + n:]
                        break
        except (tls_psk.TlsError, ValueError) as e:
            self.close()
            raise OpenError("CDTunnel: %s" % e)

        def addr(v):
            try:
                return socket.inet_pton(socket.AF_INET6, str(v).split("/")[0])
            except (OSError, ValueError):
                return None

        client = addr((info.get("clientParameters") or {}).get("address"))
        server = addr(info.get("serverAddress"))
        try:
            rsd_port = int(info.get("serverRSDPort"))
        except (TypeError, ValueError):
            rsd_port = None
        if not client or not server or not rsd_port:
            self.close()
            raise OpenError("incomplete CDTunnel answer: %s" % json.dumps(info)[:300])
        mtu = (info.get("clientParameters") or {}).get("mtu") or 1280
        log("device: tunnel %s -> %s, RSD port %d, MTU %d" % (socket.inet_ntop(socket.AF_INET6, client),
                                                              socket.inet_ntop(socket.AF_INET6, server),
                                                              rsd_port, mtu))
        self.rsd_port = rsd_port
        self.outgoing = queue.Queue()
        self.stack = Stack(client, server, int(mtu), self.outgoing.put)
        self.closed = False
        threading.Thread(target=self._read, args=(reader, rest), daemon=True, name="tunnel-in").start()
        threading.Thread(target=self._write, args=(writer,), daemon=True, name="tunnel-out").start()

    def _read(self, reader, rest):
        assembler = Reassembler()
        for p in assembler.push(rest):
            self.stack.deliver(p)
        while True:
            try:
                data = reader.read()
            except tls_psk.TlsError as e:
                if not self.closed:
                    log("device: tunnel closed: %s" % e)
                self.stack.link_down("the tunnel closed: %s" % e)
                self.outgoing.put(None)
                return
            for p in assembler.push(data):
                self.stack.deliver(p)

    def _write(self, writer):
        while True:
            first = self.outgoing.get()
            if first is None:
                return
            batch = [first]
            size = len(first)
            while size < 256 * 1024:
                try:
                    p = self.outgoing.get_nowait()
                except queue.Empty:
                    break
                if p is None:
                    self.outgoing.put(None)
                    break
                batch.append(p)
                size += len(p)
            try:
                writer.write(b"".join(batch))
            except tls_psk.TlsError:
                return

    def close(self):
        self.closed = True
        if getattr(self, "sock", None) is not None:
            # First: on Darwin close() alone leaves `_read` blocked in recv,
            # and the connection open, until the iPhone ends it.
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for c in (getattr(self, "sock", None), getattr(self, "control", None)):
            if c is not None:
                try:
                    c.close()
                except OSError:
                    pass
        # Last: iOS closes the tunnel once its heartbeat stops, which it does
        # here unless another tunnel is open under it.
        beat, self.heartbeat = self.heartbeat, None
        lockdown.release(beat)


class Session:
    direct = None       # (record, LockdownAt) on the direct route, else None

    def __init__(self, record, where):
        if isinstance(where, DirectAt):
            where = LockdownAt(where.host, where.port, (where.iface, where.host))
        # Direct (no loopback): (record, LockdownAt) for the classic
        # lockdown services an install uses (services.install_direct);
        # None on both loopback routes.
        self.direct = (record, where) if isinstance(where, LockdownAt) and where.source else None
        self.tunnel = Tunnel(record, where)
        # On the lockdown routes lockdownd's heartbeat is answered already, and
        # another (JIT's, over RSD) would end it (SideInstaller's
        # startDebugHeartbeat).
        self.on_lockdown = self.tunnel.route in ("direct", "lockdown")
        try:
            self.discover()
        except OpenError:
            self.close()
            raise
        udid = self.properties.get("UniqueDeviceID")
        self.udid = udid if isinstance(udid, str) and udid else ("" if record.imported else record.peer.udid)

    def discover(self):
        """Asks RSD for the device's services, through this tunnel. Asked
        again after the developer disk image went on, the list has its
        services too: tunnels kept open (pymobiledevice3's tunneld) do so."""
        try:
            rsd = self.tunnel.stack.connect(self.tunnel.rsd_port)
            try:
                self.services, self.properties = xpc.rsd_handshake(rsd, host_uuid())
            finally:
                rsd.close()
        except (TcpError, xpc.XpcError, TimeoutError) as e:
            raise OpenError("RSD: %s" % e)
        log("device: RSD lists %d services" % len(self.services))

    def close(self):
        self.tunnel.close()

    def port(self, names):
        for name in names:
            if name in self.services:
                return self.services[name]
        raise OpenError("the device does not offer %s (Developer Mode off?)" % names[0])

    def connect(self, names):
        try:
            return self.tunnel.stack.connect(self.port(names))
        except TcpError as e:
            raise OpenError(str(e)) from e

"""One live connection to this device: control channel + TLS-PSK CDTunnel +
our TCP stack + RSD service map. The loopback hands every connection for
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

from .. import devicekind, state
from ..log import line as log
from ..pairing import flow, mdns, netinfo
from . import lockdown, rppairing, tls_psk, wireguard, xpc
from .tcp import Reassembler, Stack, TcpError

LOOPBACK = "10.7.0.1"
PAIRING_PORT = 49152

# The apps that loop 10.7.0.1 back to this iPhone.
WIREGUARD, LOCALDEVVPN = "WireGuard", "LocalDevVPN"

# Route reasons are stable codes, never the words shown: app.py decides by
# code, and route_message() writes the sentence for this device (iPhone/iPad).
NO_VPN, WIREGUARD_TAKEN = "no_vpn", "wireguard_taken"
MOBILE_DATA, MOBILE_DATA_WIREGUARD = "mobile_data", "mobile_data_wireguard"
ROUTE_CODES = (NO_VPN, WIREGUARD_TAKEN, MOBILE_DATA, MOBILE_DATA_WIREGUARD)
NO_ROUTE = "无法连接设备。请连接 Wi-Fi，并在 WireGuard 中开启 Loopback。"


def route_message(code):
    """A route code in words for the page; '' for None or an unknown code."""
    this = devicekind.this_spaced()
    return {
        NO_VPN: "Loopback 未开启。请在 WireGuard 中开启它，然后重试。",
        WIREGUARD_TAKEN: ("WireGuard 已开启，但另一个应用（SideStore 或 SideInstaller）在应答它，"
                          "siboot V 因此无法应答。请关闭那个应用：在 App 切换器中将它划掉。然后重试。"),
        MOBILE_DATA: (this + "正在使用蜂窝数据而不是 Wi-Fi，此时 iOS 不接受经回环的新连接。"
                      "请连接 Wi-Fi，或在 siboot V 页面尝试蜂窝数据模式（beta）。"),
        MOBILE_DATA_WIREGUARD: (this + "正在使用蜂窝数据而不是 Wi-Fi，此时 iOS 不接受经回环的新连接。"
                                "请连接 Wi-Fi：WireGuard 在飞行模式下会停止，蜂窝数据模式用不了它。"),
    }.get(code, "")


def refused_on_mobile_data(host, port):
    return (devicekind.this_spaced() + "正在使用蜂窝数据，此时 iOS 会关闭配对端口，所以 %s:%d "
            "拒绝了连接。请开启飞行模式，保持 Loopback 开启，然后重试。") % (host, port)
NO_ANSWER = "设备停止应答了。请将 Loopback 关闭再开启，然后重试。"
# With a pairing file that needs no VPN (`direct_endpoints`).
NO_NETWORK = "siboot V 经 Wi-Fi 连接这台设备。请加入一个 Wi-Fi，或打开个人热点，然后重试。"
OTHER_NETWORK = "试试另一个网络：在 Wi-Fi 上就开个人热点，在个人热点上就连 Wi-Fi。"
NOT_REACHED = "siboot V 连不上这台设备。" + OTHER_NETWORK
NOT_REACHED_BACKUP = (NOT_REACHED + "如果还是不行，设置备用连接：在 siboot V 的「设置」里，"
                      "「备用连接」下面。")
# No port answered as the pairing service: on a device that pairs with
# itself, and on one with an imported pairing file.
NOT_FOUND = ("这台设备的配对服务没有任何端口在应答。请关闭其他配对或侧载应用，在「工具 › 配对」里"
             "重新配对，然后重试。如果还是不行，重启设备，并确认开着的 VPN 是 Loopback。")
NOT_FOUND_IMPORTED = ("这台设备的配对服务没有任何端口在应答。请确认开着的 VPN 是 Loopback、"
                      "开发者模式已开启（设置 › 隐私与安全性 › 开发者模式），然后重试。"
                      "如果还是不行，重启设备。")
MOVED = "这台设备的配对服务换到另一个端口了。请重试。"
SEARCHING = "正在查找设备的配对服务（%d%%）。"
def lockdown_closed():
    return (devicekind.this_spaced() + "在连接刚打开时就挂断了。从 iOS 26.4 起，经 Loopback 传入的 lockdown 配对文件"
            "（如此文件）都会这样，再做一份同类的也没有用。这份文件可以免回环直连：打开 Wi-Fi 或个人热点后重试。"
            "远程配对文件也可以：在电脑上打开 idevice_pair，选择“Remote pairing”，点“Create”，"
            "再点“Save to file…”，然后在 siboot V 中导入那个文件。")
LOCKDOWN_REFUSED = "lockdownd 拒绝了连接：%s"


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
        return devicekind.this_spaced() + "不再接受 siboot V 的配对，请重新配对"


class LockdownClosed(OpenError):
    """lockdownd hung up at once, as iOS 26.4 and later do through the
    loopback: a RemotePairing file is what it takes."""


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
    """lockdownd direct from `source`, else through the loopback,
    10.7.0.1:62078 (its port is fixed); SIBOOT_LOCKDOWN=host:port points
    at a mock in tests, direct or not."""
    v = os.environ.get("SIBOOT_LOCKDOWN", "")
    host, _, port = v.rpartition(":")
    if host and port.isdigit():
        return LockdownAt(host, int(port))
    if source:
        return LockdownAt(source[1], lockdown.PORT, source)
    return LockdownAt(LOOPBACK, lockdown.PORT)


# lockdownd with no VPN, at this device's own address on `iface`: the same
# direct attempt as LockdownAt with `source` (iface, host), named as
# upstream names it for the app's dialling order.
DirectAt = collections.namedtuple("DirectAt", "iface host port")


def direct_endpoints():
    """Where lockdownd is reached with no VPN: this device's own addresses
    a direct connection can be sourced from (netinfo.direct_state: Wi-Fi,
    then the Personal Hotspot bridge), the likeliest first. [] with
    neither on. Only a pairing file with a lockdown record opens anything
    there (flow.opens_directly). SIBOOT_DIRECT=address:port points at a
    mock in tests; empty, there are none, as with a stand-in device."""
    v = os.environ.get("SIBOOT_DIRECT")
    if v is not None:
        host, _, port = v.rpartition(":")
        return [DirectAt("lo0", host, int(port))] if host and port.isdigit() else []
    if override_endpoint():
        return []
    return [DirectAt(iface, address, lockdown.PORT)
            for iface, address in netinfo.direct_state()[1]]


_failed_from = []       # the endpoints no tunnel opened from the last time


def direct_ended(opened, tried=()):
    """Keeps whether a tunnel with no VPN opened from `tried`."""
    global _failed_from
    _failed_from = [] if opened else list(tried)


def direct_failed(now):
    """Whether none did the last time from any address this device has now
    (`now`): another Wi-Fi, or the hotspot coming on, starts afresh. The
    backup goes first then while it's on, and the page offers it: dialling
    the same address in vain can take ten seconds each time."""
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


def vpn_up(tries=2, quiet=False):
    """Whether the loopback answers (a connection to 10.7.0.1 comes back).
    `quiet`: a miss isn't logged (a popup asks every second)."""
    # Two tries: back in the foreground, the first can go nowhere while the
    # VPN comes back (BariStore 1.1.0's logs). Through WireGuard the second
    # waits longer: the WireGuard app waits up to 5 s before it shakes hands
    # again with a server that hadn't answered (siboot not running yet).
    for at in range(tries):
        if at:
            time.sleep(0.3)
        wait = 5.0 if at and (netinfo.discover_vpn() or {}).get("kind") == WIREGUARD else 0.8
        try:
            if tcp_echo(LOOPBACK, wait):
                return True
            if not quiet:
                log("device: nothing came back from %s" % LOOPBACK)
        except OSError as e:
            if not quiet:
                log("device: %s: %s" % (LOOPBACK, e))
    return False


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
    but siboot's server hasn't its port (another app holds it), else
    NO_VPN."""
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


def advertised_ports(wait=1.0):
    """The ports this device's mDNSResponder gives for its RemotePairing
    service (`_remotepairing._tcp`, which StikDebug browses for): a question
    sent as a legacy unicast one (from a port other than 5353, answered to
    it) to this device's own Wi-Fi address, the way the pairing announcement
    reaches mDNSResponder. [] when nothing answers, or off Wi-Fi."""
    wifi = netinfo.discover()["wifi"]
    if not wifi:
        return []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ports, instances = [], set()
    try:
        s.bind(("0.0.0.0", 0))

        def ask(name, kind):
            s.sendto(mdns.header(0, flags=0, questions=1) + mdns.name(name) + struct.pack(">HH", kind, 1),
                     (wifi["addr"], mdns.PORT))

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
    shown = [None]

    def report(pct):
        if pct != shown[0]:
            shown[0] = pct
            progress(pct)

    tried, saved = [], _saved_port()
    for port in [p for p in (saved, PAIRING_PORT) if p]:
        k = knock(LOOPBACK, port, 5)
        if k == ANSWERED:
            if port == PAIRING_PORT and saved:
                _forget_port()
            return LOOPBACK, port
        if k == SILENT:
            raise NoRoute(NO_ROUTE)
        log("device: port %d refused" % port)
        # On mobile data alone every port refuses (`route` says so first, but
        # mobile data can come back while the dial waits): Airplane Mode, not
        # the other ports, is what it takes.
        links = netinfo.links()
        if links.mobile_only:
            log("device: on mobile data, not Wi-Fi (%s): not searching the other ports" % links.summary())
            raise RefusedOnMobileData(refused_on_mobile_data(LOOPBACK, port))
        tried.append(port)
    for port in advertised_ports():
        if port not in tried and knock(LOOPBACK, port, 5) == ANSWERED:
            log("device: the pairing service answers on %d (mDNS)" % port)
            _save_port(port)
            return LOOPBACK, port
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
    return LOOPBACK, found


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
    total, answered = len(ports), [False]

    def accepted(batch, window, rate, offset):
        silent = []
        for port in _connects(batch, window, rate, wait, silent, answered,
                              lambda n: progress(min(99, (offset + n) * 100 // max(total, 1)))):
            if knock(LOOPBACK, port, 3) == ANSWERED:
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
    left = iter(ports)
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
                err = s.connect_ex((LOOPBACK, port))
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
    """The CDTunnel to the device and our TCP stack on it. `where` the
    RemotePairing service's (host, port), as `endpoint` found it:
    pair-verify, createListener, then TLS-PSK. `where` a LockdownAt
    (`lockdown_endpoint`) or a DirectAt (`direct_endpoints`): a lockdown
    session with the record's lockdown keys, direct with no VPN when it
    carries a source, else through the loopback, then CoreDeviceProxy in
    TLS, under lockdownd's heartbeat (lockdown.py).

    Direct, the setup has a time limit (lockdown.Limit, DIRECT_LIMIT
    seconds), RSD's first answer included: `settled` ends it."""

    def __init__(self, record, where):
        self.heartbeat = self.limit = None
        if isinstance(where, DirectAt):
            where = LockdownAt(where.host, where.port, (where.iface, where.host))
        if isinstance(where, LockdownAt):
            self.route = "direct" if where.source else "lockdown"
            if where.source:
                self.limit = lockdown.Limit()
            try:
                reader, writer = self._open_lockdown(record, where)
                self._start(reader, writer)
            except OpenError as e:
                self.settled()
                if self.limit is not None and self.limit.over and not isinstance(e, NotPaired):
                    raise OpenError("免回环直连 %d 秒内没建好隧道（%s）" % (self.limit.seconds, e)) from e
                raise
            except BaseException:
                self.settled()
                raise
        else:
            self.route = "RemotePairing"
            reader, writer = self._open_rppairing(record, where)
            self._start(reader, writer)

    def settled(self):
        """The tunnel answers, or won't be used: no time limit from here on."""
        if self.limit is not None:
            self.limit.end()

    def _open_lockdown(self, record, where):
        if record.lockdown is None:
            raise OpenError("这份配对没有 lockdown 记录")
        try:
            stream, self.heartbeat = lockdown.core_device_proxy(where.host, where.port, record.lockdown,
                                                                where.source, self.limit)
        except lockdown.NotPaired as e:
            log("device: %s" % e)
            raise NotPaired()
        except lockdown.HungUp as e:
            log("device: %s" % e)
            if where.source:
                # Direct, not the loopback hang-up LOCKDOWN_CLOSED names:
                # app.py falls back to the loopback routes on any OpenError.
                raise OpenError("直连 lockdownd 时连接被挂断：%s" % e)
            raise LockdownClosed(lockdown_closed())
        except lockdown.Refused as e:
            log("device: %s" % e)
            if where.source:
                raise OpenError("直连 lockdownd 被拒绝：%s" % e)
            links = netinfo.links()
            if links.mobile_only:
                log("device: on mobile data, not Wi-Fi (%s)" % links.summary())
                raise RefusedOnMobileData(refused_on_mobile_data(where.host, where.port))
            raise OpenError(LOCKDOWN_REFUSED % e)
        except socket.timeout:
            if where.source:
                raise OpenError("直连 lockdownd 超时")
            raise NoRoute(NO_ROUTE)
        except (lockdown.LockdownError, OSError) as e:
            raise OpenError("lockdown：%s" % e)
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
            raise OpenError("这份配对没有 RemotePairing 记录")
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
            raise OpenError("pair-verify：%s" % e)
        log("device: pair-verify ok")
        try:
            port = self.control.create_tcp_listener()
        except rppairing.VerifyError as e:
            self.control.close()
            raise OpenError("隧道监听：%s" % e)
        try:
            self.sock = socket.create_connection((host, port), timeout=15)
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.sock.settimeout(None)
            reader, writer = tls_psk.connect(self.sock, self.control.psk)
        except (OSError, tls_psk.TlsError) as e:
            self.control.close()
            raise OpenError("隧道端口 %d：%s" % (port, e))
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
                        raise OpenError("CDTunnel 回复缺少其标识")
                    n = int.from_bytes(got[8:10], "big")
                    if len(got) >= 10 + n:
                        info, rest = json.loads(got[10:10 + n]), got[10 + n:]
                        break
        except (tls_psk.TlsError, ValueError) as e:
            self.close()
            raise OpenError("CDTunnel：%s" % e)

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
            raise OpenError("CDTunnel 回复不完整：%s" % json.dumps(info)[:300])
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
        self.settled()
        if getattr(self, "sock", None) is not None:
            # First: on Darwin close() alone leaves `_read` blocked in recv,
            # and the connection open, until the device ends it.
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
        self.tunnel.settled()
        udid = self.properties.get("UniqueDeviceID")
        self.udid = udid if isinstance(udid, str) and udid else record.peer.udid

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
            raise OpenError("RSD：%s" % e)
        log("device: RSD lists %d services" % len(self.services))

    def close(self):
        self.tunnel.close()

    def port(self, names):
        for name in names:
            if name in self.services:
                return self.services[name]
        raise OpenError("设备不提供 %s（开发者模式未开启？）" % names[0])

    def connect(self, names):
        try:
            return self.tunnel.stack.connect(self.port(names))
        except TcpError as e:
            raise OpenError(str(e)) from e

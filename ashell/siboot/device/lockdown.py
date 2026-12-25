"""The lockdown route, for an imported pairing file that holds a lockdown
record (jitterbugpair, idevice_pair's "Lockdown", pymobiledevice3,
idevicepair: pairing/imported.py): lockdownd at 10.7.0.1:62078 through the
loopback, a session in TLS with the record's host certificate, then
CoreDeviceProxy, whose stream carries the same CDTunnel the RemotePairing
route opens (session.py). As SideInstaller's CoreDeviceProxy route
(DeviceConnection.connectCoreDeviceProxy, LockdownHeartbeat), on
jkcoxson/idevice's lockdown, core_device_proxy and heartbeat (MIT), with
pymobiledevice3's TLS settings.

* lockdownd sees siboot as a host on the network, as it sees everything the
  loopback hands back, and closes what such a host starts while nobody
  answers its heartbeat (a Marco about every 10 s, each answered with a
  Polo): CoreDeviceProxy hangs up right after TLS (SideInstaller #105,
  #107), and an open tunnel closes 6-9 s after its heartbeat stops. iOS
  keeps one heartbeat per pairing and a new one closes what was opened under
  the one before, so tunnels share one (`acquire`), and JIT starts no second
  one over RSD on this route (jit.py).
* From iOS 26.4 on, lockdownd hangs up at the first request on a connection
  that comes through a loopback VPN, however good the pairing (SideInstaller's
  NOTES.md, "iOS 26.4+: lockdownd hangs up on loopback connections"):
  HungUp. A RemotePairing file is what works there.
* Direct, without the loopback (`direct_socket`, app.py `_dial_direct`):
  an IPv4-mapped IPv6 socket bound to lo0 and sourced from this iPhone's
  Wi-Fi or Personal Hotspot bridge address reaches lockdownd itself
  (zhosix/ldprobe's way; QueryType proven on Ann's iPhone, iOS 27.0.1,
  2026-12-24, Wi-Fi and bridge100, with and without Surge). The
  RemotePairing service refuses the same trick on every port tried, so
  only this lockdown route goes direct, and only with a lockdown record.
  StartSession, TLS, CoreDeviceProxy and the RSD services direct are
  proven on a device (2026-12-24); the tunnel's AFC upload is not -- it
  went unanswered -- so a direct install uses the classic services
  instead (services.install_direct). A direct tunnel that doesn't open
  falls back to the loopback routes. Its setup is capped at DIRECT_LIMIT
  seconds (`Limit`, borrowed from upstream): a lockdownd that takes the
  connection and never answers is hung up on, not waited on."""

import os
import plistlib
import socket
import ssl
import struct
import tempfile
import threading

from .. import devicekind, state
from ..log import line as log
from .tls_psk import TlsError

PORT = 62078
CORE_DEVICE_PROXY = "com.apple.internal.devicecompute.CoreDeviceProxy"
HEARTBEAT = "com.apple.mobile.heartbeat"
LABEL = "siboot"
# A Marco comes about every 10 s: none for this long, and the heartbeat ended.
MARCO_WAIT = 45
# Darwin's <netinet6/in6.h>, which Python's socket module has no name for.
IPV6_BOUND_IF = 125
# With no VPN a connection opens at once or not at all: one that hangs is
# given up after DIRECT_WAIT seconds, and a tunnel that isn't up in
# DIRECT_LIMIT is hung up on (`Limit`).
DIRECT_WAIT, DIRECT_LIMIT = 2.5, 10


class LockdownError(Exception):
    pass


class NotPaired(LockdownError):
    """lockdownd doesn't know the record: made for another iPhone, or this one
    was erased or its computers' trust reset since (InvalidHostID)."""


class HungUp(LockdownError):
    """lockdownd closed the connection at its first request, as iOS 26.4 and
    later do through the loopback."""


class Refused(LockdownError):
    """Nothing listens on lockdownd's port: on mobile data alone, iOS refuses
    every connection the loopback carries."""


def pem(v):
    """A certificate or key of the record as PEM (some tools write a string)."""
    if isinstance(v, str):
        v = v.encode()
    if not isinstance(v, bytes) or not v:
        raise LockdownError("配对文件的 lockdown 记录不完整")
    return v.strip() + b"\n"


def context(record):
    """TLS as lockdownd speaks it, with the record's host certificate and key:
    every cipher at security level 0 (older tools signed their certificates
    with SHA-1), the device's certificate not checked (pymobiledevice3's
    create_ssl_context)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:!aNULL:!eNULL:@SECLEVEL=0")
    except ssl.SSLError:
        ctx.set_ciphers("ALL:!aNULL:!eNULL")
    ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    # load_cert_chain reads only a file: a private one, removed once read.
    os.makedirs(state.home(), exist_ok=True)
    fd, path = tempfile.mkstemp(prefix=".lockdown-", suffix=".pem", dir=state.home())
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(pem(record.get("HostCertificate")) + pem(record.get("HostPrivateKey")))
        try:
            ctx.load_cert_chain(path)
        except ssl.SSLError as e:
            raise LockdownError("配对文件的主机证书无法使用（%s）" % e) from e
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    return ctx


def direct_socket(source, port, timeout=DIRECT_WAIT):
    """A connected socket to this iPhone's own service on `port`, without
    the loopback: IPv4-mapped IPv6, bound to lo0, sourced from `source`
    (the Wi-Fi or bridge100 IPv4, netinfo.direct_sources_of), aimed at
    ::ffff:0.0.0.0 -- the shape lockdownd answers (module docstring)."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.IPPROTO_IPV6, getattr(socket, "IPV6_V6ONLY", 27), 0)
        # IPV6_BOUND_IF (Darwin): out through lo0, whatever the routes say,
        # so a VPN in the way (Surge) never sees it.
        s.setsockopt(socket.IPPROTO_IPV6, IPV6_BOUND_IF, socket.if_nametoindex("lo0"))
        s.bind(("::ffff:" + source, 0))
        s.settimeout(timeout)
        s.connect(("::ffff:0.0.0.0", port))
    except BaseException:
        s.close()
        raise
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s


class Limit:
    """Hangs up on the connections of a setup that isn't done in `seconds`.
    Nothing in the handshakes gives up by itself soon enough: an iPhone that
    takes the connection and never answers would hold up everything that
    needs it, the loopback included. It keeps a second descriptor of each
    connection (TLS takes a socket over), and shutting that one down ends
    them all (upstream's SetupLimit, for the direct tunnel)."""

    def __init__(self, seconds=DIRECT_LIMIT):
        self.seconds, self.over = seconds, False
        self.lock = threading.Lock()
        self.kept = []
        self.timer = threading.Timer(seconds, self._hang_up)
        self.timer.daemon = True
        self.timer.start()

    @staticmethod
    def _shut(sock):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def add(self, sock):
        kept = sock.dup()
        with self.lock:
            self.kept.append(kept)
            if self.over:
                self._shut(kept)

    def _hang_up(self):
        with self.lock:
            self.over = True
            for s in self.kept:
                self._shut(s)

    def end(self):
        """The setup is done, or won't be: its connections are left as they are."""
        self.timer.cancel()
        with self.lock:
            kept, self.kept = self.kept, []
        for s in kept:
            s.close()


class Conn:
    """A connection in lockdown's frames (a u32 BE length, then an XML
    plist), in TLS once `tls` was called."""

    def __init__(self, sock):
        self.sock = sock

    @classmethod
    def dial(cls, host, port, timeout=10, source=None, limit=None):
        """`source` (interface, IPv4): direct (`direct_socket`), `host`
        only naming it in errors; else through the loopback to `host`.
        `limit` (`Limit`) hangs the connection up if the setup overruns."""
        try:
            s = direct_socket(source[1], port, timeout) if source else \
                socket.create_connection((host, port), timeout=timeout)
        except (ConnectionRefusedError, ConnectionResetError) as e:
            raise Refused("%s:%d 拒绝了连接" % (host, port)) from e
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if limit is not None:
            limit.add(s)
        return cls(s)

    def tls(self, ctx):
        try:
            self.sock = ctx.wrap_socket(self.sock, server_side=False)
        except (ssl.SSLError, OSError) as e:
            raise LockdownError("与 lockdownd 的 TLS 连接：%s" % e) from e

    def send(self, value):
        body = plistlib.dumps(value, fmt=plistlib.FMT_XML)
        self.sock.sendall(struct.pack(">I", len(body)) + body)

    def _exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise EOFError("连接已关闭")
            buf += chunk
        return bytes(buf)

    def recv(self):
        n = struct.unpack(">I", self._exact(4))[0]
        if n == 0 or n > 16 << 20:
            raise LockdownError("plist 长度不对：%d" % n)
        try:
            d = plistlib.loads(self._exact(n))
        except plistlib.InvalidFileException as e:
            raise LockdownError(str(e)) from e
        if not isinstance(d, dict):
            raise LockdownError("lockdownd 的回复不是字典")
        return d

    def request(self, value):
        self.send(value)
        return self.recv()

    def hang_up(self):
        """Ends the connection for a thread that's reading from it, which then
        closes it. Closed from here as well, right after, Darwin's poll()
        often doesn't return in that thread: it stayed until its timeout
        (45 s), on a descriptor another connection could have by then."""
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except (OSError, ValueError):
            pass

    def close(self):
        self.hang_up()
        try:
            self.sock.close()
        except OSError:
            pass


class Client:
    """A lockdown session with a pairing file's lockdown record (`record`, a
    dictionary)."""

    def __init__(self, conn, host, record, ctx, source=None, limit=None):
        self.conn, self.host, self.record, self.ctx, self.source = conn, host, record, ctx, source
        self.limit = limit

    @classmethod
    def open(cls, host, port, record, source=None, limit=None):
        ctx = context(record)
        conn = Conn.dial(host, port, source=source, limit=limit)
        try:
            try:
                kind = conn.request({"Label": LABEL, "Request": "QueryType"})
            except (EOFError, ConnectionError) as e:
                raise HungUp("lockdownd hung up at the first request (%s)" % e) from e
            except socket.timeout as e:
                raise LockdownError("lockdownd 没有回复") from e
            if kind.get("Type") != "com.apple.mobile.lockdown":
                raise LockdownError("%s:%d 不是 lockdownd（%r）" % (host, port, kind.get("Type")))
            try:
                reply = conn.request({"Label": LABEL, "Request": "StartSession", "HostID": record.get("HostID"),
                                      "SystemBUID": record.get("SystemBUID")})
            except (EOFError, ConnectionError) as e:
                raise HungUp("lockdownd hung up at StartSession (%s)" % e) from e
            error = reply.get("Error")
            if error == "InvalidHostID":
                raise NotPaired(devicekind.this_spaced() + "不认识这个配对文件（InvalidHostID）")
            if error:
                raise LockdownError("lockdownd 拒绝了会话：%s" % error)
            if reply.get("EnableSessionSSL") is True:
                conn.tls(ctx)
        except (OSError, EOFError) as e:
            conn.close()
            raise LockdownError("lockdownd：%s" % (e or type(e).__name__)) from e
        except BaseException:
            conn.close()
            raise
        return cls(conn, host, record, ctx, source, limit)

    def start_service(self, name):
        """(port, in TLS) for the service `name`."""
        try:
            reply = self.conn.request({"Label": LABEL, "Request": "StartService", "Service": name})
        except (OSError, EOFError) as e:
            raise LockdownError("lockdownd，启动 %s 时：%s" % (name, e)) from e
        if reply.get("Error"):
            raise LockdownError("lockdownd 没有启动 %s：%s" % (name, reply["Error"]))
        port = reply.get("Port")
        if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
            raise LockdownError("lockdownd 启动了 %s，但没有给出端口" % name)
        return port, reply.get("EnableServiceSSL") is True

    def dial_service(self, name, timeout=15):
        """(socket, in TLS) for the service `name`, connected; the caller
        starts TLS."""
        port, tls = self.start_service(name)
        try:
            # A service port is reached the way lockdownd was: direct
            # sessions dial direct, loopback sessions through the loopback.
            sock = direct_socket(self.source[1], port, timeout) if self.source else \
                socket.create_connection((self.host, port), timeout=timeout)
        except OSError as e:
            raise LockdownError("%s（端口 %d）：%s" % (name, port, e)) from e
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self.limit is not None:
            self.limit.add(sock)
        return sock, tls

    def close(self):
        self.conn.close()


class TlsStream:
    """TLS on `sock` through memory buffers, so the tunnel's two threads may
    read and write it at once (one SSLSocket must not be used so): `read()`
    and `write()` as tls_psk's reader and writer have them, TlsError when the
    stream ends. Bytes leave in the order TLS made them: they are taken and
    sent under one lock."""

    def __init__(self, sock, ctx):
        self.sock = sock
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.incoming, self.outgoing, server_side=False)
        self.lock = threading.Lock()        # the TLS state
        self.send_lock = threading.Lock()   # the socket's sending side
        while True:
            try:
                self.tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                self._flush()
                self._fill()
            except ssl.SSLError as e:
                raise TlsError(str(e)) from e
        self._flush()

    def _fill(self):
        try:
            data = self.sock.recv(65536)
        except OSError as e:
            raise TlsError(str(e) or "连接已关闭") from e
        if not data:
            raise TlsError("连接已关闭")
        self.incoming.write(data)

    def _flush(self):
        with self.send_lock:
            with self.lock:
                data = self.outgoing.read()
            if data:
                try:
                    self.sock.sendall(data)
                except OSError as e:
                    raise TlsError(str(e)) from e

    def read(self):
        """The next application data. Raises TlsError."""
        while True:
            with self.lock:
                try:
                    data = self.tls.read(65536)
                except ssl.SSLWantReadError:
                    data = None
                except ssl.SSLZeroReturnError:
                    data = b""
                except ssl.SSLError as e:
                    raise TlsError(str(e)) from e
            if self.outgoing.pending:
                self._flush()
            if data is None:
                self._fill()
                continue
            if not data:
                raise TlsError("the device closed the tunnel")
            return data

    def write(self, data):
        with self.lock:
            try:
                self.tls.write(data)
            except ssl.SSLError as e:
                raise TlsError(str(e)) from e
        self._flush()


class PlainStream:
    """A service lockdownd started without TLS, read and written as TlsStream."""

    def __init__(self, sock):
        self.sock = sock

    def read(self):
        try:
            data = self.sock.recv(65536)
        except OSError as e:
            raise TlsError(str(e) or "连接已关闭") from e
        if not data:
            raise TlsError("连接已关闭")
        return data

    def write(self, data):
        try:
            self.sock.sendall(data)
        except OSError as e:
            raise TlsError(str(e)) from e


# --- the heartbeat --------------------------------------------------------------------

class Heartbeat:
    """lockdownd's heartbeat for one pairing, answered on a thread of its own:
    each Marco gets a Polo, until `stop` or the iPhone goes to sleep."""

    def __init__(self, conn, key):
        self.conn, self.key, self.users = conn, key, 1
        self.answered, self.ended, self.stopping = threading.Event(), threading.Event(), threading.Event()
        threading.Thread(target=self._run, daemon=True, name="lockdown-heartbeat").start()

    @classmethod
    def start(cls, client, key):
        sock, tls = client.dial_service(HEARTBEAT)
        conn = Conn(sock)
        try:
            if tls:
                conn.tls(client.ctx)
            conn.sock.settimeout(MARCO_WAIT)
        except BaseException:
            conn.close()
            raise
        return cls(conn, key)

    def answering(self):
        return self.answered.is_set() and not self.ended.is_set() and not self.stopping.is_set()

    def _run(self):
        try:
            while not self.stopping.is_set():
                d = self.conn.recv()
                if d.get("Command") == "SleepyTime":
                    log("lockdown: the iPhone goes to sleep; its heartbeat ends")
                    return
                if "Interval" in d or d.get("Command") == "Marco":
                    self.conn.send({"Command": "Polo"})
                    self.answered.set()
        except Exception as e:
            if not self.stopping.is_set():
                log("lockdown: the heartbeat ended (%s). iOS closes the tunnel within seconds without it; another "
                    "app with this pairing file (SideStore, StikDebug) starting its own ends this one" %
                    (e or type(e).__name__))
        finally:
            self.ended.set()
            self.conn.close()

    def stop(self):
        self.stopping.set()
        self.conn.hang_up()         # `_run` closes it


_beats = {}
_beats_lock = threading.Lock()


def acquire(client):
    """The heartbeat a new tunnel opens under: the one answering this iPhone
    for this pairing already, else a new one, once its first Marco is
    answered (iOS sends one at once). None when it doesn't start: the tunnel
    is tried without it, and says what fails then."""
    # Direct tunnels share one heartbeat whichever source address opened
    # them (Wi-Fi or hotspot): iOS keeps one per pairing anyway.
    key = ("direct" if client.source else client.host, client.record.get("HostID"))
    with _beats_lock:
        beat = _beats.get(key)
        if beat is not None and beat.answering():
            beat.users += 1
            log("lockdown: this tunnel opens under the heartbeat already answering")
            return beat
        if beat is not None:
            beat.stop()
            del _beats[key]
        try:
            beat = Heartbeat.start(client, key)
        except (LockdownError, OSError) as e:
            log("lockdown: the heartbeat didn't start (%s); trying without it" % e)
            return None
        _beats[key] = beat
    if not beat.answered.wait(5):
        log("lockdown: no Marco from the iPhone within 5 s; trying anyway")
    return beat


def release(beat):
    """Lets go of a heartbeat from `acquire`: stopped with the last tunnel
    open under it."""
    if beat is None:
        return
    with _beats_lock:
        beat.users -= 1
        if beat.users > 0:
            return
        if _beats.get(beat.key) is beat:
            del _beats[beat.key]
    beat.stop()


def core_device_proxy(host, port, record, source=None, limit=None):
    """(stream, heartbeat): CoreDeviceProxy's stream, in TLS when lockdownd
    says so, and the heartbeat it is open under (release it once the tunnel
    closes). Raises LockdownError (NotPaired, HungUp, Refused among them).
    `source`: direct (Conn.dial), every connection of the session alike --
    lockdownd, the heartbeat, CoreDeviceProxy itself."""
    client = Client.open(host, port, record, source, limit)
    try:
        beat = acquire(client)
        try:
            sock, tls = client.dial_service(CORE_DEVICE_PROXY)
            try:
                stream = TlsStream(sock, client.ctx) if tls else PlainStream(sock)
            except TlsError as e:
                sock.close()
                raise LockdownError("CoreDeviceProxy 关闭了连接（%s）：没有应用回复 lockdownd 的心跳，"
                                    "或另一个使用此配对文件的应用接管了它" % e) from e
            sock.settimeout(None)
        except BaseException:
            release(beat)
            raise
    finally:
        client.close()
    return stream, beat

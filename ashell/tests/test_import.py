"""Pairing files imported from a computer (below iOS 27): what a file holds,
the pairing siboot connects with and the order of its routes, the lockdown
route against a stand-in lockdownd (TLS with the record's host certificate,
the heartbeat, CoreDeviceProxy's CDTunnel), what apps are given, and the
personalized disk image JIT mounts on iOS 17 to 26.3."""

import base64
import datetime
import json
import os
import plistlib
import socket
import ssl
import struct
import sys
import threading
import time
import unittest
import uuid
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402  (a scratch SIBOOT_HOME)
from siboot import app as app_mod, ashell, catalog, crypto, handoff, state  # noqa: E402
from siboot.device import jit, lockdown, services, session  # noqa: E402
from siboot.pairing import flow, identity, imported, netinfo, verify  # noqa: E402
from test_siboot import Afc  # noqa: E402

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

RSD_PORT = 58783
UDID = "00008101-000A1B2C3D4E5F60"


def _key():
    return rsa.generate_private_key(65537, 2048, crypto.BACKEND)


def _cert(name, key, issuer=None, issuer_key=None, digest=None):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.utcnow()
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer else subject)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True))
    return b.sign(issuer_key or key, digest or hashes.SHA256(), crypto.BACKEND)


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def _pem_key(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())


class Keys:
    """A pair record's certificates as libimobiledevice makes them: a root,
    and the host's and the device's certificates it signed."""

    def __init__(self, digest=None):
        self.root_key, self.host_key, self.device_key = _key(), _key(), _key()
        self.root = _cert("Root", self.root_key)
        self.host = _cert("Host", self.host_key, self.root, self.root_key, digest)
        self.device = _cert("Device", self.device_key, self.root, self.root_key)
        self.host_id, self.buid = str(uuid.uuid4()).upper(), str(uuid.uuid4()).upper()

    def record(self, udid=UDID):
        d = {"HostCertificate": _pem(self.host), "HostPrivateKey": _pem_key(self.host_key),
             "RootCertificate": _pem(self.root), "RootPrivateKey": _pem_key(self.root_key),
             "DeviceCertificate": _pem(self.device), "HostID": self.host_id, "SystemBUID": self.buid,
             "WiFiMACAddress": "a4:c3:61:00:00:01", "EscrowBag": bytes(32)}
        if udid:
            d["UDID"] = udid
        return d


KEYS = Keys()


def remote_keys():
    host = identity.HostIdentity.generate()
    return host, host.base_dict()


def as_file(d):
    return plistlib.dumps(d, fmt=plistlib.FMT_XML)


class Frames:
    """lockdown's frames (u32 BE length, XML plist) on a socket, plain or TLS."""

    def __init__(self, sock):
        self.sock = sock

    def exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise EOFError("closed")
            buf += chunk
        return buf

    def recv(self):
        return plistlib.loads(self.exact(struct.unpack(">I", self.exact(4))[0]))

    def send(self, d):
        body = plistlib.dumps(d, fmt=plistlib.FMT_XML)
        self.sock.sendall(struct.pack(">I", len(body)) + body)


class MockLockdownd(threading.Thread):
    """lockdownd as far as CoreDeviceProxy's first packet. Each lockdown
    connection: QueryType, StartSession (TLS, the host certificate checked
    against the record's root), StartService for the heartbeat (a Marco, a
    Polo awaited) and CoreDeviceProxy (the CDTunnel handshake), each service
    on a port of its own in TLS. `hang_up`: closed at the first request, as
    iOS 26.4 does through the loopback."""

    def __init__(self, keys, hang_up=False):
        super().__init__(daemon=True)
        self.hang_up = hang_up
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.client_certs, self.started, self.polos, self.packets, self.errors = [], [], 0, [], []
        self.lock = threading.Lock()
        if keys is not None:
            self.trust(keys)

    def trust(self, keys):
        """Opens sessions with `keys` (a Keys) from then on."""
        self.keys = keys
        d = helpers.scratch("lockdownd")
        cert, key = os.path.join(d, "device.pem"), os.path.join(d, "device.key")
        with open(cert, "wb") as f:
            f.write(_pem(keys.device))
        with open(key, "wb") as f:
            f.write(_pem_key(keys.device_key))
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.ctx.verify_mode = ssl.CERT_REQUIRED
        self.ctx.load_verify_locations(cadata=_pem(keys.root).decode())

    def run(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.guard, args=(self.session, conn), daemon=True).start()

    def guard(self, f, *args):
        try:
            f(*args)
        except (EOFError, ConnectionError, ssl.SSLError, OSError):
            pass
        except Exception as e:      # the test reports it
            self.errors.append(e)

    def session(self, conn):
        frames = Frames(conn)
        q = frames.recv()
        if self.hang_up:
            conn.close()
            return
        assert q["Request"] == "QueryType", q
        frames.send({"Request": "QueryType", "Result": "Success", "Type": "com.apple.mobile.lockdown"})
        s = frames.recv()
        assert s["Request"] == "StartSession", s
        if s["HostID"] != self.keys.host_id or s["SystemBUID"] != self.keys.buid:
            frames.send({"Request": "StartSession", "Error": "InvalidHostID"})
            conn.close()
            return
        frames.send({"Request": "StartSession", "SessionID": "S", "EnableSessionSSL": True})
        tls = self.ctx.wrap_socket(conn, server_side=True)
        with self.lock:
            self.client_certs.append(tls.getpeercert(binary_form=True))
        frames = Frames(tls)
        while True:
            r = frames.recv()
            assert r["Request"] == "StartService", r
            name = r["Service"]
            with self.lock:
                self.started.append(name)
            listener = socket.create_server(("127.0.0.1", 0))
            serve = {lockdown.HEARTBEAT: self.heartbeat, lockdown.CORE_DEVICE_PROXY: self.proxy}[name]
            threading.Thread(target=self.guard, args=(serve, listener), daemon=True).start()
            frames.send({"Request": "StartService", "Service": name, "Port": listener.getsockname()[1],
                         "EnableServiceSSL": True})

    def accept(self, listener):
        raw, _ = listener.accept()
        listener.close()
        return self.ctx.wrap_socket(raw, server_side=True)

    def heartbeat(self, listener):
        frames = Frames(self.accept(listener))
        while True:
            frames.send({"Command": "Marco", "Interval": 10})
            if frames.recv().get("Command") == "Polo":
                with self.lock:
                    self.polos += 1
            time.sleep(0.2)

    def proxy(self, listener):
        tls = self.accept(listener)
        got = _until(tls, lambda b: len(b) >= 10 and len(b) >= 10 + int.from_bytes(b[8:10], "big"))
        assert got[:8] == b"CDTunnel"
        assert json.loads(got[10:])["type"] == "clientHandshakeRequest"
        reply = json.dumps({"clientParameters": {"address": "fd00::2", "mtu": 1280}, "serverAddress": "fd00::1",
                            "serverRSDPort": RSD_PORT, "type": "serverHandshakeResponse"}).encode()
        tls.sendall(b"CDTunnel" + len(reply).to_bytes(2, "big") + reply)
        packet = _until(tls, lambda b: len(b) >= 40 and len(b) >= 40 + int.from_bytes(b[4:6], "big"))
        with self.lock:
            self.packets.append(packet)
        while tls.recv(4096):
            pass

    def stop(self):
        self.listener.close()


def _until(sock, enough):
    """What `sock` sends until `enough` of it came; EOFError if it closes first."""
    got = b""
    while not enough(got):
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("closed")
        got += chunk
    return got


def first_packet(t, d, n=1):
    """Has the tunnel send a SYN to RSD, and waits for the stand-in to see it."""
    threading.Thread(target=lambda: _try(lambda: t.stack.connect(RSD_PORT)), daemon=True).start()
    for _ in range(100):
        if len(d.packets) >= n or d.errors:
            break
        time.sleep(0.05)
    return d.packets[n - 1] if len(d.packets) >= n else None


def _try(f):
    try:
        f()
    except Exception:
        pass


class Ios(unittest.TestCase):
    def tearDown(self):
        os.environ.pop("SIBOOT_IOS", None)

    def test_darwin_to_ios(self):
        os.environ.pop("SIBOOT_IOS", None)
        u = lambda release: mock.patch.object(os, "uname", return_value=os.uname_result(
            ("Darwin", "iPhone", release, "", "iPhone14,2")))
        for release, want in (("23.4.0", (17, 4)), ("24.5.0", (18, 5)), ("25.3.0", (26, 3)), ("25.4.0", (26, 4)),
                              ("26.1.0", (27, 1)), ("27.3.0", (27, 3))):
            with u(release):
                self.assertEqual(ashell.ios_version(), want, release)
        with u("27.3.0"):
            self.assertEqual(ashell.about_device(), "iPhone14,2, iOS 27.3", "the log's first line")
        with mock.patch.object(os, "uname", return_value=os.uname_result(("Linux", "h", "6.1", "", "x"))):
            self.assertIsNone(ashell.ios_version())

    def test_what_follows_from_it(self):
        os.environ["SIBOOT_IOS"] = "26.3"
        self.assertEqual(ashell.ios_text(), "26.3")
        self.assertFalse(flow.can_self_pair())
        self.assertTrue(flow.lockdown_works())
        os.environ["SIBOOT_IOS"] = "26.4"
        self.assertFalse(flow.can_self_pair())
        self.assertFalse(flow.lockdown_works())
        os.environ["SIBOOT_IOS"] = "27.0"
        self.assertTrue(flow.can_self_pair())


class Files(unittest.TestCase):
    def setUp(self):
        flow.forget()

    def tearDown(self):
        flow.forget()
        os.environ.pop("SIBOOT_IOS", None)

    def test_what_a_file_holds(self):
        host, remote = remote_keys()
        k = imported.kind_of(as_file(remote))
        self.assertEqual((k.remote, k.lockdown, k.udid), (True, False, ""))
        k = imported.kind_of(as_file(KEYS.record()))
        self.assertEqual((k.remote, k.lockdown, k.udid), (False, True, UDID))
        both = dict(KEYS.record(), **remote)
        k = imported.kind_of(plistlib.dumps(both, fmt=plistlib.FMT_BINARY))
        self.assertTrue(k.remote and k.lockdown)
        self.assertEqual(k.records(), "RemotePairing 和 lockdown")
        # A key pair that doesn't agree, a short key, a record without its certificates: not usable.
        wrong = dict(remote, public_key=crypto.ed25519_public(os.urandom(32)))
        self.assertFalse(imported.kind_of(as_file(wrong)).usable)
        self.assertFalse(imported.kind_of(as_file(dict(remote, private_key=b"short"))).usable)
        partial = KEYS.record()
        del partial["DeviceCertificate"]
        self.assertFalse(imported.kind_of(as_file(partial)).usable)
        for junk in (b"", b"not a plist", as_file(["a list"]), b"x" * (imported.MOST + 1)):
            self.assertFalse(imported.kind_of(junk).usable)
        with self.assertRaises(ValueError) as e:
            imported.save(b"hello", "notes.txt")
        self.assertIn("notes.txt", str(e.exception))

    def test_an_import_replaces_the_pairing_and_pairing_itself_replaces_the_import(self):
        own = identity.PairingRecord(identity.HostIdentity.generate(), identity.Peer("U", "I", "Mine", "iPhone17,1"))
        state.write_private(flow.record_path(), own.to_xml())
        self.assertIsNone(flow.load_record().imported)
        flow.import_file(as_file(KEYS.record()), "iPhone.mobiledevicepairing")
        self.assertFalse(os.path.exists(flow.record_path()))
        r = flow.load_record()
        self.assertEqual((r.imported, r.host, r.peer.udid), ("iPhone.mobiledevicepairing", None, UDID))
        self.assertEqual(r.lockdown["HostID"], KEYS.host_id)
        self.assertNotIn("public_key", r.lockdown)
        flow.forget()
        self.assertIsNone(flow.load_record())
        self.assertIsNone(imported.name())

    def test_routes(self):
        host, remote = remote_keys()
        flow.import_file(as_file(dict(KEYS.record(), **remote)), "both.plist")
        r = flow.load_record()
        self.assertEqual(r.host.identifier, remote["identifier"])
        os.environ["SIBOOT_IOS"] = "18.5"
        self.assertEqual(flow.routes(r), [flow.LOCKDOWN, flow.REMOTE])
        os.environ["SIBOOT_IOS"] = "26.4"
        self.assertEqual(flow.routes(r), [flow.REMOTE, flow.LOCKDOWN])
        flow.import_file(as_file(KEYS.record()), "lockdown.plist")
        self.assertEqual(flow.routes(flow.load_record()), [flow.LOCKDOWN])
        flow.import_file(as_file(remote), "remote.plist")
        self.assertEqual(flow.routes(flow.load_record()), [flow.REMOTE])

    def test_what_apps_are_given(self):
        host, remote = remote_keys()
        no_udid = KEYS.record(udid=None)
        flow.import_file(as_file(dict(no_udid, **remote)), "pair.plist")
        r = flow.load_record()
        handed = plistlib.loads(r.handed_over("00008101-STAMPED"))
        self.assertEqual(handed["UDID"], "00008101-STAMPED", "minimuxer needs the UDID")
        self.assertEqual(handed["identifier"], remote["identifier"])
        lockdown_xml, remote_xml = r.split("00008101-STAMPED")
        self.assertEqual(set(plistlib.loads(remote_xml)), set(identity.REMOTE_KEYS))
        self.assertNotIn("public_key", plistlib.loads(lockdown_xml))
        self.assertEqual(plistlib.loads(lockdown_xml)["UDID"], "00008101-STAMPED")
        # A file that names its UDID goes as it came.
        flow.import_file(as_file(KEYS.record()), "pair.plist")
        self.assertEqual(flow.load_record().handed_over("other"), as_file(KEYS.record()))


class LockdownRoute(unittest.TestCase):
    def setUp(self):
        self.mocks = []

    def tearDown(self):
        for d in self.mocks:
            d.stop()

    def lockdownd(self, keys=KEYS, **kw):
        d = MockLockdownd(keys, **kw)
        d.start()
        self.mocks.append(d)
        return d

    @staticmethod
    def record(keys=KEYS):
        return identity.PairingRecord(None, identity.Peer(udid=UDID), lockdown=keys.record(), imported="p.plist")

    def test_the_tunnel_through_lockdownd(self):
        d = self.lockdownd()
        t = session.Tunnel(self.record(), session.LockdownAt("127.0.0.1", d.port))
        try:
            self.assertEqual((t.route, t.rsd_port), ("lockdown", RSD_PORT))
            p = first_packet(t, d)
            self.assertEqual(d.errors, [])
            self.assertIsNotNone(p)
            self.assertEqual(socket.inet_ntop(socket.AF_INET6, p[24:40]), "fd00::1")
            self.assertEqual(int.from_bytes(p[42:44], "big"), RSD_PORT)
            self.assertEqual(d.client_certs, [KEYS.host.public_bytes(serialization.Encoding.DER)])
            self.assertEqual(d.started, [lockdown.HEARTBEAT, lockdown.CORE_DEVICE_PROXY], "the heartbeat first")
            self.assertGreaterEqual(d.polos, 1)
        finally:
            t.close()
        self.assertEqual(lockdown._beats, {}, "the heartbeat stops with its last tunnel")
        for _ in range(40):
            if not any(th.name == "lockdown-heartbeat" for th in threading.enumerate()):
                break
            time.sleep(0.05)
        self.assertFalse(any(th.name == "lockdown-heartbeat" for th in threading.enumerate()),
                         "its thread ends too (on Darwin close() alone leaves it blocked)")

    def test_two_tunnels_share_one_heartbeat(self):
        # iOS keeps one per pairing: a second would close what the first opened.
        d = self.lockdownd()
        where = session.LockdownAt("127.0.0.1", d.port)
        first = session.Tunnel(self.record(), where)
        second = session.Tunnel(self.record(), where)
        try:
            self.assertEqual(d.started.count(lockdown.HEARTBEAT), 1)
            self.assertIs(first.heartbeat, second.heartbeat)
            first.close()
            self.assertTrue(second.heartbeat.answering())
            self.assertIsNotNone(first_packet(second, d))
        finally:
            first.close()
            second.close()
        self.assertEqual(lockdown._beats, {})

    def test_a_record_lockdownd_does_not_know(self):
        d = self.lockdownd(Keys())
        with self.assertRaises(session.NotPaired):
            session.Tunnel(self.record(), session.LockdownAt("127.0.0.1", d.port))

    def test_lockdownd_hangs_up_from_ios_26_4(self):
        d = self.lockdownd(hang_up=True)
        with self.assertRaises(session.LockdownClosed) as e:
            session.Tunnel(self.record(), session.LockdownAt("127.0.0.1", d.port))
        self.assertIn("with no VPN", str(e.exception), "the way out: not a new file")

    def test_nothing_listens(self):
        s = socket.create_server(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        with self.assertRaises(session.OpenError) as e:
            session.Tunnel(self.record(), session.LockdownAt("127.0.0.1", port))
        self.assertIn("refused", str(e.exception))

    def test_older_tools_sha1_certificates_load(self):
        try:
            keys = Keys(hashes.SHA1())
        except Exception as e:      # cryptography refusing to sign with SHA-1
            if "sha1" not in str(e).lower():
                raise
            self.skipTest("this cryptography won't sign with SHA-1: %s" % e)
        try:
            lockdown.context(keys.record())
        except lockdown.LockdownError as e:
            self.fail("a SHA-1 host certificate was refused: %s" % e)


class Sessions(unittest.TestCase):
    """The app tries the likeliest route, then the other."""

    def setUp(self):
        flow.forget()
        host, remote = remote_keys()
        flow.import_file(as_file(dict(KEYS.record(), **remote)), "both.plist")
        self.app = app_mod.App()

    def tearDown(self):
        flow.forget()
        os.environ.pop("SIBOOT_IOS", None)

    def dial(self, fails):
        tried = []

        def fake(record, where):
            way = flow.LOCKDOWN if isinstance(where, session.LockdownAt) else flow.REMOTE
            tried.append(way)
            if way in fails:
                raise fails[way]
            return way

        with mock.patch.object(session, "Session", fake), \
                mock.patch.object(session, "endpoint", lambda progress: ("10.7.0.1", 49152)):
            try:
                return self.app._open_session(flow.load_record()), tried
            except Exception as e:
                return e, tried

    def test_below_26_4_lockdown_then_remote(self):
        os.environ["SIBOOT_IOS"] = "26.1"
        got, tried = self.dial({flow.LOCKDOWN: session.NotPaired()})
        self.assertEqual((got, tried), (flow.REMOTE, [flow.LOCKDOWN, flow.REMOTE]))

    def test_the_first_routes_failure_is_reported(self):
        os.environ["SIBOOT_IOS"] = "26.4"
        refused = session.OpenError("pair-verify: refused")
        got, tried = self.dial({flow.REMOTE: refused, flow.LOCKDOWN: session.LockdownClosed("hung up")})
        self.assertEqual((got, tried), (refused, [flow.REMOTE, flow.LOCKDOWN]))

    def test_no_route_ends_it(self):
        os.environ["SIBOOT_IOS"] = "26.1"
        got, tried = self.dial({flow.LOCKDOWN: session.NoRoute("no loopback")})
        self.assertIsInstance(got, session.NoRoute)
        self.assertEqual(tried, [flow.LOCKDOWN])


class Page(unittest.TestCase):
    def setUp(self):
        flow.forget()
        self.app = app_mod.App()

    def tearDown(self):
        flow.forget()
        os.environ.pop("SIBOOT_IOS", None)

    def test_import_from_the_page(self):
        os.environ["SIBOOT_IOS"] = "18.5"
        s = self.app.snapshot()
        self.assertEqual((s["self_pair"], s["this_ios"]), (False, "18.5"))
        with self.assertRaises(app_mod.Failure) as e:
            self.app.pair_again()
        self.assertIn("iOS 18.5 can't pair with itself", str(e.exception))
        self.assertEqual(e.exception.guide, app_mod.IMPORT_GUIDE)
        with self.assertRaises(app_mod.Failure):
            self.app.import_pairing("x.plist", base64.b64encode(b"nope").decode())
        self.app.i["device"]["vpn"] = False
        said = self.app.import_pairing("iPhone.mobiledevicepairing",
                                       base64.b64encode(as_file(KEYS.record(udid=None))).decode())
        self.assertEqual(said, "Lockdown needs Wi-Fi or Personal Hotspot to verify")
        d = self.app.snapshot()["device"]
        self.assertEqual((d["paired"], d["imported"]), (True, "iPhone.mobiledevicepairing"))
        self.assertIs(d["vpn"], False, "Loopback's state stays: the Turn on Loopback card with it")
        verify.mark(flow.load_record(), verify.LOCKDOWN, verify.VERIFIED, UDID)
        f = self.app.export_pairing()
        self.assertEqual(f["name"], "iPhone.plist")
        self.assertEqual(plistlib.loads(base64.b64decode(f["data"]))["UDID"], UDID)
        self.app.forget_pairing()
        self.assertEqual(self.app.snapshot()["device"]["imported"], "")
        self.assertIsNone(flow.load_record())

    def test_what_an_import_says_and_forgets(self):
        """A file with a lockdown record needs no VPN; one without connects
        through Loopback. What didn't open with the file before may with this
        one, and iOS is asked for the local network, which pairing would do."""
        os.environ["SIBOOT_IOS"] = "26.4"
        asked = threading.Event()
        session.direct_ended(False, [session.DirectAt("en0", "192.168.1.20", 62078)])
        with mock.patch.object(flow, "ask_local_network", asked.set):
            said = self.app.import_pairing("old.plist", base64.b64encode(as_file(KEYS.record())).decode())
            self.assertTrue(asked.wait(2))
            self.assertIn("Lockdown needs Wi-Fi or Personal Hotspot to verify", said)
            self.assertFalse(session.direct_failed([session.DirectAt("en0", "192.168.1.20", 62078)]))
            d = self.app.snapshot()["device"]
            self.assertEqual((d["direct"], d["backup"]), (True, False), "the loopback takes no lockdown record here")
            _, remote = remote_keys()
            said = self.app.import_pairing("remote.plist", base64.b64encode(as_file(remote)).decode())
            self.assertIn("RemotePairing needs Loopback on to verify", said)
            d = self.app.snapshot()["device"]
            self.assertEqual((d["direct"], d["backup"]), (False, True))
            self.app.import_pairing("both.plist", base64.b64encode(as_file(dict(KEYS.record(), **remote))).decode())
            d = self.app.snapshot()["device"]
            self.assertEqual((d["direct"], d["backup"]), (True, True))

    def test_from_ios_27_pairing_itself_stays(self):
        os.environ["SIBOOT_IOS"] = "27.2"
        self.assertTrue(self.app.snapshot()["self_pair"])
        self.assertEqual(app_mod.not_paired(), app_mod.NO_DEVICE)


class Verify(unittest.TestCase):
    """Ann: another iPhone's pairing file must never read as direct
    available. Each record is verified on this iPhone, proved another's, or
    still to verify -- and a network that proves nothing is never the
    second of those."""

    OTHER = "00008140-000A1B2C3D4E5F60"

    def setUp(self):
        flow.forget()
        verify.restore(None)        # no yardstick UDID from an earlier test
        self.app = app_mod.App()
        self.ways = [session.DirectAt("en0", "192.168.1.20", 62078)]
        self.lockdown = (verify.PENDING, "")
        self.remote = (verify.PENDING, "")
        self.stack = []
        for owner, name, value in (
                (flow, "ask_local_network", lambda: True),
                (session, "direct_endpoints", lambda: self.ways),
                (session, "verify_lockdown", lambda record: self.lockdown),
                (session, "verify_remote", lambda record: self.remote),
                (netinfo, "links", lambda: netinfo.Links(wifi=bool(self.ways), mobile=not self.ways))):
            patch = mock.patch.object(owner, name, value)
            patch.start()
            self.stack.append(patch)

    def tearDown(self):
        for patch in reversed(self.stack):
            patch.stop()
        flow.forget()

    def bring(self, d, name="iPhone.plist"):
        return self.app.import_pairing(name, base64.b64encode(as_file(d)).decode())

    def device(self):
        return self.app.snapshot()["device"]

    def test_a_file_for_another_iphone_is_refused_on_the_spot(self):
        verify.remember_device(UDID)
        said = self.bring(KEYS.record(udid=self.OTHER), "theirs.plist")
        self.assertIn("not for this iPhone", said)
        self.assertEqual(self.app.pop_import_notice(), {"kind": "not_this_iphone"})
        self.assertIsNone(flow.load_record(), "not imported, nothing replaced")

    def test_verified_on_import_over_wifi(self):
        self.lockdown = (verify.VERIFIED, UDID)
        _, remote = remote_keys()
        with mock.patch.object(app_mod, "log") as logged:
            said = self.bring(dict(KEYS.record(udid=None), **remote))
        lines = [c.args[0] for c in logged.call_args_list
                 if c.args and str(c.args[0]).startswith("pairing: imported")]
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("lockdown=verified remote=pending", lines[0])
        self.assertIn("said: Pairing file verified and imported", lines[0])
        # Ann: Lockdown verified is enough -- RemotePairing still to
        # verify is not mentioned, the toast stays short.
        self.assertEqual(said, "Pairing file verified and imported")
        d = self.device()
        self.assertEqual(d["verification"], {"lockdown": "verified", "remote": "pending"})
        self.assertEqual((d["udid"], d["reach"]), (UDID, "direct"))
        # Kept across a restart, bound to this record.
        self.assertEqual(app_mod.App().snapshot()["device"]["verification"]["lockdown"], "verified")

    def test_refused_on_import_puts_the_old_pairing_back(self):
        self.lockdown = (verify.VERIFIED, UDID)
        self.bring(KEYS.record(), "mine.plist")
        self.lockdown = (verify.REFUSED, "")
        theirs = dict(KEYS.record(udid=None), HostID=str(uuid.uuid4()).upper())
        said = self.bring(theirs, "theirs.plist")
        self.assertEqual(said, app_mod.NOT_THIS_IPHONE)
        self.assertEqual(self.app.pop_import_notice(), {"kind": "not_this_iphone"})
        d = self.device()
        self.assertEqual((d["imported"], d["verification"]["lockdown"]), ("mine.plist", "verified"))

    def test_refused_with_no_old_pairing_is_kept_and_reads_unusable(self):
        self.lockdown = (verify.REFUSED, "")
        self.bring(KEYS.record(udid=None), "theirs.plist")
        self.assertEqual(self.app.pop_import_notice(), {"kind": "not_this_iphone"})
        d = self.device()
        self.assertEqual((d["direct"], d["reach"]), (False, "failed"))
        self.assertFalse(self.app.direct_ready())

    def test_no_address_and_no_answer_are_still_to_verify(self):
        self.ways = []
        said = self.bring(KEYS.record(udid=None))
        self.assertIn("Lockdown needs Wi-Fi or Personal Hotspot to verify", said)
        d = self.device()
        self.assertEqual((d["verification"]["lockdown"], d["reach"]), ("pending", "network"))
        self.assertFalse(self.app.direct_ready(), "pending never reads as ready")
        self.ways = [session.DirectAt("en0", "192.168.1.20", 62078)]
        self.lockdown = (verify.PENDING, "")     # timed out / refused to connect
        said = self.bring(dict(KEYS.record(udid=None), HostID=str(uuid.uuid4()).upper()), "again.plist")
        self.assertIn("Verification failed, try again later", said)
        self.assertEqual(self.device()["verification"]["lockdown"], "pending")

    def test_the_files_udid_is_not_this_iphones_until_verified(self):
        self.ways = []
        self.bring(KEYS.record(udid=self.OTHER))
        d = self.device()
        self.assertEqual((d["udid"], d["file_udid"]), ("", self.OTHER))

    def test_forgetting_clears_the_verdict_not_the_yardstick(self):
        self.lockdown = (verify.VERIFIED, UDID)
        self.bring(KEYS.record())
        self.app.forget_pairing()
        self.assertEqual(verify.known_udid(), UDID)
        self.ways = []
        self.bring(KEYS.record(), "mine.plist")
        self.assertEqual(self.device()["verification"]["lockdown"], "pending",
                         "the same file again inherits no verdict")

    def test_verify_lockdown_itself(self):
        record = imported.record_of(as_file(KEYS.record()), "x.plist")
        self.stack[2].stop()
        try:
            self.assertEqual(session.verify_lockdown(record, []), (verify.PENDING, ""))
            at = [session.DirectAt("en0", "192.168.1.20", 62078)]
            with mock.patch.object(lockdown.Client, "open", side_effect=lockdown.NotPaired()):
                self.assertEqual(session.verify_lockdown(record, at), (verify.REFUSED, ""))
            with mock.patch.object(lockdown.Client, "open", side_effect=lockdown.LockdownError("timed out")):
                self.assertEqual(session.verify_lockdown(record, at), (verify.PENDING, ""))
            client = mock.Mock()
            client.get_value.return_value = UDID
            with mock.patch.object(lockdown.Client, "open", return_value=client):
                self.assertEqual(session.verify_lockdown(record, at), (verify.VERIFIED, UDID))
            client.conn.close.assert_called_once()
        finally:
            self.stack[2].start()
        return


class Handoff(unittest.TestCase):
    def setUp(self):
        flow.forget()
        self.containers = {}
        self.vend = services.app_container
        services.app_container = lambda session, bid, documents: Afc(self.containers.setdefault((bid, documents), {}))
        host, self.remote = remote_keys()
        flow.import_file(as_file(dict(KEYS.record(udid=None), **self.remote)), "both.plist")
        self.record = flow.load_record()
        self.device = type("S", (), {"udid": UDID})()

    def tearDown(self):
        services.app_container = self.vend
        flow.forget()
        os.environ.pop("SIBOOT_IOS", None)

    def sidestore(self, ios):
        os.environ["SIBOOT_IOS"] = ios
        bid = "com.SideStore.SideStore.%s" % ios
        handoff.hand_over(self.device, catalog.SIDESTORE, bid, self.record, handoff.Signed({}))
        files = self.containers[(bid, False)]
        return files, plistlib.loads(files["/Library/Preferences/%s.plist" % bid])["activePairingProtocol"]

    def test_sidestore_gets_each_record_alone(self):
        files, protocol = self.sidestore("18.5")
        self.assertEqual(protocol, "lockdown")
        lockdown_file = plistlib.loads(files["/Documents/PairingFile_Lockdown.plist"])
        self.assertEqual((lockdown_file["HostID"], lockdown_file["UDID"]), (KEYS.host_id, UDID))
        self.assertNotIn("private_key", lockdown_file)
        self.assertEqual(plistlib.loads(files["/Documents/PairingFile_RemoteRP.plist"]), self.remote)
        self.assertEqual(files["/Documents/ALTPairingFile.mobiledevicepairing"],
                         files["/Documents/PairingFile_Lockdown.plist"])
        _, protocol = self.sidestore("26.4")
        self.assertEqual(protocol, "rppairing", "lockdownd hangs up on the loopback from iOS 26.4")

    def test_sideinstaller_gets_the_file_and_its_name(self):
        handoff.hand_over(self.device, catalog.SIDEINSTALLER, "com.frizzlem.sideinstaller.T", self.record,
                          handoff.Signed({}))
        files = self.containers[("com.frizzlem.sideinstaller.T", False)]
        given = plistlib.loads(files[handoff.SIDEINSTALLER_PAIRING])
        self.assertEqual((given["UDID"], given["identifier"]), (UDID, self.remote["identifier"]))
        prefs = plistlib.loads(files["/Library/Preferences/com.frizzlem.sideinstaller.T.plist"])
        self.assertEqual(prefs["importedPairingFileName"], "both.plist")


class MockMounter(threading.Thread):
    """The image mounter, over RSD: no ticket kept for the image (the
    connection then closes), the identifiers and nonce, the image received,
    then mounted with its trust cache."""

    def __init__(self, sock, seen):
        super().__init__(daemon=True)
        self.frames, self.seen = Frames(sock), seen

    def run(self):
        try:
            self.serve()
        except Exception as e:
            self.seen.setdefault("errors", []).append(e)
        finally:
            self.frames.sock.close()

    def serve(self):
        checkin = self.frames.recv()
        assert checkin["Request"] == "RSDCheckin", checkin
        self.frames.send({"Request": "RSDCheckin"})
        self.frames.send({"Request": "StartService"})
        while True:
            try:
                r = self.frames.recv()
            except EOFError:
                return
            c = r["Command"]
            self.seen.setdefault("commands", []).append(c)
            if c == "QueryPersonalizationManifest":
                self.frames.send({"Error": "MissingManifest"})
                return
            if c == "QueryPersonalizationIdentifiers":
                self.frames.send({"PersonalizationIdentifiers": {"BoardId": 12, "ChipID": 0x8101, "Ap,Foo": 3}})
            elif c == "QueryNonce":
                self.frames.send({"PersonalizationNonce": b"\x05" * 20})
            elif c == "ReceiveBytes":
                self.seen["signature"] = r["ImageSignature"]
                self.frames.send({"Status": "ReceiveBytesAck"})
                self.seen["image"] = self.frames.exact(r["ImageSize"])
                self.frames.send({"Status": "Complete"})
            elif c == "MountImage":
                self.seen["mount"] = r
                self.frames.send({"Status": "Complete"})
            elif c == "CopyDevices":
                self.frames.send({"EntryList": self.seen.get("mounted", [])})


class SockConn:
    """One end of a socket pair as the TCP stack's connections are used."""

    def __init__(self, sock):
        self.sock = sock

    def write_all(self, data, timeout=120):
        self.sock.sendall(data)

    def read_exact(self, n, timeout=60):
        return Frames(self.sock).exact(n)

    def close(self):
        self.sock.close()


class FakeDevice:
    def __init__(self, ios):
        self.properties = {"OSVersion": ios, "UniqueChipID": 0x1A2B3C4D5E}
        self.seen = {}

    def connect(self, names):
        assert names == jit.IMAGE_MOUNTER, names
        ours, theirs = socket.socketpair()
        MockMounter(theirs, self.seen).start()
        return SockConn(ours)


MANIFEST = {"BuildIdentities": [
    {"ApBoardID": "0x08", "ApChipID": "0x8101", "Manifest": {}},
    {"ApBoardID": "0x0C", "ApChipID": "0x8101", "Manifest": {
        "LoadableTrustCache": {"Digest": b"\x01", "Trusted": True, "Info": {"RestoreRequestRules": [
            {"Conditions": {"ApRawProductionMode": True}, "Actions": {"EPRO": True, "ESEC": 255}},
            {"Conditions": {"ApInRomDFU": True}, "Actions": {"EKEY": True}}]}},
        "PersonalizedDMG": {"Digest": b"\x02", "Trusted": True, "Info": {"Path": "Image.dmg"}},
        "NoDigest": {"Trusted": True, "Info": {}},
        "Untrusted": {"Digest": b"\x03", "Trusted": False, "Info": {}},
        "NoInfo": {"Digest": b"\x04", "Trusted": True}}}]}


class PersonalizedImage(unittest.TestCase):
    def tearDown(self):
        os.environ.pop("SIBOOT_IOS", None)

    def test_which_image_an_ios_takes(self):
        self.assertTrue(jit.uses_cryptex(FakeDevice("26.4")))
        self.assertTrue(jit.uses_cryptex(FakeDevice("27.1")))
        self.assertFalse(jit.uses_cryptex(FakeDevice("26.3")))
        self.assertFalse(jit.uses_cryptex(FakeDevice("17.4")))
        os.environ["SIBOOT_IOS"] = "18.1"
        self.assertFalse(jit.uses_cryptex(FakeDevice("")), "this iPhone's own iOS when RSD gives none")
        self.assertEqual(jit.ddi_urls("Image.dmg", jit.PERSONALIZED_DDI)[1],
                         "https://cdn.jsdelivr.net/gh/doronz88/DeveloperDiskImage@main/PersonalizedImages/"
                         "Xcode_iOS_DDI_Personalized/Image.dmg")

    def test_the_tss_request(self):
        req = jit.personalized_request(MANIFEST, {"BoardId": 12, "ChipID": 0x8101, "Ap,Foo": 3, "Other": 1},
                                       0x1A2B3C4D5E, b"\x05" * 20)
        self.assertEqual((req["ApBoardID"], req["ApChipID"], req["ApECID"]), (12, 0x8101, 0x1A2B3C4D5E))
        self.assertEqual((req["Ap,Foo"], "Other" in req), (3, False))
        self.assertTrue(req["@ApImg4Ticket"] and req["ApProductionMode"] and req["SepNonce"] == bytes(20))
        self.assertEqual(req["LoadableTrustCache"], {"Digest": b"\x01", "Trusted": True, "EPRO": True})
        self.assertEqual(req["PersonalizedDMG"], {"Digest": b"\x02", "Trusted": True, "EPRO": True})
        self.assertEqual(req["NoDigest"]["Digest"], b"")
        self.assertNotIn("Untrusted", req)
        self.assertNotIn("NoInfo", req)
        plistlib.dumps(req, fmt=plistlib.FMT_XML)
        with self.assertRaises(jit.JitError):
            jit.personalized_request(MANIFEST, {"BoardId": 1, "ChipID": 2}, 1, b"")

    def test_mounted_through_the_image_mounter(self):
        d = state.path(jit.PERSONALIZED_DDI[1])
        os.makedirs(d, exist_ok=True)
        image = os.urandom(3 * (1 << 20) + 17)
        for name, data in (("BuildManifest.plist", plistlib.dumps(MANIFEST)), ("Image.dmg", image),
                           ("Image.dmg.trustcache", b"trust")):
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
        dev = FakeDevice("18.5")
        self.assertTrue(jit.ddi_kept(dev))
        self.assertFalse(jit.ddi_installed(dev))
        asked, said = [], []
        with mock.patch.object(jit, "_tss", lambda client, req: asked.append(req) or {"ApImg4Ticket": b"TICKET"}):
            self.assertTrue(jit.ensure_ddi(dev, None, lambda text, pct=None: said.append(text)))
        self.assertEqual(dev.seen.get("errors"), None)
        self.assertEqual(asked[0]["ApECID"], 0x1A2B3C4D5E)
        self.assertEqual(asked[0]["ApNonce"], b"\x05" * 20)
        self.assertEqual(dev.seen["signature"], b"TICKET")
        self.assertEqual(dev.seen["image"], image)
        m = dev.seen["mount"]
        self.assertEqual((m["ImageType"], m["ImageSignature"], m["ImageTrustCache"]), ("Personalized", b"TICKET", b"trust"))
        self.assertIn("Sending the developer disk image 100%", said)
        dev.seen["mounted"] = [{"DiskImageType": "Personalized"}]
        self.assertTrue(jit.ddi_installed(dev))


if __name__ == "__main__":
    unittest.main()

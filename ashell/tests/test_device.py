"""The device connection: BariStore's XPC and JIT unit tests, TLS-PSK
against OpenSSL (both suites), and a stand-in for the device's RemotePairing
service: pair-verify with the saved record, createListener, the TLS-PSK
tunnel, CDTunnel, and the first packet of our TCP stack through it (a SYN to
the RSD port). A host the device does not know is NotPaired.

    python3 -I tests/test_device.py"""

import base64
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import unittest
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401  (a scratch SIBOOT_HOME)
import mock_pairing_device  # noqa: E402
from siboot import awake, crypto  # noqa: E402
from siboot.device import jit, rppairing, session, tls_psk, xpc  # noqa: E402
from siboot.pairing import identity, netinfo, tlv8  # noqa: E402


class Xpc(unittest.TestCase):
    """BariStore's src/device/xpc.rs tests."""

    def test_roundtrip(self):
        v = {"MessageType": "Handshake", "n": 7, "u": uuid.UUID(bytes=bytes([1]) * 16), "ok": True,
             "list": [xpc.I64(-3), b"\x01\x02\x03"], "empty": {}}
        self.assertEqual(xpc.decode_payload(xpc.encode_payload(v)), v)

    def test_file_transfer_is_encoded_as_idevice_does(self):
        out = xpc.encode_payload(xpc.FileTransfer(2, 0x1234))[8:]
        self.assertEqual(out[:4], struct.pack("<I", 0x1A000))
        self.assertEqual(out[4:12], struct.pack("<Q", 2))
        self.assertEqual(out[12:], xpc.encode_payload({"s": 0x1234})[8:])

    def test_ints(self):
        self.assertEqual(xpc.encode_payload(3)[8:12], struct.pack("<I", 0x4000))
        self.assertEqual(xpc.encode_payload(-1)[8:12], struct.pack("<I", 0x3000))
        self.assertEqual(xpc.encode_payload(True)[8:12], struct.pack("<I", 0x2000))


class Jit(unittest.TestCase):
    """BariStore's src/device/jit.rs tests."""

    def test_stop_reply_registers(self):
        stop = "T05thread:1a2b;name:main;00:0100000000000000;01:0040000000000000;10:0100000000000000;20:f0debc9a78563412;"
        self.assertEqual(jit.register(stop, "00"), 1)
        self.assertEqual(jit.register(stop, "01"), 0x4000)
        self.assertEqual(jit.register(stop, "10"), 1)
        self.assertEqual(jit.register(stop, "20"), 0x123456789ABCDEF0)
        self.assertEqual(jit.thread_of(stop), "1a2b")
        self.assertEqual(jit.le_hex(0x1234), "3412000000000000")

    def test_txm_as_stikdebug_reads_it(self):
        txm = lambda product, os_version: jit.has_txm({"ProductType": product, "OSVersion": os_version})
        self.assertTrue(txm("iPhone16,2", "27.1"))
        self.assertTrue(txm("iPhone11,2", "27.0"))
        self.assertFalse(txm("iPad8,11", "27.0"))
        self.assertTrue(txm("iPhone14,2", "26.0"))
        self.assertFalse(txm("iPhone13,4", "26.2"))
        self.assertFalse(txm("iPhone14,10", "26.0"), "14,10 reads as 14.1")
        self.assertTrue(txm("iPad14,5", "26.1"))
        self.assertFalse(txm("iPad14,4", "26.1"))
        self.assertFalse(txm("iPhone17,1", "18.6"))
        self.assertFalse(txm("iPhone17,1", ""))

    def test_scripts_follow_stikdebug_and_the_app(self):
        txm = {"ProductType": "iPhone16,2", "OSVersion": "27.0"}
        self.assertEqual(jit.choose("MeloNX", "x.melonx", [], txm), jit.UNIVERSAL_JS)
        self.assertEqual(jit.choose("UTM", "x.utm", [], txm), jit.LEGACY_JS)
        self.assertEqual(jit.choose("ARMSX2 iOS", "x.armsx2", [], txm), jit.LEGACY_JS)
        self.assertEqual(jit.choose("Geode", "x.geode", [], txm), jit.GEODE_JS)
        self.assertEqual(jit.choose("maciOS", "x.macios", [], txm), jit.MACIOS_JS)
        # An app no list names makes the universal calls (iLoader X's Auto).
        self.assertEqual(jit.choose("Delta", "x.delta", [], txm), jit.UNIVERSAL_JS)
        self.assertEqual(jit.choose("LiveContainer", "z.y", [], txm), jit.UNIVERSAL_JS)
        # Names without case and accents; LiveContainer serves the apps inside it.
        self.assertEqual(jit.choose("MeloCafé", "x", [], txm), jit.UNIVERSAL_JS)
        self.assertEqual(jit.choose("henge", "x", [], txm), jit.UNIVERSAL_JS)
        self.assertEqual(jit.choose("LiveContainer", "com.kdt.livecontainer.ABCDE12345", [], txm), jit.UNIVERSAL_JS)
        self.assertEqual(jit.choose("LiveContainer2", "com.kdt.LiveContainer2.ABCDE12345", [], txm), jit.UNIVERSAL_JS)
        # An app StikDebug does not list is served as its code asks.
        self.assertEqual(jit.choose("Provenance", "x.p", ["legacy"], txm), jit.LEGACY_JS)
        self.assertEqual(jit.choose("Other", "x.o", ["legacy", "universal"], txm), jit.UNIVERSAL_JS)
        # Without TXM attach and detach is all, whatever was picked; with it the user's pick wins, "detach" (a pick
        # of earlier versions) reading as Auto; not connected yet: as with TXM.
        old = {"ProductType": "iPhone12,1", "OSVersion": "18.5"}
        self.assertEqual(jit.choose("MeloNX", "x.melonx", ["universal"], old), jit.DETACH)
        self.assertEqual(jit.choose("Delta", "x.delta", [], txm, "legacy"), jit.LEGACY_JS)
        self.assertEqual(jit.choose("Delta", "x.delta", [], old, "universal"), jit.DETACH)
        self.assertEqual(jit.choose("UTM", "x.utm", [], txm, "detach"), jit.LEGACY_JS)
        self.assertEqual(jit.choose("MeloNX", "x.melonx", [], None), jit.UNIVERSAL_JS)
        self.assertEqual(jit.choose("MeloNX", "x.melonx", [], txm, "nonsense"), jit.UNIVERSAL_JS)


class FakeGdb:
    """debugserver as the served app sees it: scripted stops, memory with one
    instruction per stop's pc, and every packet siboot sent."""

    def __init__(self, stops, code, closed=None):
        self.stops, self.code, self.sent, self.last = list(stops), code, [], ""
        self.conn = type("C", (), {"close": lambda _: (closed if closed is not None else []).append("conn")})()

    def command(self, packet, timeout=20):
        self.sent.append(packet)
        if packet == "c" or packet.startswith(("vCont", "vAttach")):
            self.last = self.stops.pop(0)
            return self.last
        if packet.startswith("m"):
            at, n = (int(x, 16) for x in packet[1:].split(","))
            return self.code[at].to_bytes(4, "little").hex() if at in self.code else "00" * n
        if packet.startswith("_M"):
            return "7000000000"
        return "OK"

    def send_raw(self, data):
        self.sent += [p.split("#")[0] for p in data.decode().split("$") if p]

    def response(self, timeout=20):
        if jit.is_output(self.last):
            self.last = self.stops.pop(0)
            return self.last
        return "OK"


def stop(pc, x0=0, x1=0, x16=0, sig="05", x2=0):
    r = lambda n, v: "%s:%s;" % (n, jit.le_hex(v))
    return "T%sthread:1a;%s%s%s%s%s" % (sig, r("00", x0), r("01", x1), r("02", x2), r("10", x16), r("20", pc))


BRK = lambda imm: 0xD4200000 | (imm << 5)


class Serve(unittest.TestCase):
    def test_universal(self):
        code = {0x100: BRK(0xF00D), 0x200: BRK(0xF00D), 0x300: 0xD503201F, 0x400: BRK(1), 0x500: BRK(0xF00D)}
        gdb = FakeGdb([stop(0x100, 0, 0x8000, 1),          # a region, allocated by debugserver
                       stop(0x200, 0x9000000, 0x4000, 1),  # a region at the app's address
                       stop(0x300, sig="0b"),             # a signal of the app's own
                       stop(0x400),                       # a brk of its own: its SIGTRAP goes back
                       stop(0x500, x16=0)], code)         # detach
        self.assertEqual(jit.serve(gdb, jit.UNIVERSAL_JS), "detached")
        sent = gdb.sent
        self.assertIn("_M8000,rx", sent)
        self.assertIn("M7000000000,1:69", sent)
        self.assertIn("M7000004000,1:69", sent)                   # one byte in each 16 KB page
        self.assertIn("P0=%s;thread:1a;" % jit.le_hex(0x7000000000), sent)
        self.assertIn("M9000000,1:69", sent)
        self.assertIn("vCont;S0b:1a", sent)
        self.assertIn("vCont;S05:1a", sent)
        self.assertNotIn("P20=%s;thread:1a;" % jit.le_hex(0x404), sent)
        self.assertIn("P20=%s;thread:1a;" % jit.le_hex(0x504), sent)

    def test_served_on_its_own_thread(self):
        # JIT's task ends once the app runs: its requests are answered on a thread of its own, on a tunnel of its
        # own, that ends with the app's detach (the heartbeat and the silent audio with it).
        closed = []
        own = type("Own", (), {"close": lambda self: closed.append("own"),
                               "connect": lambda self, names: (_ for _ in ()).throw(OSError("no heartbeat here"))})()
        gdb = FakeGdb([stop(0x100, 0, 0x4000, 1), stop(0x200, x16=0)], {0x100: BRK(0xF00D), 0x200: BRK(0xF00D)},
                      closed)
        t = threading.Thread(target=jit._serve_on, args=(own, gdb, jit.UNIVERSAL_JS, "App", "a.b", 9, False))
        with jit._serving_lock:
            jit._serving.append(t)
        t.start()
        t.join(5)
        self.assertEqual(jit.serving(), [])
        self.assertEqual((gdb.sent[-1], closed), ("D", ["conn", "own"]))
        self.assertEqual(awake._holders, 0, "the silent audio is let go")
        # A tunnel that goes ends the serving quietly, its connections closed.
        broken = FakeGdb([], {}, closed)
        jit._serve_on(own, broken, jit.UNIVERSAL_JS, "App", "a.b", 9, False)
        self.assertEqual(closed, ["conn", "own", "conn", "own"])

    def test_output_comes_before_the_stop(self):
        # What the app prints comes as O packets ahead of the stop: read past, never answered with another "c".
        gdb = FakeGdb(["O48656c6c6f0a", stop(0x500, x16=0)], {0x500: BRK(0xF00D)})
        self.assertEqual(jit.serve(gdb, jit.UNIVERSAL_JS), "detached")
        self.assertEqual(gdb.sent.count("c"), 1)

    def test_attach_as_iloader_x(self):
        jit.attach(FakeGdb(["O00", "T11thread:1;"], {}), 0x1f3)
        gdb = FakeGdb(["E96", "T11thread:1;"], {})
        jit.attach(gdb, 0x1f3)                              # tried again once, half a second later
        self.assertEqual(gdb.sent, ["vAttach;1f3", "vAttach;1f3"])
        with self.assertRaises(jit.JitError):
            jit.attach(FakeGdb(["E96", "E96"], {}), 1)
        with self.assertRaises(jit.JitError):
            jit.attach(FakeGdb(["W00"], {}), 1)

    def test_liveContainer_relaunches_and_windows(self):
        self.assertEqual(jit.serve(FakeGdb(["W2d"], {}), jit.UNIVERSAL_JS), "relaunched")
        self.assertEqual(jit.exit_status("W2d;process:1f3"), 45)
        lc = "/private/var/containers/Bundle/Application/X/LiveContainer.app/LiveContainer"
        listed = jit.parse_processes({"processTokens": [
            {"processIdentifier": 512, "executableURL": {"relative": "file://" + lc}},
            {"processIdentifier": 600, "executableURL": {"relative": "file:///private/var/containers/Bundle/"
                                                                       "Application/X/LiveContainer.app/PlugIns/"
                                                                       "LiveProcess.appex/Live%20Process"}},
            {"processIdentifier": 7}]})
        self.assertEqual(listed[0], (512, lc))
        self.assertEqual(jit.process_name(listed[1][1]), "Live Process")
        self.assertEqual(listed[2], (7, ""))
        folder = jit.app_folder(lc)
        self.assertEqual(folder, "/private/var/containers/Bundle/Application/X/LiveContainer.app/")
        self.assertTrue(jit.is_multitask_window(listed[1][1], folder))
        self.assertFalse(jit.is_multitask_window(lc, folder))
        self.assertTrue(jit.is_multitask_window("/x/LiveProcess", None))
        self.assertTrue(jit.is_live_container("com.kdt.LiveContainer2.ABCDE"))

    def test_a_relaunch_is_followed(self):
        lc = "/b/LiveContainer.app/LiveContainer"

        class Apps:
            def __init__(self):
                self.calls = 0

            def processes(self):
                self.calls += 1
                return [(1, lc)] if self.calls < 3 else [(1, lc), (2, lc)]
        spare = FakeGdb(["T11thread:1;"], {})
        gdb, found = jit._follow_relaunch(Apps(), (1, lc), spare, None, "LiveContainer")
        self.assertEqual((gdb, found, spare.sent), (spare, (2, lc), ["vAttach;2"]))
        old, jit.RELAUNCH_WAIT = jit.RELAUNCH_WAIT, 0.1
        try:
            closed = []
            none = FakeGdb([], {}, closed)
            self.assertIsNone(jit._follow_relaunch(type("A", (), {"processes": lambda _: [(1, lc)]})(), (1, lc),
                                                   none, None, "LiveContainer"))
            self.assertEqual(closed, ["conn"])
        finally:
            jit.RELAUNCH_WAIT = old

    def test_the_app_quits(self):
        self.assertEqual(jit.serve(FakeGdb(["W00"], {}), jit.UNIVERSAL_JS), "ended")
        # A signal passed back whose reply is the app's end.
        self.assertEqual(jit.serve(FakeGdb([stop(0x300, sig="0b"), "X09"], {0x300: 0xD503201F}),
                                   jit.UNIVERSAL_JS), "ended")

    def test_legacy_one_region(self):
        gdb = FakeGdb([stop(0x100, 0x5000000, 0x4000)], {0x100: BRK(0x69)})
        self.assertEqual(jit.serve(gdb, jit.LEGACY_JS), "detached")
        self.assertIn("M5000000,1:69", gdb.sent)

    def test_a_legacy_app_under_universal(self):
        # LiveContainer is served with universal.js; a legacy app inside asks with brk #0x69: its region, and the
        # debugger stays (1.3.2 sent its SIGTRAP back and the app crashed; 1.4.0 let go after it).
        gdb = FakeGdb([stop(0x100, 0x5000000, 0x8000), stop(0x200, x16=0)], {0x100: BRK(0x69), 0x200: BRK(0xF00D)})
        self.assertEqual(jit.serve(gdb, jit.UNIVERSAL_JS), "detached")
        self.assertIn("M5004000,1:69", gdb.sent)
        self.assertNotIn("vCont;S05:1a", gdb.sent)
        self.assertEqual(gdb.stops, [], "still attached after the legacy call")

    def test_livecontainer_legacy_probe_is_refused_and_kept(self):
        # LiveContainer 3.8 (and the app it relaunches into) makes the legacy call with nothing to prepare first:
        # answered with an error, as iLoader X and StikDebug's universal.js do, and the universal calls follow.
        # 1.4.0 let go there, and the app had no JIT.
        gdb = FakeGdb([stop(0x100, 0x108c40068, 0), "O4869", stop(0x200, 0, 0x8000, 1), stop(0x250, sig="11"),
                       stop(0x300, x16=0)],
                      {0x100: BRK(0x69), 0x200: BRK(0xF00D), 0x250: 0xD503201F, 0x300: BRK(0xF00D)})
        self.assertEqual(jit.serve(gdb, jit.UNIVERSAL_JS), "detached")
        self.assertIn("P0=%s;thread:1a;" % jit.le_hex(jit.LEGACY_REFUSED), gdb.sent)
        self.assertFalse([p for p in gdb.sent if p.startswith("M108c4")])
        self.assertIn("M7000000000,1:69", gdb.sent)
        self.assertNotIn("vCont;S11:1a", gdb.sent, "SIGSTOP is the debugger's own")
        self.assertEqual(gdb.stops, [])

    def test_a_universal_app_under_legacy(self):
        # ARMSX2 is legacy.js's in StikDebug's list but asks with brk #0xf00d: answered, not sent back.
        gdb = FakeGdb([stop(0x100, 0, 0x4000, 1), stop(0x200, 0x5000000, 0x4000)],
                      {0x100: BRK(0xF00D), 0x200: BRK(0x69)})
        self.assertEqual(jit.serve(gdb, jit.LEGACY_JS), "detached")
        self.assertIn("_M4000,rx", gdb.sent)
        self.assertNotIn("vCont;S05:1a", gdb.sent)

    def test_macios_three_regions(self):
        code = {0x100: BRK(0x69), 0x200: BRK(0x69), 0x300: BRK(0x69)}
        gdb = FakeGdb([stop(a, 0x5000000 + a * 0x10000, 0x4000) for a in (0x100, 0x200, 0x300)], code)
        self.assertEqual(jit.serve(gdb, jit.MACIOS_JS), "detached")
        self.assertEqual(gdb.stops, [])

    def test_geode_copies_and_lets_go(self):
        code = {0x100: BRK(0x69), 0x200: BRK(0x70), 0x300: BRK(0x68), 0x400: BRK(0x71)}
        gdb = FakeGdb([stop(0x100, 0x5000000, 0), stop(0x200, 0x7000, 0x9000, x2=8), stop(0x300),
                       stop(0x400)], code)
        self.assertEqual(jit.serve(gdb, jit.GEODE_JS), "detached")
        self.assertIn("M500c000,1:69", gdb.sent)                  # 64 KB when Geode gives no size
        self.assertIn("m9000,8", gdb.sent)
        self.assertEqual(gdb.stops, [])
        # Geode's own requests are only Geode's: elsewhere their SIGTRAP goes back.
        gdb = FakeGdb([stop(0x200, 0x7000, 0x9000, x2=8), stop(0x100, 0x5000000, 0x4000)], code)
        self.assertEqual(jit.serve(gdb, jit.LEGACY_JS), "detached")
        self.assertIn("vCont;S05:1a", gdb.sent)
        self.assertNotIn("m9000,8", gdb.sent)


class Requests(unittest.TestCase):
    def test_found_in_code_at_instruction_boundaries(self):
        from siboot.sign import codesign
        found = set()
        codesign.jit_requests(b"\0\xa0\x01\x3e\xd4\0\0\0" + b"\x1f\x20\x03\xd5", found)
        self.assertEqual(found, set(), "not on a 4-byte boundary")
        codesign.jit_requests(b"\x1f\x20\x03\xd5" * 3 + b"\x20\x0d\x20\xd4", found)
        self.assertEqual(found, {"legacy"})
        codesign.jit_requests(b"\0\0\xa0\x01\x3e\xd4\0\0\xa0\x01\x3e\xd4", found)
        self.assertEqual(found, {"legacy", "universal"})
        self.assertEqual(int.from_bytes(codesign.JIT_REQUESTS[0][0], "little"), BRK(0xF00D))
        self.assertEqual(int.from_bytes(codesign.JIT_REQUESTS[1][0], "little"), BRK(0x69))


class Awake(unittest.TestCase):
    def test_holds_overlap(self):
        # No Objective-C runtime here: nothing plays, but the holds are counted all the same.
        first, second = awake.hold(), awake.hold()
        self.assertEqual(awake._holders, 2)
        first()
        first()
        self.assertEqual(awake._holders, 1)
        second()
        self.assertEqual(awake._holders, 0)


class FakeReply:
    def __init__(self, status, body=b""):
        self.status, self.body = status, body

    @property
    def ok(self):
        return 200 <= self.status < 300

    def read(self):
        return self.body

    def content_length(self):
        return len(self.body)

    def chunk(self):
        piece, self.left = self.left[:4], self.left[4:]
        return piece

    def stoppable(self):
        self.left = self.body

    def close(self):
        pass


class FakeMirrors:
    """raw.githubusercontent.com and jsDelivr, each answering as told."""

    def __init__(self, raw, jsdelivr):
        self.hosts = {"raw.githubusercontent.com": raw, "cdn.jsdelivr.net": jsdelivr}
        self.asked = []

    def answer(self, url):
        self.asked.append(url)
        reply = self.hosts[url.split("/")[2]]
        if isinstance(reply, Exception):
            raise reply
        return reply

    def get(self, url, timeout=None):
        return self.answer(url)

    def head(self, url):
        return self.answer(url)


class DiskImageMirrors(unittest.TestCase):
    """SideInstaller #179: GitHub answered 504, so jsDelivr's copy is used."""

    def setUp(self):
        self.name = "Test-%s.plist" % uuid.uuid4().hex

    def test_jsdelivr_when_github_fails(self):
        mirrors = FakeMirrors(raw=FakeReply(504), jsdelivr=FakeReply(200, b"manifest"))
        self.assertEqual(jit._fetch(mirrors, self.name), b"manifest")
        self.assertEqual([u.split("/")[2] for u in mirrors.asked], ["raw.githubusercontent.com", "cdn.jsdelivr.net"])
        self.assertTrue(mirrors.asked[1].startswith("https://cdn.jsdelivr.net/gh/doronz88/DeveloperDiskImage@main/"
                                                    "PersonalizedImages/Xcode_iOS_DDI_Cryptex/"))
        again = FakeMirrors(raw=FakeReply(504), jsdelivr=FakeReply(504))
        self.assertEqual(jit._fetch(again, self.name), b"manifest")
        self.assertEqual(again.asked, [])

    def test_github_first(self):
        mirrors = FakeMirrors(raw=FakeReply(200, b"from github"), jsdelivr=FakeReply(200, b"from jsdelivr"))
        self.assertEqual(jit._fetch(mirrors, self.name), b"from github")
        self.assertEqual(len(mirrors.asked), 1)

    def test_both_fail(self):
        from siboot import http
        mirrors = FakeMirrors(raw=FakeReply(504), jsdelivr=http.HttpError("timed out"))
        with self.assertRaises(jit.JitError) as e:
            jit._fetch(mirrors, self.name)
        self.assertIn("raw.githubusercontent.com: HTTP 504", str(e.exception))
        self.assertIn("cdn.jsdelivr.net: timed out", str(e.exception))

    def test_download_size_from_jsdelivr(self):
        from unittest import mock
        names = {key: "%s-%s" % (self.name, i) for i, key in enumerate(jit.PAYLOADS)}
        mirrors = FakeMirrors(raw=FakeReply(504), jsdelivr=FakeReply(200, b"12345"))
        with mock.patch.object(jit, "_manifest", lambda client: {}), \
                mock.patch.object(jit, "cryptex_identity", lambda manifest: {}), \
                mock.patch.object(jit, "_payload_name", lambda identity, key: names[key]):
            self.assertEqual(jit.ddi_download_size(mirrors), 5 * len(jit.PAYLOADS))
        self.assertEqual(len(mirrors.asked), 2 * len(jit.PAYLOADS))


def psk_server_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("PSK-AES256-CBC-SHA384:PSK-AES128-CBC-SHA")
    return ctx


class TlsPsk(unittest.TestCase):
    @unittest.skipUnless(subprocess.run(["which", "openssl"], capture_output=True).returncode == 0, "no openssl")
    def test_against_openssl_both_suites(self):
        psk = os.urandom(32)
        for cipher in ("PSK-AES256-CBC-SHA384", "PSK-AES128-CBC-SHA"):
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            with subprocess.Popen(["openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-nocert",
                                   "-psk", psk.hex(), "-cipher", cipher, "-tls1_2", "-quiet", "-naccept", "1"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as server:
                try:
                    for _ in range(50):
                        try:
                            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
                            break
                        except OSError:
                            time.sleep(0.1)
                    with sock:
                        reader, writer = tls_psk.connect(sock, psk)
                        writer.write(b"x" * 40000 + b"\n")
                        got = b""
                        while len(got) < 40001:
                            got += server.stdout.read1(65536)
                        self.assertEqual(got, b"x" * 40000 + b"\n")
                        server.stdin.write(b"hello back\n")
                        server.stdin.flush()
                        self.assertEqual(reader.read(), b"hello back\n")
                finally:
                    server.kill()

    def test_wrong_key_fails(self):
        a, b = socket.socketpair()
        ctx = psk_server_context()
        ctx.set_psk_server_callback(lambda identity: bytes(32))

        def serve():
            try:
                ctx.wrap_socket(b, server_side=True).recv(10)
            except (ssl.SSLError, OSError):
                pass

        threading.Thread(target=serve, daemon=True).start()
        with self.assertRaises(tls_psk.TlsError):
            tls_psk.connect(a, os.urandom(32))
        a.close()
        b.close()


RSD_PORT = 58783


class MockDevice(threading.Thread):
    """The device's RemotePairing service, as far as the tunnel's first packet."""

    def __init__(self, known_host_public):
        super().__init__(daemon=True)
        self.known = known_host_public
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.first_packet = None
        self.verified = False
        self.error = None

    def send(self, sock, message, seq):
        body = json.dumps({"message": message, "originatedBy": "device", "sequenceNumber": seq}).encode()
        sock.sendall(b"RPPairing" + len(body).to_bytes(2, "big") + body)

    def recv(self, sock):
        head = rppairing.read_exact(sock, 11)
        assert head[:9] == b"RPPairing"
        return json.loads(rppairing.read_exact(sock, int.from_bytes(head[9:], "big")))["message"]

    def pairing_data(self, sock, entries, seq):
        self.send(sock, {"plain": {"_0": {"event": {"_0": {"pairingData": {"_0": {
            "data": base64.b64encode(tlv8.encode(entries)).decode(), "kind": "verifyManualPairing"}}}}}}}, seq)

    def run(self):
        try:
            self.serve()
        except Exception as e:      # the test reports it
            self.error = e

    def serve(self):
        conn, _ = self.listener.accept()
        self.listener.close()
        hello = self.recv(conn)["plain"]["_0"]["request"]["_0"]["handshake"]["_0"]
        assert hello["wireProtocolVersion"] == rppairing.WIRE_VERSION and hello["hostOptions"]["attemptPairVerify"]
        self.send(conn, {"plain": {"_0": {"response": {"_1": {"handshake": {"_0": {
            "peerDeviceInfo": {"name": "Mock device"}}}}}}}}, 0)
        m1 = tlv8.decode(base64.b64decode(self.recv(conn)["plain"]["_0"]["event"]["_0"]["pairingData"]["_0"]["data"]))
        private, public = crypto.x25519_pair()
        shared = crypto.x25519_shared(private, m1[tlv8.PUBLIC_KEY])
        self.pairing_data(conn, [(tlv8.STATE, b"\x02"), (tlv8.PUBLIC_KEY, public)], 1)
        m3 = tlv8.decode(base64.b64decode(self.recv(conn)["plain"]["_0"]["event"]["_0"]["pairingData"]["_0"]["data"]))
        key = crypto.hkdf_sha512(shared, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info")
        inner = tlv8.decode(crypto.chacha_open(key, b"\0\0\0\0PV-Msg03", m3[tlv8.ENCRYPTED_DATA]))
        if not mock_pairing_device.ed25519_verify(self.known, inner[tlv8.SIGNATURE],
                                     m1[tlv8.PUBLIC_KEY] + inner[tlv8.IDENTIFIER] + public):
            self.pairing_data(conn, [(tlv8.STATE, b"\x04"), (tlv8.ERROR, b"\x02")], 2)
            self.recv(conn)         # pairVerifyFailed
            conn.close()
            return
        self.verified = True
        self.pairing_data(conn, [(tlv8.STATE, b"\x04")], 2)
        client = crypto.hkdf_sha512(shared, b"\0" * 64, b"ClientEncrypt-main")
        server = crypto.hkdf_sha512(shared, b"\0" * 64, b"ServerEncrypt-main")
        sealed = base64.b64decode(self.recv(conn)["streamEncrypted"]["_0"])
        nonce = bytes(12)
        request = json.loads(crypto.chacha_open(client, nonce, sealed))["request"]["_0"]["createListener"]
        assert base64.b64decode(request["key"]) == shared and request["transportProtocolType"] == "tcp"
        tunnel = socket.create_server(("127.0.0.1", 0))
        answer = {"response": {"_1": {"createListener": {"port": tunnel.getsockname()[1]}}}}
        self.send(conn, {"streamEncrypted": {"_0": base64.b64encode(
            crypto.chacha_seal(server, nonce, json.dumps(answer).encode())).decode()}}, 3)
        raw, _ = tunnel.accept()
        tunnel.close()
        ctx = psk_server_context()
        ctx.set_psk_server_callback(lambda identity: shared)
        tls = ctx.wrap_socket(raw, server_side=True)
        got = b""
        while len(got) < 10 or len(got) < 10 + int.from_bytes(got[8:10], "big"):
            got += tls.recv(4096)
        assert got[:8] == b"CDTunnel"
        asked = json.loads(got[10:10 + int.from_bytes(got[8:10], "big")])
        assert asked["type"] == "clientHandshakeRequest"
        reply = json.dumps({"clientParameters": {"address": "fd00::2", "mtu": 1280}, "serverAddress": "fd00::1",
                            "serverRSDPort": RSD_PORT, "type": "serverHandshakeResponse"}).encode()
        tls.sendall(b"CDTunnel" + len(reply).to_bytes(2, "big") + reply)
        packet = b""
        while len(packet) < 40 or len(packet) < 40 + int.from_bytes(packet[4:6], "big"):
            packet += tls.recv(4096)
        self.first_packet = packet
        time.sleep(0.5)
        tls.close()
        conn.close()


def handshake_server(reply):
    """A listener that answers one handshake per connection with `reply`
    (the message it got, for an echo): its port."""
    listener = socket.create_server(("127.0.0.1", 0))

    def run():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                head = rppairing.read_exact(conn, 11)
                body = rppairing.read_exact(conn, int.from_bytes(head[9:], "big"))
                conn.sendall(head + body if reply is None else rppairing.frame(reply))
            except (OSError, rppairing.VerifyError):
                pass                 # a connection only opened (the sweep's)
            finally:
                conn.close()

    threading.Thread(target=run, daemon=True).start()
    return listener


DEVICE_REPLY = {"message": {"plain": {"_0": {"response": {"_1": {"handshake": {"_0": {
    "peerDeviceInfo": {"name": "Mock device"}}}}}}}}, "originatedBy": "device", "sequenceNumber": 0}


class Finding(unittest.TestCase):
    """Where the RemotePairing service answers (siboot X's tests, from
    BariStore 1.3.3: a socket that read its own handshake, come back through
    the loopback, was taken for it; a search that gave up after 90 s and
    missed it)."""

    def setUp(self):
        real = session.LOOPBACK
        session.LOOPBACK = "127.0.0.1"
        self.addCleanup(lambda: setattr(session, "LOOPBACK", real))

    def test_knock_wants_the_device_answer(self):
        device, echo = handshake_server(DEVICE_REPLY), handshake_server(None)
        self.addCleanup(device.close)
        self.addCleanup(echo.close)
        self.assertEqual(session.knock("127.0.0.1", device.getsockname()[1], 3), session.ANSWERED)
        self.assertEqual(session.knock("127.0.0.1", echo.getsockname()[1], 3), session.CLOSED)
        closed = socket.create_server(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        self.assertEqual(session.knock("127.0.0.1", port, 3), session.CLOSED)
        self.assertTrue(rppairing.answers_handshake(DEVICE_REPLY))
        self.assertFalse(rppairing.answers_handshake({"message": {"plain": {"_0": rppairing.handshake()}}}))

    def test_sweep_finds_the_service_among_closed_ports(self):
        device, echo = handshake_server(DEVICE_REPLY), handshake_server(None)
        self.addCleanup(device.close)
        self.addCleanup(echo.close)
        closed = []
        for _ in range(40):
            c = socket.create_server(("127.0.0.1", 0))
            closed.append(c.getsockname()[1])
            c.close()
        shown = []
        ports = closed[:20] + [echo.getsockname()[1]] + closed[20:] + [device.getsockname()[1]]
        self.assertEqual(session._sweep(ports, lambda pct: None, wait=1.0), device.getsockname()[1])
        self.assertIsNone(session._sweep(closed, shown.append, window=8, rate=100, wait=1.0))
        self.assertTrue(shown and shown == sorted(shown) and shown[-1] == 99)

    def test_sweep_with_nothing_answering_is_no_route(self):
        # Nothing answers at all, as with Loopback off. On macOS: an address of
        # 127/8 that lo0 doesn't have, where a connection goes nowhere (macOS
        # takes connections into a full listen queue too). Linux has all of
        # 127/8: there, a listener whose queue is full drops what comes.
        if sys.platform == "darwin":
            session.LOOPBACK, port = "127.0.0.2", 50123
        else:
            full = socket.socket()
            full.bind(("127.0.0.1", 0))
            full.listen(0)
            port = full.getsockname()[1]
            queued = []
            for _ in range(3):
                q = socket.socket()
                q.setblocking(False)
                q.connect_ex(("127.0.0.1", port))
                queued.append(q)
            self.addCleanup(lambda: [x.close() for x in queued + [full]])
            time.sleep(0.2)
        with self.assertRaises(session.NoRoute):
            session._sweep([port], lambda pct: None, wait=0.3)

    def test_the_search_shows_each_step_once_and_saves_the_port(self):
        os.environ.pop("SIBOOT_DEVICE", None)
        saved, shown = [], []
        real = (session.knock, session._saved_port, session.advertised_ports, session._sweep, session._save_port,
                netinfo.run_ifconfig)
        self.addCleanup(lambda: (setattr(session, "knock", real[0]), setattr(session, "_saved_port", real[1]),
                                 setattr(session, "advertised_ports", real[2]), setattr(session, "_sweep", real[3]),
                                 setattr(session, "_save_port", real[4]), setattr(netinfo, "run_ifconfig", real[5])))
        session.knock = lambda host, port, answer: session.ANSWERED if port == 50001 else session.CLOSED
        session._saved_port = lambda: None
        session._save_port = saved.append
        netinfo.run_ifconfig = lambda: (LO + WIFI + VPN, "test")

        def sweep(ports, progress):
            for pct in (0, 0, 10, 10, 99):
                progress(pct)
            return 50002 if 50002 in ports else None

        session._sweep = sweep
        # mDNS gives the port first: no sweep.
        session.advertised_ports = lambda wait=1.0: [50001]
        self.assertEqual(session.endpoint(shown.append), (session.LOOPBACK, 50001))
        self.assertEqual((saved, shown), ([50001], []))
        # Otherwise every dynamic port is searched, each step shown once.
        session.advertised_ports = lambda wait=1.0: []
        self.assertEqual(session.endpoint(shown.append), (session.LOOPBACK, 50002))
        self.assertEqual((saved, shown), ([50001, 50002], [0, 10, 99]))
        session._sweep = lambda ports, progress: None
        for ios, text in (("27.1", session.NOT_FOUND), ("26.1", session.NOT_FOUND_IMPORTED)):
            os.environ["SIBOOT_IOS"] = ios
            self.addCleanup(os.environ.pop, "SIBOOT_IOS", None)
            with self.assertRaises(session.NoService) as raised:
                session.endpoint()
            self.assertEqual(str(raised.exception), text)


class Tunnel(unittest.TestCase):
    def setUp(self):
        self.record = identity.PairingRecord(identity.HostIdentity.generate(), identity.Peer(
            "00008140-MOCK", "11111111-2222-3333-4444-555555555555", "Mock device", "iPhone17,1", bytes(16),
            crypto.ed25519_public(os.urandom(32))))

    def device(self, known):
        d = MockDevice(known)
        d.start()
        os.environ["SIBOOT_DEVICE"] = "127.0.0.1:%d" % d.port
        return d

    def tearDown(self):
        os.environ.pop("SIBOOT_DEVICE", None)

    def test_pair_verify_tunnel_and_the_first_packet(self):
        d = self.device(self.record.host.public_key())
        t = session.Tunnel(self.record, session.endpoint())
        try:
            self.assertEqual(t.rsd_port, RSD_PORT)
            threading.Thread(target=lambda: self.try_connect(t), daemon=True).start()
            for _ in range(100):
                if d.first_packet or d.error:
                    break
                time.sleep(0.05)
            self.assertIsNone(d.error)
            p = d.first_packet
            self.assertEqual(p[0] >> 4, 6)                                       # IPv6
            self.assertEqual(p[6], 6)                                            # TCP
            self.assertEqual(socket.inet_ntop(socket.AF_INET6, p[8:24]), "fd00::2")
            self.assertEqual(socket.inet_ntop(socket.AF_INET6, p[24:40]), "fd00::1")
            self.assertEqual(int.from_bytes(p[42:44], "big"), RSD_PORT)
            self.assertEqual(p[53] & 0x12, 0x02)                                # SYN, no ACK
        finally:
            t.close()

    @staticmethod
    def try_connect(t):
        try:
            t.stack.connect(RSD_PORT)
        except Exception:
            pass

    def test_a_host_the_device_does_not_know(self):
        d = self.device(crypto.ed25519_public(os.urandom(32)))
        with self.assertRaises(session.NotPaired):
            session.Tunnel(self.record, session.endpoint())
        d.join(5)
        self.assertFalse(d.verified)
        self.assertIsNone(d.error)

    def test_a_port_that_refuses_is_looked_for_again(self):
        closed = socket.create_server(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        real = netinfo.run_ifconfig
        self.addCleanup(lambda: setattr(netinfo, "run_ifconfig", real))
        # On mobile data alone every port refuses: Airplane Mode, and the port is kept.
        netinfo.run_ifconfig = lambda: (LO + EN0_OFF + PDP_V4 + VPN, "test")
        session._save_port(port)
        with self.assertRaises(session.RefusedOnMobileData):
            session.Tunnel(self.record, ("127.0.0.1", port))
        self.assertEqual(session._saved_port(), port)
        # On Wi-Fi it moved: looked for again next time.
        netinfo.run_ifconfig = lambda: (LO + WIFI + VPN, "test")
        with self.assertRaises(session.OpenError) as raised:
            session.Tunnel(self.record, ("127.0.0.1", port))
        self.assertNotIsInstance(raised.exception, session.NoRoute)
        self.assertEqual(str(raised.exception), session.MOVED)
        self.assertIsNone(session._saved_port())


# What `ifconfig` shows in a-Shell on an iPhone: Wi-Fi, mobile data (pdp_ip0
# up, not running), a loopback's utun (LocalDevVPN's), and Airplane Mode with
# only link-local addresses left.
LO = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
"""
WIFI = """en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::1c2b:3d4e:5f60:7182%en0 prefixlen 64 secured scopeid 0xb
\tinet 192.168.1.127 netmask 0xffffff00 broadcast 192.168.1.255
"""
EN0_OFF = """en0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500
"""
WIFI_EN2 = """en2: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.7 netmask 0xffffff00 broadcast 192.168.1.255
"""
PDP_V4 = """pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1500
\tinet6 fe80::1c8e:aaaa:bbbb:cccc%pdp_ip0 prefixlen 64 scopeid 0x2
\tinet 10.98.76.54 --> 10.98.76.54 netmask 0xff000000
"""
PDP_V6 = """pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1500
\tinet6 fe80::1c8e:aaaa:bbbb:cccc%pdp_ip0 prefixlen 64 scopeid 0x2
\tinet6 2607:fb90:1234:5678::1 prefixlen 64 autoconf secured
"""
PDP_AIRPLANE = """pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1500
\tinet6 fe80::1c8e:aaaa:bbbb:cccc%pdp_ip0 prefixlen 64 scopeid 0x2
"""
PDP_DOWN = """pdp_ip1: flags=8010<POINTOPOINT,MULTICAST> mtu 1500
\tinet 10.1.1.1 --> 10.1.1.1 netmask 0xff000000
"""
VPN = """utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
\tinet 10.7.0.0 --> 10.7.0.1 netmask 0xffffff00
"""


class MobileData(unittest.TestCase):
    """Wi-Fi and mobile data read from `ifconfig`, the route check that says
    which, and a refused dial on mobile data that searches no other port."""

    def setUp(self):
        self.saved = []

    def patch(self, owner, name, value):
        self.saved.append((owner, name, getattr(owner, name)))
        setattr(owner, name, value)

    def tearDown(self):
        for owner, name, value in reversed(self.saved):
            setattr(owner, name, value)

    def links(self, *parts):
        return netinfo.links_of("".join(parts))

    def test_links(self):
        cases = [((LO, WIFI, PDP_V4, VPN), (True, True, False)),     # Wi-Fi and mobile data: Wi-Fi wins
                 ((LO, EN0_OFF, WIFI_EN2, PDP_V4, VPN), (True, True, False)),  # Wi-Fi on en2 (siboot X)
                 ((LO, EN0_OFF, PDP_V4, VPN), (False, True, True)),  # mobile data alone
                 ((LO, EN0_OFF, PDP_V6, VPN), (False, True, True)),  # an IPv6-only carrier
                 ((LO, EN0_OFF, PDP_AIRPLANE, VPN), (False, False, False)),
                 ((LO, EN0_OFF, PDP_DOWN, VPN), (False, False, False)),
                 ((LO, WIFI, PDP_AIRPLANE), (True, False, False))]   # Airplane Mode, Wi-Fi on again
        for parts, (wifi, mobile, mobile_only) in cases:
            got = self.links(*parts)
            self.assertEqual((got.known, got.wifi, got.mobile, got.mobile_only), (True, wifi, mobile, mobile_only),
                             parts)
        self.assertTrue(self.links(LO, EN0_OFF, PDP_AIRPLANE, VPN).offline)
        self.assertEqual(self.links(LO, EN0_OFF, PDP_V4).summary(), "Wi-Fi off, mobile data on")
        nothing = netinfo.links_of("")
        self.assertEqual((nothing.known, nothing.mobile_only, nothing.offline), (False, False, False))

    def test_route(self):
        os.environ.pop("SIBOOT_DEVICE", None)
        now = {"ifconfig": LO + EN0_OFF + PDP_V4 + VPN, "vpn": True}
        self.patch(netinfo, "run_ifconfig", lambda: (now["ifconfig"], "test"))
        self.patch(session, "vpn_up", lambda tries=2, quiet=False: now["vpn"])
        self.assertEqual(session.route(), session.MOBILE_DATA)
        now["vpn"] = False
        self.assertEqual(session.route(), session.NO_VPN, "Loopback is asked for first")
        now.update(ifconfig=LO + EN0_OFF + PDP_AIRPLANE + VPN, vpn=True)
        self.assertIsNone(session.route(), "in Airplane Mode the loopback alone decides")
        now["ifconfig"] = LO + WIFI + PDP_V4 + VPN
        self.assertIsNone(session.route())
        now["ifconfig"] = ""
        self.assertIsNone(session.route(), "no ifconfig: the loopback alone decides, as before")

    def test_a_refused_dial_on_mobile_data_searches_no_other_port(self):
        os.environ.pop("SIBOOT_DEVICE", None)
        knocked, swept = [], []
        self.patch(session, "knock", lambda host, port, answer: knocked.append(port) or session.CLOSED)
        self.patch(session, "_saved_port", lambda: None)
        self.patch(session, "advertised_ports", lambda wait=1.0: [])
        self.patch(session, "_sweep", lambda ports, progress, **kw: swept.append(len(ports)) or (
            49160 if 49160 in ports else None))
        self.patch(netinfo, "run_ifconfig", lambda: (LO + EN0_OFF + PDP_V4 + VPN, "test"))
        with self.assertRaises(session.RefusedOnMobileData) as raised:
            session.endpoint()
        self.assertEqual((knocked, swept), ([session.PAIRING_PORT], []))
        self.assertIsInstance(raised.exception, session.NoRoute)
        self.assertIn("Turn on Airplane Mode", str(raised.exception))
        # On Wi-Fi the other ports are searched, as before.
        self.patch(netinfo, "run_ifconfig", lambda: (LO + WIFI + VPN, "test"))
        self.patch(session.state, "write_private", lambda path, text: None)
        self.assertEqual(session.endpoint(), (session.LOOPBACK, 49160))
        self.assertEqual(len(swept), 1)


if __name__ == "__main__":
    unittest.main()

"""Pairing: the protocol against the rootshell build's Rust code (an
oracle binary built from the rootshell build's src/srp.rs, src/siphash.rs and
src/pairing/opack.rs: set ORACLE to it, else those tests skip), RFC vectors,
and a whole pairing: the announcement through the ways to a stand-in for
mDNSResponder on 127.0.0.1:5353, a mock device (tests/mock_pairing_device.py)
tapping it, the code, M1-M6, the pairing record, the goodbyes; and the
pairing flow around it (events, tries, the record saved) and siboot's task.

    python3 -I tests/test_pairing.py"""

import os
import plistlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import helpers  # noqa: E402,F401  (a scratch SIBOOT_HOME)
import mock_pairing_device as mock_device  # noqa: E402
from siboot import crypto, srp, state  # noqa: E402
from siboot.pairing import announcer, flow, identity, mdns, netinfo, opack, siphash, tlv8, ways  # noqa: E402

ORACLE = os.environ.get("ORACLE")
LOOP = {"wifi": {"iface": "lo", "addr": "127.0.0.1", "mask": "255.0.0.0", "broadcast": "127.255.255.255",
                 "ifindex": 1}, "vpn": None, "v6": None, "inets": [], "inet6s": []}
# A Wi-Fi that runs IPv6 alone, on lo0: ::1 stands in for the address it hands out.
LOOP6 = {"wifi": None, "wifi6": {"iface": "lo0", "addrs": ["::1"], "ifindex": 0}, "vpn": None, "v6": None,
         "inets": [], "inet6s": [("lo0", "::1")]}


def oracle(*args):
    return subprocess.check_output([ORACLE, *args], text=True).split()


def wait(cond, what, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return
        time.sleep(0.05)
    raise AssertionError("timed out: " + what)


# On a Mac, mDNSResponder holds 5353: the announcements go to another port then
# (the code reads mdns.PORT as it sends), for the Responder below to get them.
MDNS_PORT = mdns.PORT
try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as _probe:
        _probe.bind(("", mdns.PORT))
except OSError:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as _probe:
        _probe.bind(("127.0.0.1", 0))
        mdns.PORT = _probe.getsockname()[1]
try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as _rx, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as _tx:
        _rx.bind(("127.0.0.1", 0))
        _tx.sendto(b"probe", _rx.getsockname())
except OSError:
    for _title, _spec in ways.WAYS.values():
        _spec["connect"] = True


class Responder(threading.Thread):
    """Gets what is sent to 127.0.0.1:5353 (or [::1]:5353), as mDNSResponder does."""

    def __init__(self, family=socket.AF_INET):
        super().__init__(daemon=True)
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1" if family == socket.AF_INET else "::1", mdns.PORT))
        self.sock.settimeout(0.2)
        self.heard = []
        self.stop = False

    def run(self):
        while not self.stop:
            try:
                self.heard.append(self.sock.recvfrom(9000)[0])
            except socket.timeout:
                continue
            except OSError:
                return

    def ttls(self, name):
        out = set()
        for p in list(self.heard):
            recs = mdns.parse(p)[2]
            if any(r[2] == mdns.TXT and ("name=%s" % name).encode() in r[5] for r in recs):
                out.add(recs[0][4])
        return out


# Two exchanges of Apple's CoreUtils with a host whose secret b is known (SideInstaller 2.7.0's
# responder.rs): the A it sent, a byte short of the group's width in the first, and both proofs.
COREUTILS = [
    dict(pin="757373", salt="dbdb29ee4e1a08f1c32f9d27d3ef2b2c",
         b="3965f1e69719b588fe187a1d063f2cf75cc57a6ac3f8d35724323e9d8014d476",
         a="60803418ae7de7b60b84b785b101b0e119da179622837fe7abe2c848ea9299191e13e80f538101af23da"
           "9c23d5c1d97064afbe52bba4f82bccccfe2ba59f6d479068c472231885b4525d5783f6737b4de982149b"
           "49da38f7a08d75ebf0ac6693896da043773549f35d3ac566306e9e06e7bcffb60c9dab8d774781c37a69"
           "6c31c82a7e9e67470197dcc0defa2c81f448ad7660c77b9426992df6560996624cf229c4a849b85f7033"
           "3a28079da151cbc1f67edd43870ae222eca428a9ce3776dd1ce7adfefe5d7b3769a39ffac3b96263789c"
           "2c5d136679f2e00702878d9e3f550a99840e9605542e0c503dbc08140f916c258d0b663c3aa88ea75d86"
           "b6707e0355bc004d215ea369f27d027f34ec9c081f33cf77d28dbc6b769808f2724b52130a729239bb0e"
           "a7776b324297932f32b7a07503a0fb86bb3bc87eda4b9be11650add2b99408f116e8f9ffdcfa9bb4571c"
           "83aa14aaf69281c28f28fe89dd0396be20fb1baf4bba220c1d3d08a05a661e3da051e87ef0d445931bed"
           "4b9f7acb39",
         proof="9e9465f33b885ccff91193dfb7ae14825b0858c549162a9a37a4873c47b49bf3d7fb1ca6e47b55ce7862"
               "09c6fd5e76d45715029280a9cdbceaa45462c33f6d9e",
         m2="3cef9d4f4e5d00d78b792f36d2ec1c775eb68baa1dc1f93459166d6ae4badcf893c884fa268de94f69ac"
            "d2654b9ecc94421149446475c2b03ececcaa89839a9f"),
    dict(pin="577376", salt="230027a119519c88d29618eb9317e675",
         b="957f02cd4cd15802c5766260e4b75a8486cf70d58c0cb40f7224c2f8fb792960",
         a="0751f6a0049294f6e42eee9369f6121a550fd73d8660c04f9c61aec576270da6aa874b180cd695913904"
           "a1c7faf0e37601a0afe58e094bfa64a32073b2fb43a230b91ca3448786375daa42e3f7125c7f1cc2f976"
           "8a2e7d2ad8b6a9f2334d4bf3e6fb07dd019f996d57024cbf34d9f1b447e967eb674a10d0627a4ba2f531"
           "fcb55c69533212b2e4110ae30b4944317c79e28c4c905cd528db57427923b35ae9d6a8dbe3d05d0a2ead"
           "dc1ebbd2a6ee4016ee680c76ba191c56f39869b5278fb4bed6f09614706aa193d75ae4edb1d925437637"
           "4cebe47524f1130d56d87fcce3e5bb63f8091eda6dcb895c1f6195714f8110742178010e5e433ccae2b9"
           "dc56018dc4c5a0b4aa019d633f97d01ba96709db7dcfde661e3d9f0a5052f3419fbb78c0df26a3e22062"
           "144200cdfcd5d035649a15b9a4abc37e92ccc0df0ae825c36d49b1199ba2ce741219f0c548e5247e18e3"
           "b2a0d191d7bc174beb72cf1c3109de902a0d69c724c8f3d518ced39c6f2990043361ff49b50ca2b6efe8"
           "d1adf8301da0",
         proof="f9e19931e4c5d117d6c2c7f2843723fd61036bf66e770aac5ea71fbf6ae2961fbc2826ecfc5c91eff067"
               "0d401086e2ae224c13fd2d21cbb9cc66d3448858c6bf",
         m2="b3ca8a5d6fbbd36bfa1b8269ff40036d72247858693bce4ae116b6f971bf7fc8182f8edf05c860450338"
            "092edc1cf0ca2eb8d9175c35072a1061facff0dbe6da")]


class Protocol(unittest.TestCase):
    def test_tlv8(self):
        long = bytes([7]) * 600
        data = tlv8.encode([(tlv8.STATE, b"\x01"), (tlv8.PUBLIC_KEY, long), (tlv8.ERROR, b"")])
        self.assertEqual(len(data), 3 + (2 + 255) * 2 + (2 + 90) + 2)
        self.assertEqual(tlv8.decode(data)[tlv8.PUBLIC_KEY], long)

    def test_opack(self):
        value = {"altIRK": bytes(16), "name": "siboot", "count": 300, "small": 3, "flag": True, "long": "x" * 40}
        self.assertEqual(opack.decode(opack.encode(value)), value)
        ref = bytes([0xE2, 0x44]) + b"name" + bytes([0x46]) + b"iPhone" + bytes([0x45]) + b"model" + bytes([0xA1])
        self.assertEqual(opack.decode(ref), {"name": "iPhone", "model": "iPhone"})

    def test_siphash_vector(self):
        self.assertEqual(siphash.siphash24(bytes(range(16)), bytes(range(15))), 0xA129CA6149BE45E5)

    def test_srp_both_sides_agree(self):
        salt = os.urandom(16)
        x = srp.x_with_user(srp.PAIR_SETUP, salt, b"Pair-Setup", b"123456")
        server, client = srp.Server(srp.PAIR_SETUP, b"Pair-Setup", salt, x), srp.Client(srp.PAIR_SETUP)
        mine = client.process(b"Pair-Setup", salt, server.public(), x)
        self.assertEqual(mine.client_proof, server.process(client.public()).client_proof)

    def test_srp_against_apples_coreutils(self):
        """A shorter A (its top byte zero, about one time in 256) is hashed
        as it was sent: one pairing in 128 failed in SideInstaller until
        2.7.0 for padding it."""
        for v in COREUTILS:
            v = dict(v, **{k: bytes.fromhex(v[k]) for k in ("salt", "b", "a", "proof", "m2")})
            for pin, right in ((v["pin"], True), ("000000", False)):
                x = srp.x_with_user(srp.PAIR_SETUP, v["salt"], b"Pair-Setup", pin.encode())
                server = srp.Server(srp.PAIR_SETUP, b"Pair-Setup", v["salt"], x)
                server.b = int.from_bytes(v["b"], "big")
                server.big_b = (server.group.k * server.v + pow(5, server.b, srp.N_3072)) % srp.N_3072
                session = server.process(v["a"])
                self.assertEqual(session.client_proof == v["proof"], right)
                self.assertEqual(session.server_proof == v["m2"], right)
        for a in (bytes(384), srp.N_3072.to_bytes(384, "big")):
            with self.assertRaises(ValueError):
                server.process(a)

    def test_chacha_and_ed25519_vectors(self):
        key, nonce = bytes(range(0x80, 0xA0)), bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        plain = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
                 b"sunscreen would be it.")
        sealed = crypto.chacha_seal(key, nonce, plain, aad)
        self.assertEqual(sealed[-16:].hex(), "1ae10b594f09e26a7e902ecbd0600691")     # RFC 8439 2.8.2
        self.assertEqual(crypto.chacha_open(key, nonce, sealed, aad), plain)
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        public = crypto.ed25519_public(seed)                                          # RFC 8032 test 1
        self.assertEqual(public.hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        self.assertEqual(crypto.ed25519_sign(seed, b"").hex()[:32], "e5564300c360ac729086e2cc806e828a")
        self.assertTrue(mock_device.ed25519_verify(public, crypto.ed25519_sign(seed, b"hello"), b"hello"))

    @unittest.skipUnless(ORACLE, "no oracle")
    def test_against_the_rust_code(self):
        salt = os.urandom(16)
        x = srp.x_with_user(srp.PAIR_SETUP, salt, b"Pair-Setup", b"04217")
        server = srp.Server(srp.PAIR_SETUP, b"Pair-Setup", salt, x)
        a_hex, m1_hex = oracle("client", salt.hex(), server.public().hex(), "04217")
        self.assertEqual(server.process(bytes.fromhex(a_hex)).client_proof.hex(), m1_hex)
        key = bytes(range(16))
        self.assertEqual("%016x" % siphash.siphash24(key, b"01234567"), oracle("siphash", key.hex(), "01234567")[0])
        value = {"altIRK": bytes([7]) * 16, "btAddr": "11:22:33:44:55:66", "count": 300, "small": 3,
                 "flag": True, "long": "x" * 40}
        self.assertEqual(opack.encode(value), bytes.fromhex(oracle("opack")[0]))

    def test_txt_keys(self):
        ident = identity.HostIdentity.generate()
        self.assertEqual([k for k, _ in ident.txt("siboot")],
                         ["name", "identifier", "authTag", "model", "flags", "ver", "minVer"])


class Pairing(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.responder = Responder()
        self.responder.start()
        self.states = []
        self.a = announcer.Announcer(self.dir, "siboot", ("uni-wifi", "bc-subnet", "uni6"), net_info=LOOP,
                                     on_state=lambda s, t: self.states.append((s, t)))

    def tearDown(self):
        self.a.stop()
        self.responder.stop = True
        self.responder.sock.close()

    def test_announce_tap_pair(self):
        self.assertTrue(self.a.start())
        self.assertEqual([w.id for w in self.a.ways], ["uni-wifi", "bc-subnet"])   # no IPv6 here
        wait(lambda: 120 in self.responder.ttls("siboot"), "the announcement")
        port = self.a.ann.port
        result = mock_device.pair("127.0.0.1", port, lambda: wait(lambda: self.a.code, "the code") or self.a.code)
        self.assertEqual(result["identifier"], self.a.identity.identifier)
        wait(lambda: self.a.state == "paired", "paired")
        self.a.wait(5)
        rec = plistlib.loads(self.a.record.to_xml())
        self.assertEqual((rec["identifier"], rec["peer_name"]), (self.a.identity.identifier, "Test device"))
        time.sleep(0.3)
        self.assertIn(0, self.responder.ttls("siboot"))                            # the goodbye
        self.assertFalse(os.path.exists(os.path.join(self.dir, "live.json")))
        self.assertEqual([s for s, _ in self.states], ["announcing", "connected", "code", "paired"])

    def test_wrong_code_then_a_new_one(self):
        self.a.start()
        d = mock_device.Device("127.0.0.1", self.a.ann.port)
        d.start()
        wait(lambda: self.a.code, "the code")
        self.assertIn("error", d.finish("000000" if self.a.code != "000000" else "111111"))
        d.close()
        mock_device.pair("127.0.0.1", self.a.ann.port, lambda: wait(lambda: self.a.tries == 2, "2nd") or self.a.code)
        wait(lambda: self.a.state == "paired", "paired")

    def test_every_pairing_has_a_new_identity(self):
        self.a.start()
        first = self.a.identity.identifier
        self.a.stop()
        b = announcer.Announcer(self.dir, net_info=LOOP)
        b.start()
        self.assertNotEqual(first, b.identity.identifier)
        b.stop()

    def test_a_name_left_announced_is_withdrawn_at_the_next_start(self):
        self.a.start()
        self.a.stop_flag.set()                  # as if a-Shell had been closed
        self.a.thread.join(5)
        self.a._remember()                      # its live.json stays
        self.responder.heard.clear()
        b = announcer.Announcer(self.dir, "Other", net_info=LOOP)
        b.sweep()
        self.assertIn(0, self.responder.ttls("siboot"))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "live.json")))

    def test_no_wifi(self):
        a = announcer.Announcer(self.dir, net_info={"wifi": None})
        self.assertFalse(a.start())
        self.assertEqual(a.state, "failed")
        self.assertIn("join Wi-Fi", flow._why(a.error))

    def test_a_wifi_that_runs_ipv6_alone(self):
        """Announced at its IPv6 address, which Settings dials; nothing of the
        address in the log."""
        heard, logged = Responder(socket.AF_INET6), []
        heard.start()
        a = announcer.Announcer(self.dir, "siboot", net_info=LOOP6, on_log=logged.append)
        try:
            self.assertTrue(a.start(), a.error)
            self.assertEqual([w.id for w in a.ways], ["uni6-global"], "lo0 gives no link-local one here")
            wait(lambda: 120 in heard.ttls("siboot"), "the announcement")
            kinds = [r[2] for r in mdns.parse(heard.heard[0])[2]]
            self.assertEqual((kinds.count(mdns.A), kinds.count(mdns.AAAA)), (0, 1))
            result = mock_device.pair("::1", a.ann.port, lambda: wait(lambda: a.code, "the code") or a.code)
            self.assertEqual(result["identifier"], a.identity.identifier)
            wait(lambda: a.state == "paired", "paired")
            a.wait(5)
            wait(lambda: 0 in heard.ttls("siboot"), "the goodbye")
            # One left announced by a run that ended at once is withdrawn too.
            a._remember()
            heard.heard.clear()
            announcer.Announcer(self.dir, "Other", net_info=LOOP6).sweep()
            wait(lambda: 0 in heard.ttls("siboot"), "the goodbye at the next start")
        finally:
            a.stop()
            heard.stop = True
            heard.sock.close()
        text = "\n".join(logged)
        self.assertIn("AAAA (this Wi-Fi runs IPv6 alone)", text)
        self.assertIn("connected from an IPv6 address", text)
        self.assertNotIn("::1", text)

    def made_again(self, port, listener, first_ways):
        """New sockets, the same name on the same port, and the device still pairs."""
        wait(lambda: self.a.listener is not listener, "the listener made again")
        self.assertEqual(self.a.ann.port, port)
        self.assertTrue(all(w.sock is None for w in first_ways))
        self.assertEqual([w.id for w in self.a.ways], ["uni-wifi", "bc-subnet"])
        result = mock_device.pair("127.0.0.1", port, lambda: wait(lambda: self.a.code, "the code") or self.a.code)
        self.assertEqual(result["identifier"], self.a.identity.identifier)
        wait(lambda: self.a.state == "paired", "paired")

    def test_sockets_made_again_after_a_suspension(self):
        """iOS stopped a-Shell (the Picture in Picture closed) and may have
        taken its sockets: on_suspend says how long, and they're made again."""
        clock = Clock()
        announcer.time = clock
        try:
            suspended = []
            self.a.on_suspend = suspended.append
            self.assertTrue(self.a.start())
            wait(lambda: 120 in self.responder.ttls("siboot"), "the announcement")
            port, listener, first = self.a.ann.port, self.a.listener, list(self.a.ways)
            clock.skew += 60
            wait(lambda: suspended, "the suspension")
            self.assertAlmostEqual(suspended[0], 60, delta=2)
            self.made_again(port, listener, first)
        finally:
            announcer.time = time

    def test_a_listener_ios_took_is_made_again(self):
        self.assertTrue(self.a.start())
        port, listener, first = self.a.ann.port, self.a.listener, list(self.a.ways)
        listener.close()
        self.made_again(port, listener, first)

    def test_sends_that_stop_getting_through_make_the_sockets_again(self):
        self.assertTrue(self.a.start())
        wait(lambda: self.a.sent_once, "a send")
        port, listener, first = self.a.ann.port, self.a.listener, list(self.a.ways)
        for w in first:
            w.sock.close()
        self.made_again(port, listener, first)


class Clock:
    """time for the announcer, `skew` seconds ahead: a suspension."""

    def __init__(self):
        self.skew = 0

    def time(self):
        return time.time() + self.skew

    def sleep(self, seconds):
        time.sleep(seconds)


class Flow(unittest.TestCase):
    """flow.run as the store runs it: events, the record saved and read back,
    a wrong code then the right one."""

    def setUp(self):
        self.responder = Responder()
        self.responder.start()
        self.discover = netinfo.discover
        netinfo.discover = lambda: LOOP
        try:
            os.remove(flow.record_path())
        except OSError:
            pass

    def tearDown(self):
        netinfo.discover = self.discover
        self.responder.stop = True
        self.responder.sock.close()

    def run_flow(self, device):
        events, out = [], {}

        def on_event(kind, value):
            events.append((kind, value))

        def target():
            try:
                out["record"] = flow.run(on_event)
            except flow.Failed as e:
                out["error"] = str(e)

        t = threading.Thread(target=target, daemon=True)
        t.start()
        wait(lambda: ("waiting", None) in events, "waiting")
        port = self.port_announced()
        device(port, events)
        t.join(15)
        return events, out

    def port_announced(self):
        wait(lambda: any(mdns.SRV in [r[2] for r in mdns.parse(p)[2]] for p in self.responder.heard), "the SRV")
        for p in self.responder.heard:
            for r in mdns.parse(p)[2]:
                if r[2] == mdns.SRV:
                    return int.from_bytes(r[5][4:6], "big")

    def test_pairs_and_saves_the_record(self):
        def device(port, events):
            mock_device.pair("127.0.0.1", port, lambda: wait(lambda: any(k == "code" for k, _ in events), "code")
                             or next(v for k, v in events if k == "code")[0])

        events, out = self.run_flow(device)
        self.assertNotIn("error", out)
        self.assertEqual([k for k, _ in events], ["waiting", "code", "paired"])
        self.assertEqual(events[-1], ("paired", "Test device"))
        saved = flow.load_record()
        self.assertEqual(saved.peer.name, "Test device")
        self.assertEqual(saved.to_xml(), out["record"].to_xml())
        self.assertEqual(oct(os.stat(flow.record_path()).st_mode & 0o777), "0o600")

    def test_wrong_code_then_the_new_one(self):
        def device(port, events):
            d = mock_device.Device("127.0.0.1", port)
            d.start()
            wait(lambda: any(k == "code" for k, _ in events), "code")
            code = next(v for k, v in events if k == "code")[0]
            self.assertIn("error", d.finish("000000" if code != "000000" else "111111"))
            d.close()
            wait(lambda: ("wrong", 4) in events, "wrong")
            mock_device.pair("127.0.0.1", port, lambda: wait(
                lambda: [v for k, v in events if k == "code"][-1][1] == 2, "the second code")
                or [v for k, v in events if k == "code"][-1][0])

        events, out = self.run_flow(device)
        self.assertNotIn("error", out)
        self.assertEqual([k for k, _ in events], ["waiting", "code", "wrong", "code", "paired"])

    def test_five_wrong_codes_end_it(self):
        def device(port, events):
            for n in range(1, flow.TRIES + 1):
                d = mock_device.Device("127.0.0.1", port)
                d.start()
                wait(lambda: [v for k, v in events if k == "code"][-1:] and
                     [v for k, v in events if k == "code"][-1][1] == n, "code %d" % n)
                code = [v for k, v in events if k == "code"][-1][0]
                self.assertIn("error", d.finish("000000" if code != "000000" else "111111"))
                d.close()
                wait(lambda: ("wrong", flow.TRIES - n) in events, "wrong %d" % n)

        events, out = self.run_flow(device)
        self.assertNotIn("record", out)
        self.assertIn("5 times in a row. It isn't your iPhone's passcode", out["error"])
        self.assertEqual([v for k, v in events if k == "wrong"], [4, 3, 2, 1, 0])

    def test_a_suspension_is_told(self):
        clock = Clock()
        announcer.time = clock
        # The iPhone connects once the listener is made again, as it would
        # after the new announcement: connecting while the old one closes is
        # reset.
        reopened, reopen = threading.Event(), announcer.Announcer._reopen

        def reopen_and_tell(ann):
            done = reopen(ann)
            if done:
                reopened.set()
            return done
        announcer.Announcer._reopen = reopen_and_tell
        try:
            def device(port, events):
                clock.skew += 45
                wait(lambda: any(k == "suspended" for k, _ in events), "the suspension")
                wait(reopened.is_set, "the sockets made again")
                mock_device.pair("127.0.0.1", port, lambda: wait(lambda: any(k == "code" for k, _ in events), "code")
                                 or next(v for k, v in events if k == "code")[0])

            events, out = self.run_flow(device)
        finally:
            announcer.time = time
            announcer.Announcer._reopen = reopen
        self.assertNotIn("error", out)
        self.assertEqual([k for k, _ in events], ["waiting", "suspended", "code", "paired"])
        # 45 s skipped, plus however long the watch took to see it.
        self.assertTrue(44 <= dict(events)["suspended"] < 60)

    def test_cancelled(self):
        cancel = threading.Event()
        out = {}

        def target():
            try:
                flow.run(lambda k, v: None, cancel)
            except flow.Failed as e:
                out["error"] = str(e)

        t = threading.Thread(target=target, daemon=True)
        t.start()
        self.port_announced()
        self.responder.heard.clear()
        cancel.set()
        t.join(5)
        self.assertEqual(out.get("error"), flow.CANCELLED)
        wait(lambda: 0 in self.responder.ttls("siboot"), "the goodbye")


class SibootTask(unittest.TestCase):
    """Pairing as Tools › Pairing starts it (siboot's task): its popup first,
    then the code in the page's state while the iPhone asks for it, gone
    after; the iPhone's name in the state."""

    def setUp(self):
        self.responder = Responder()
        self.responder.start()
        self.discover = netinfo.discover
        netinfo.discover = lambda: LOOP
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            os.environ["SIBOOT_DEVICE"] = "127.0.0.1:%d" % s.getsockname()[1]   # nothing answers there
        try:
            os.remove(flow.record_path())
        except OSError:
            pass

    def tearDown(self):
        netinfo.discover = self.discover
        os.environ.pop("SIBOOT_DEVICE", None)
        self.responder.stop = True
        self.responder.sock.close()

    def test_pair_task(self):
        from siboot import app as app_mod
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("pairing", "Pairing", lambda a: a.pair_again()))
        wait(lambda: (siboot.snapshot()["question"] or {}).get("kind") == "pairing", "the pairing popup")
        q = siboot.snapshot()["question"]
        self.assertEqual((q["title"], q["button"]), ("Pair this iPhone", "Start pairing"))
        self.assertTrue(siboot.answer(q["id"], True))
        wait(lambda: siboot.snapshot()["task"]["status"] == "Waiting for Settings", "waiting for Settings")
        self.assertEqual(siboot.snapshot()["pairing"], {"code": None})
        port = Flow.port_announced(self)
        codes = []

        def code():
            wait(lambda: (siboot.snapshot()["pairing"] or {}).get("code"), "the code in the page's state")
            codes.append(siboot.snapshot()["pairing"]["code"])
            return codes[-1]

        mock_device.pair("127.0.0.1", port, code)
        wait(lambda: not siboot.snapshot()["task"]["running"], "the task's end", 30)
        snap = siboot.snapshot()
        self.assertEqual(snap["task"]["error"], "")
        self.assertEqual(snap["task"]["result"], "Paired with Test device.")
        self.assertEqual((snap["device"]["paired"], snap["device"]["name"]), (True, "Test device"))
        self.assertIsNone(snap["pairing"])
        self.assertEqual(len(codes[0]), 6)
        self.assertEqual(flow.load_record().peer.name, "Test device")

    def test_cancel_closes_the_popup_and_ends_the_task(self):
        from siboot import app as app_mod
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("pairing", "Pairing", lambda a: a.pair_again()))
        wait(lambda: siboot.snapshot()["question"], "the pairing popup")
        siboot.cancel_task()
        snap = siboot.snapshot()
        self.assertEqual((snap["task"]["running"], snap["task"]["error"], snap["question"]), (False, "Cancelled.", None))
        wait(lambda: not siboot.busy(), "the task's thread to end")
        self.assertEqual(siboot.snapshot()["task"]["error"], "Cancelled.")


class Ways(unittest.TestCase):
    def test_destinations(self):
        info = {"wifi": {"iface": "en0", "addr": "192.168.1.127", "broadcast": "192.168.1.255", "ifindex": 16},
                "v6": "fe80::1", "inet6s": [("en0", "fe80::1%en0"), ("en0", "2a02::99b"), ("pdp_ip0", "2a00::1")]}
        net = ways.Net(info)
        d = {w: ways.Way(net, w).destinations() for w in ways.WAYS}
        self.assertEqual(MDNS_PORT, 5353)
        port = mdns.PORT
        self.assertEqual(d["uni-wifi"], [("192.168.1.127", port)])
        self.assertEqual(d["bc-subnet"], [("192.168.1.255", port)])
        self.assertEqual(d["uni6"], [("fe80::1", port, 0, 16)])
        self.assertEqual(d["uni6-global"], [("2a02::99b", port, 0, 0)])
        self.assertEqual(net.ways(ways.DEFAULT), list(ways.DEFAULT), "IPv6 beside IPv4 changes nothing")
        self.assertEqual(d["uni-theirs"], [], "no other iPhone's address")
        self.assertEqual(ways.Way(ways.Net(info, "192.168.1.42"), "uni-theirs").destinations(), [("192.168.1.42", port)])

    def test_a_wifi_that_runs_ipv6_alone(self):
        info = {"wifi": None, "wifi6": {"iface": "en0", "addrs": ["2a02::99b"], "ifindex": 16}, "v6": "fe80::1",
                "inet6s": [("en0", "fe80::1%en0"), ("en0", "2a02::99b")]}
        net = ways.Net(info)
        self.assertEqual((net.ip, net.joined, net.ways(ways.DEFAULT)), (None, True, ["uni6", "uni6-global"]))
        self.assertEqual([ways.Way(net, w).destinations() for w in ways.IPV6_ONLY],
                         [[("fe80::1", mdns.PORT, 0, 16)], [("2a02::99b", mdns.PORT, 0, 0)]])
        self.assertNotIn("2a02", net.described())
        self.assertFalse(ways.Net({"wifi": None}).joined)

    def test_no_public_address_in_the_log(self):
        self.assertEqual([ways.for_log((a, 5)) for a in ("192.168.1.42", "::ffff:192.168.1.42",
                                                         "fe80::1c2:3ff:fe4a:5b6c%en0", "2607:fb90:1234:5678::9")],
                         ["192.168.1.42", "192.168.1.42", "fe80::1c2:3ff:fe4a:5b6c", "an IPv6 address"])


class TheirFlow(unittest.TestCase):
    """Side by Side's: another iPhone's Settings pairs with this one."""
    setUp, tearDown = Flow.setUp, Flow.tearDown

    def test_nothing_of_it_is_saved(self):
        """Its name in Settings is another one, what this iPhone is paired
        with stays, and who it was and where come back."""
        flow.import_file(plistlib.dumps(identity.HostIdentity.generate().base_dict()), "mine.plist")
        events, out = [], {}
        t = threading.Thread(target=lambda: out.update(got=flow.run_theirs(lambda k, v: events.append((k, v)),
                                                                          address="127.0.0.1")))
        t.start()
        port = Flow.port_announced(self)
        code = lambda: wait(lambda: any(k == "code" for k, _ in events), "the code") or \
            next(v[0] for k, v in events if k == "code")
        host = mock_device.pair("127.0.0.1", port, code)
        t.join(10)
        record, address = out["got"]
        self.assertEqual((record.peer.name, address), ("Test device", "127.0.0.1"))
        self.assertEqual(host["identifier"], record.host.identifier)
        self.assertEqual([k for k, _ in events], ["waiting", "code", "paired"])
        texts = [r[5] for packet in self.responder.heard for r in mdns.parse(packet)[2] if r[2] == mdns.TXT]
        self.assertTrue(any(flow.THEIR_NAME.encode() in t for t in texts), texts)
        self.assertFalse(os.path.exists(flow.record_path()))
        self.assertEqual(flow.load_record().imported, "mine.plist")

    def test_the_goodbye_of_a_run_that_was_closed_goes_there_too(self):
        a = announcer.Announcer(state.home(), flow.THEIR_NAME, ways.THEIRS, net_info=LOOP, theirs="127.0.0.1")
        a.start()
        a.stop_flag.set()
        a.thread.join(5)
        a._remember()
        self.responder.heard.clear()
        sent = []
        way = ways.Way.destinations
        with unittest.mock.patch.object(ways.Way, "destinations", lambda w: sent.append(w.id) or way(w)):
            announcer.Announcer(state.home(), "Other", net_info=LOOP).sweep()
        self.assertIn("uni-theirs", sent)
        self.assertIn(0, self.responder.ttls("siboot"))


class PointerTarget(unittest.TestCase):
    def test_parse_gives_the_name_a_ptr_points_to(self):
        a = mdns.Announcement("_remotepairing._tcp.local", "ABC-123", "host.local", ["192.168.1.7"], 49152, [])
        records = mdns.parse(a.packet(120))[2]
        self.assertEqual([r[6] for r in records if r[2] == mdns.PTR], ["ABC-123._remotepairing._tcp.local"])
        self.assertTrue(all(r[6] is None for r in records if r[2] != mdns.PTR))


# ifconfig as a user's iPhone14,5 gave it (BariStore 1.3.3: "Not on Wi-Fi", by way of siboot X): Wi-Fi on en2,
# nothing on en0, Personal Hotspot's bridge and a loopback's tunnel beside it.
EN2 = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500
\tether 1a:2b:3c:4d:5e:6f
en2: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::1c2d:3e4f:5a6b:7c8d%en2 prefixlen 64 secured scopeid 0xc
\tinet 192.168.1.7 netmask 0xffffff00 broadcast 192.168.1.255
pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1500
\tinet 10.120.4.9 --> 10.120.4.9 netmask 0xff000000
bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 172.20.10.1 netmask 0xfffffff0 broadcast 172.20.10.15
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
\tinet 10.7.1.1 --> 10.7.0.1 netmask 0xffffff00
"""


class WifiInterface(unittest.TestCase):
    def setUp(self):
        self.run, self.route = netinfo.run_ifconfig, netinfo.route_address
        netinfo.route_address = lambda: None

    def tearDown(self):
        netinfo.run_ifconfig, netinfo.route_address = self.run, self.route

    def test_wifi_on_en2(self):
        netinfo.run_ifconfig = lambda: (EN2, "subprocess")
        self.assertTrue(netinfo.links().wifi)
        info = netinfo.discover()
        self.assertEqual((info["wifi"]["iface"], info["wifi"]["addr"], info["wifi"]["broadcast"]),
                         ("en2", "192.168.1.7", "192.168.1.255"))
        self.assertEqual(info["v6"], "fe80::1c2d:3e4f:5a6b:7c8d")
        self.assertEqual(info["vpn"]["addr"], "10.7.1.1")

    def test_mobile_data_and_hotspot_are_not_wifi(self):
        text = EN2.replace("\tinet 192.168.1.7 netmask 0xffffff00 broadcast 192.168.1.255\n", "")
        netinfo.run_ifconfig = lambda: (text, "subprocess")
        self.assertFalse(netinfo.links().wifi)
        self.assertIsNone(netinfo.discover()["wifi"])

    def test_watch_key_moves_only_with_the_network(self):
        # Ann: the light watch -- the hotspot bridge sleeping away or the
        # loopback tunnel going must move the key; unrelated interfaces
        # (awdl and friends) must not.
        key = netinfo.watch_key_of(EN2)
        self.assertIn(("bridge100", True, "172.20.10.1", ""), key)
        self.assertIn(("utun4", True, "10.7.1.1", "10.7.0.1"), key)
        no_hotspot = EN2.replace("bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
                                 "\tinet 172.20.10.1 netmask 0xfffffff0 broadcast 172.20.10.15\n", "")
        self.assertNotEqual(netinfo.watch_key_of(no_hotspot), key)
        noisy = EN2 + "awdl0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n\tinet6 fe80::1%awdl0 prefixlen 64\n"
        self.assertEqual(netinfo.watch_key_of(noisy), key)

    def test_the_routed_address_first_then_en0(self):
        text = EN2.replace("en0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n",
                           "en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 10.0.0.5 netmask 0xffffff00\n")
        netinfo.run_ifconfig = lambda: (text, "subprocess")
        self.assertEqual(netinfo.discover()["wifi"]["iface"], "en0")
        netinfo.route_address = lambda: "192.168.1.7"
        self.assertEqual(netinfo.discover()["wifi"]["iface"], "en2")


if __name__ == "__main__":
    unittest.main()

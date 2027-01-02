"""Apple sign-in from end to end (gsa.login and gsa.resume), over real HTTP
and WebSockets, against stand-ins on local ports for anisette v3 servers and
for GrandSlam: the identity Apple refuses with -29004 and what replaces it,
the saved sign-in's own identity kept meanwhile, the serial number identities
are made and sign in with (SideInstaller 2.7.3), the client reported through
each server, which servers are tried and in what order, and what sign-in says
when Apple, an anisette server or the internet can't be reached (SideInstaller
2.7.0); what a client config set by hand changes of it. Then a connection lost
while signing.

    python3 -I tests/test_signin.py"""

import base64
import hashlib
import http.server
import json
import os
import plistlib
import socket
import struct
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401  (a scratch SIBOOT_HOME)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from siboot import app as app_mod, handoff, http as bhttp, install, state  # noqa: E402
from siboot.apple import anisette, gsa, portal  # noqa: E402
from test_apple import Apple  # noqa: E402

SIERRA = "<iMac11,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
JKCOXSON = "<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
PC = "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKitWin/1 (com.apple.iCloud/7021)>"
KEY = bytes(range(32))
SERIAL = "X-Apple-I-SRL-NO"


class GrandSlam:
    """Apple's side, one for every server of a test. `refuse(n)`: whether the
    `n`th identity Apple sees (from 1) gets -29004, each time it's offered. An
    `init` that names no app gets -20970 before that, whoever it's for."""

    def __init__(self, refuse=lambda n: False, password="right"):
        self.refuse, self.password, self.down = refuse, password, None
        self.identities, self.clients, self.inits, self.apps = [], [], [], set()
        self.headers, self.cpds = [], []        # of each request; of each sign-in and token request
        self.sessions, self.lock = {}, threading.Lock()
        self.bad_client = "<macOS;"         # Apple's edge answers these with HTTP 503
        self.turned_down = None             # (HTTP status, error number) for a provisioning request with a serial number
        self.asked_with = []                # the serial number of each provisioning request, or None
        self.serial_refused = lambda serial: False   # -20970 for this serial number at init

    def provisioning(self, serial):
        """(HTTP status, error number) for one of the two requests."""
        self.asked_with.append(serial)
        return self.turned_down if serial and self.turned_down else (200, 0)

    def request(self, r, client, app):
        device = r["cpd"]["X-Mme-Device-Id"]
        self.apps.add((r["o"], app))
        self.cpds.append(r["cpd"])
        if r["o"] == "init" and not app:
            return {"Status": {"ec": -20970, "hsc": 200, "em": "Your account information was entered incorrectly."}}
        with self.lock:
            if device not in self.identities:
                self.identities.append(device)
            n = self.identities.index(device) + 1
        if r["o"] == "init":
            if self.serial_refused(r["cpd"].get(SERIAL)):
                return {"Status": {"ec": -20970, "hsc": 200, "em": "Your account information was entered incorrectly."}}
            self.inits.append((n, client))
            if self.refuse(n):
                return {"Status": {"ec": -29004, "hsc": 433, "em": "This action could not be completed due to "
                                   "possible environment mismatch."}}
            self.sessions[device] = Apple(self.password)
            self.sessions[device].session_data.update(sk=KEY, c=b"cookie")
        if r["o"] == "apptokens":
            token = plistlib.dumps({"status-code": 200, "t": {"com.apple.gs.xcode.auth": {
                "token": "xcode-%d" % n, "expiry": int(time.time() * 1000) + 3600_000}}})
            nonce = os.urandom(16)
            return {"et": b"XYZ" + nonce + AESGCM(KEY).encrypt(nonce, token, b"XYZ"), "Status": {"ec": 0}}
        return self.sessions[device].plist_post(None, {"Request": r})


class Server(http.server.ThreadingHTTPServer):
    """One anisette v3 server; and, on the same port, GrandSlam. `minted`:
    the keychain identifiers it provisioned."""
    daemon_threads = True

    def __init__(self, apple, client_info=SIERRA, broken=None):
        super().__init__(("127.0.0.1", 0), Handler)
        self.apple, self.client_info, self.broken = apple, client_info, broken
        self.minted, self.asked = [], 0
        self.url = "http://127.0.0.1:%d" % self.server_address[1]
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def handle_error(self, request, client_address):
        pass


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def answer(self, status, body, kind):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def json(self, v, status=200):
        self.answer(status, json.dumps(v).encode(), "application/json")

    def plist(self, v, status=200):
        self.answer(status, plistlib.dumps(v), "text/x-xml-plist")

    def refused_at_the_edge(self):
        client = self.headers.get("X-Mme-Client-Info") or ""
        self.server.apple.clients.append(client)
        self.server.apple.headers.append(dict(self.headers.items(), path=self.path))
        if self.server.apple.down or self.server.apple.bad_client in client:
            self.answer(self.server.apple.down or 503, b"<html>Service Unavailable</html>", "text/html")
            return True
        return False

    def do_GET(self):
        if self.path == "/v3/client_info":
            self.server.asked += 1
            if self.server.broken == "info":
                return self.json({"error": "no"}, 500)
            return self.json({"client_info": self.server.client_info, "user_agent": "akd/1.0"})
        if self.path == "/v3/provisioning_session":
            return self.provision()
        if self.path == "/lookup":
            if self.refused_at_the_edge():
                return None
            base = self.server.url
            return self.plist({"urls": {"gsService": base + "/gs", "midStartProvisioning": base + "/start",
                                        "midFinishProvisioning": base + "/finish"}})
        return self.answer(404, b"", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/v3/get_headers":
            d = json.loads(body)
            if base64.b64decode(d["identifier"]) not in self.server.minted:
                return self.json({"result": "GetHeadersError", "message": "-45061"})
            return self.json({"result": "Headers", "X-Apple-I-MD-M": "machine", "X-Apple-I-MD": "otp",
                              "X-Apple-I-MD-RINFO": "17106176"})
        if self.refused_at_the_edge():
            return None
        if self.path in ("/start", "/finish"):
            status, ec = self.server.apple.provisioning(self.headers.get(SERIAL))
            if status != 200:
                return self.answer(status, b"<html>No</html>", "text/html")
            if ec:
                return self.plist({"Response": {"Status": {"ec": ec, "em": "No."}}})
            given = {"spim": "spim"} if self.path == "/start" else {"ptm": "ptm", "tk": "tk"}
            return self.plist({"Response": dict(given, Status={"ec": 0})})
        if self.path == "/gs":
            return self.plist({"Response": self.server.apple.request(
                plistlib.loads(body)["Request"], self.headers.get("X-Mme-Client-Info"),
                self.headers.get("X-Apple-Client-App-Name"))})
        return self.answer(404, b"", "text/plain")

    def provision(self):
        self.send_response(101)
        self.end_headers()
        self.close_connection = True

        def ask(message):
            text = json.dumps(message).encode()
            self.wfile.write(struct.pack(">BBH", 0x81, 126, len(text)) + text)
            self.wfile.flush()

        def told():
            _, n = self.rfile.read(2)
            n &= 0x7F
            if n == 126:
                n, = struct.unpack(">H", self.rfile.read(2))
            mask = self.rfile.read(4)
            return json.loads(bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(n))))

        if self.server.broken == "provisioning":
            return ask({"result": "Error", "message": "library not loaded"})
        ask({"result": "GiveIdentifier"})
        identifier = base64.b64decode(told()["identifier"])
        ask({"result": "GiveStartProvisioningData"})
        assert told()["spim"] == "spim"
        ask({"result": "GiveEndProvisioningData", "cpim": "cpim"})
        assert told() == {"ptm": "ptm", "tk": "tk"}
        self.server.minted.append(identifier)
        ask({"result": "ProvisioningSuccess", "adi_pb": base64.b64encode(b"adi for " + identifier).decode()})


class Store:
    """The client that reads SideStore's live list of servers."""

    def get(self, url, **kw):
        raise bhttp.HttpError("no list in a test")


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return "http://127.0.0.1:%d" % s.getsockname()[1]


class Case(unittest.TestCase):
    def setUp(self):
        for name in os.listdir(state.path("")):
            if name.startswith(("anisette", "account", "settings")):
                os.remove(state.path(name))
        self.statuses, self.logged = [], []
        self.servers = []
        self.patch(gsa.time, "sleep", lambda s: None)
        self.patch(gsa, "log", self.logged.append)

    def patch(self, *a, **kw):
        p = mock.patch.object(*a, **kw)
        p.start()
        self.addCleanup(p.stop)

    def serve(self, apple, infos=(SIERRA, SIERRA, SIERRA), broken=()):
        """`infos`: what each server advertises."""
        self.servers = [Server(apple, info, dict(broken).get(i)) for i, info in enumerate(infos)]
        for s in self.servers:
            self.addCleanup(s.server_close)
            self.addCleanup(s.shutdown)
        self.patch(anisette, "SERVERS", [s.url for s in self.servers])
        self.patch(gsa, "URL_BAG", self.servers[0].url + "/lookup")

    def login(self, password="right", ask=lambda prompt: None):
        return gsa.login("Me@Example.com ", password, ask, self.statuses.append, Store())

    def identities(self):
        """The identities on the disk."""
        out = []
        for name in sorted(os.listdir(state.path(""))):
            if name.startswith("anisette-") and name.endswith(".plist"):
                with open(state.path(name), "rb") as f:
                    out.append(bytes(plistlib.load(f)["keychain_identifier"]))
        return out


class SignIn(Case):
    def test_first_sign_in(self):
        self.serve(GrandSlam())
        gs, account = self.login()
        self.assertEqual((account.email, account.xcode_token), ("me@example.com", "xcode-1"))
        # Each real step, as it starts: trying, provisioning the new
        # identity, then the password exchange.
        self.assertEqual(self.statuses, ["Signing in to Apple", "Setting up a new sign-in identity",
                                         "Signing in to Apple"])
        self.assertEqual(self.identities(), self.servers[0].minted)
        self.assertEqual(gsa.saved_route(), (self.servers[0].url, anisette.CURRENT_MAC))

    def test_a_refused_identity_gives_way_to_another(self):
        apple = GrandSlam(refuse=lambda n: n <= 2)
        self.serve(apple)
        _, account = self.login()
        self.assertEqual(account.xcode_token, "xcode-3")
        self.assertEqual(self.statuses,
                         ["Signing in to Apple", "Setting up a new sign-in identity", "Signing in to Apple",
                          "Signing in to Apple (attempt 2)", "Setting up a new sign-in identity",
                          "Signing in to Apple",
                          "Signing in to Apple (attempt 3)", "Setting up a new sign-in identity",
                          "Signing in to Apple"])
        # Three from the same server, the one that worked alone on the disk.
        self.assertEqual([len(s.minted) for s in self.servers], [3, 0, 0])
        self.assertEqual(self.identities(), self.servers[0].minted[2:])
        self.assertEqual([n for n, _ in apple.inits], [1, 2, 3], "each asked about once")
        self.assertIn("trying another (3 of %d)" % gsa.IDENTITIES, " ".join(self.logged))
        # Next time: straight in, with that one.
        self.login()
        self.assertEqual(sum(len(s.minted) for s in self.servers), 3)

    def test_the_password_exchange_names_siboot_and_the_token_request_does_not(self):
        apple = GrandSlam(refuse=lambda n: n == 1)
        self.serve(apple)
        self.login()
        self.assertEqual(apple.apps, {("init", "siboot"), ("complete", "siboot"), ("apptokens", None)})

    def test_without_an_app_apple_blames_the_account(self):
        # What every sign-in got on 25 December 2026, for addresses that are right.
        apple = GrandSlam()
        self.serve(apple)
        self.patch(gsa, "APP_NAME", "")
        with self.assertRaises(gsa.WrongPassword) as caught:
            self.login()
        self.assertEqual(apple.inits, [], "the account isn't looked up")
        self.assertIn("before checking your password (-20970", str(caught.exception))
        self.assertNotIn("rejected the email or password", str(caught.exception))

    def test_enough_on_each_of_two_servers_then_the_rest_is_left_alone(self):
        apple = GrandSlam(refuse=lambda n: True)
        self.serve(apple, (SIERRA, SIERRA, SIERRA, SIERRA))
        with self.assertRaises(gsa.Mismatch) as caught:
            self.login()
        self.assertEqual([len(s.minted) for s in self.servers], [gsa.IDENTITIES, gsa.IDENTITIES, 0, 0])
        self.assertEqual(self.identities(), [], "the next sign-in doesn't start with a refused one")
        self.assertIn("isn't about your Apple ID or your password", str(caught.exception))
        self.assertEqual({c for _, c in apple.inits}, {anisette.CURRENT_MAC_CLIENT_INFO})

    def test_a_pc_is_tried_after_the_macs(self):
        macs = 2 * gsa.IDENTITIES
        apple = GrandSlam(refuse=lambda n: n <= macs)
        self.serve(apple, (SIERRA, SIERRA, SIERRA, PC))
        _, account = self.login()
        self.assertEqual([len(s.minted) for s in self.servers], [gsa.IDENTITIES, gsa.IDENTITIES, 0, 1])
        self.assertEqual(apple.inits[-1], (macs + 1, PC))
        self.assertEqual(gsa.saved_route(), (self.servers[3].url, anisette.ADVERTISED))

    def test_the_saved_sign_ins_identity_stays_until_another_signed_in(self):
        apple = GrandSlam()
        self.serve(apple)
        _, account = self.login()
        account.save()
        before = self.identities()
        # Apple takes the saved token still, but no sign-in from that identity.
        apple.refuse = lambda n: n == 1
        with self.assertRaises(gsa.WrongPassword):
            self.login("wrong")
        self.assertEqual(self.identities(), before)
        gs, renewed = gsa.resume()
        self.assertEqual(gs.anisette.keychain_id, before[0])
        self.assertEqual(renewed.xcode_token, "xcode-1")
        # Once another has signed in, it's the one kept.
        _, account = self.login()
        self.assertEqual(self.identities(), self.servers[0].minted[-1:])
        self.assertNotEqual(self.identities(), before)
        account.save()
        self.assertEqual(gsa.resume()[0].anisette.keychain_id, self.servers[0].minted[-1])

    def test_without_a_saved_sign_in_an_old_identity_isnt_kept(self):
        apple = GrandSlam(refuse=lambda n: n == 1)
        self.serve(apple)
        a = anisette.Anisette.for_claim(self.servers[0].url, {"client_info": SIERRA, "user_agent": ""},
                                        anisette.CURRENT_MAC)
        a.adi_pb = b"adi"
        a._save()
        self.servers[0].minted.append(a.keychain_id)
        self.login()
        self.assertEqual(self.identities(), self.servers[0].minted[1:])

    def test_a_mac_spelled_macos_is_never_claimed(self):
        apple = GrandSlam()
        self.serve(apple, (JKCOXSON,))
        self.login()
        self.assertEqual(set(apple.clients), {anisette.CURRENT_MAC_CLIENT_INFO})
        self.assertIsNone(anisette.claim_info(anisette.ADVERTISED, {"client_info": JKCOXSON, "user_agent": ""}))

    def test_wrong_password_stops_at_once(self):
        self.serve(GrandSlam())
        with self.assertRaises(gsa.WrongPassword):
            self.login("wrong")
        self.assertEqual([s.asked for s in self.servers], [1, 0, 0])

    def test_apple_blocked(self):
        # The anisette server answers and gsa.apple.com doesn't: asked twice, then no other server is tried.
        self.serve(GrandSlam())
        self.patch(gsa, "URL_BAG", closed_port() + "/lookup")
        with self.assertRaises(gsa.Unreachable) as caught:
            self.login()
        said = str(caught.exception)
        self.assertIn("can't reach Apple's sign-in server (gsa.apple.com), though this iPhone has an internet", said)
        self.assertTrue(said.endswith("(connection refused)"), said)
        self.assertEqual([s.asked for s in self.servers], [1, 0, 0])
        self.assertEqual(sum("couldn't reach gsa.apple.com" in line for line in self.logged), 2)

    def test_a_blip_is_asked_again(self):
        self.serve(GrandSlam())
        get, failed = bhttp.Client.get, []

        def once(client, url, **kw):
            if url.endswith("/lookup") and not failed:
                failed.append(url)
                raise bhttp.HttpError("connection reset")
            return get(client, url, **kw)

        self.patch(bhttp.Client, "get", once)
        self.login()
        self.assertEqual(self.statuses, ["Signing in to Apple", "Setting up a new sign-in identity",
                                         "Signing in to Apple"])

    def test_no_internet(self):
        self.serve(GrandSlam())
        self.patch(anisette, "SERVERS", [closed_port(), closed_port()])
        self.patch(gsa, "URL_BAG", closed_port() + "/lookup")
        with self.assertRaises(gsa.Offline) as caught:
            self.login()
        self.assertIn("seems to have no internet connection", str(caught.exception))
        self.assertEqual(self.statuses, [], "no attempt was made")

    def test_no_anisette_server(self):
        self.serve(GrandSlam(), broken=[(0, "info"), (1, "provisioning")])
        self.patch(anisette, "SERVERS", [closed_port(), self.servers[0].url, self.servers[1].url])
        with self.assertRaises(gsa.AnisetteFailed) as caught:
            self.login()
        self.assertTrue(str(caught.exception).startswith("No anisette server worked, and sign-in needs one ("))
        # One picked in Settings is the only one tried.
        anisette.choose(self.servers[0].url)
        with self.assertRaises(gsa.AnisetteFailed) as caught:
            self.login()
        self.assertIn("Pick Auto rotate in Settings › Anisette server", str(caught.exception))
        self.assertIn("“127.0.0.1:%d”" % self.servers[0].server_address[1], str(caught.exception))

    def test_what_says_most_is_shown(self):
        # Apple refuses the client at two servers, then a server is down: that says less.
        apple = GrandSlam()
        apple.down = 503
        self.serve(apple, broken=[(2, "info")])
        with self.assertRaises(gsa.ServiceRefused):
            self.login()
        apple.down = 429
        with self.assertRaises(gsa.Stop):
            self.login()

    def test_resuming(self):
        self.serve(GrandSlam())
        with self.assertRaises(RuntimeError):
            gsa.resume()
        _, account = self.login()
        account.xcode_expiry_ms = 0
        account.save()
        self.assertTrue(gsa.resume()[1].token_fresh())
        asked = [s.asked for s in self.servers]
        self.patch(gsa, "URL_BAG", closed_port() + "/lookup")
        self.assertTrue(gsa.resume()[1].token_fresh(),
                        "a token that still lasts resumes with no request at all")
        self.assertEqual([s.asked for s in self.servers], asked,
                         "and the server isn't asked what it advertises")
        account.xcode_expiry_ms = 0
        account.save()
        with self.assertRaises(gsa.Unreachable):
            gsa.resume()
        with open(state.path("anisette-server"), "w") as f:
            f.write("%s\n%s" % (closed_port(), anisette.CURRENT_MAC))
        with self.assertRaises(gsa.Offline):
            gsa.resume()
        # The server alone is down: another one, and a password, would do.
        self.patch(gsa, "URL_BAG", self.servers[0].url + "/lookup")
        with self.assertRaises(anisette.AnisetteError):
            gsa.resume()

    def test_no_password_is_asked_for_when_apple_cant_be_reached(self):
        self.serve(GrandSlam())
        _, account = self.login()
        account.xcode_expiry_ms = 0
        account.save()
        self.patch(gsa, "URL_BAG", closed_port() + "/lookup")
        a = app_mod.App()
        self.patch(a, "ask", lambda *args, **kw: self.fail("asked for the password"))
        with self.assertRaises(app_mod.Failure) as caught:
            a.apple()
        self.assertEqual((caught.exception.title, str(caught.exception)),
                         ("Connection failed",
                          "Temporarily unable to connect. Please try again later."))


class SerialNumber(Case):
    """New identities are made with a random serial number each, and each
    signs in with what it was made with; -20970 swaps it once."""

    def assertSerial(self, serial):
        self.assertRegex(serial, r"^C02[0-9]{9}$")
        self.assertNotEqual(serial, "C02000000000")

    def made(self):
        """The serial number of each identity made, or None: Apple is asked twice for one."""
        return self.apple.asked_with[::2]

    def start(self, refuse=lambda n: False, **kw):
        self.apple = GrandSlam(refuse)
        self.serve(self.apple, **kw)
        return self.apple

    def signed_in_with(self):
        """The serial numbers of the sign-in and token requests since the last time asked."""
        out = {cpd.get(SERIAL) for cpd in self.apple.cpds}
        self.apple.cpds.clear()
        return out

    def earlier(self):
        """An identity as siboot 2.6.0 left it: its file, and what's in it."""
        a = anisette.Anisette.for_claim(self.servers[0].url, {"client_info": SIERRA, "user_agent": ""},
                                        anisette.CURRENT_MAC)
        data = plistlib.dumps({"keychain_identifier": a.keychain_id, "adi_pb": b"adi"}, fmt=plistlib.FMT_XML)
        with open(a.state_path(), "wb") as f:
            f.write(data)
        self.servers[0].minted.append(a.keychain_id)
        return a.state_path(), data

    def test_it_is_no_real_macs(self):
        made = {anisette.random_serial() for _ in range(50)}
        self.assertGreater(len(made), 45, "random, not one shared value")
        for serial in made:
            self.assertSerial(serial)
            self.assertFalse(serial[3].isalpha())

    def test_an_identity_signs_in_with_the_one_it_was_made_with(self):
        apple = self.start()
        gs, account = self.login()
        serial = apple.asked_with[0]
        self.assertSerial(serial)
        self.assertEqual(apple.asked_with, [serial] * 2, "both provisioning requests")
        self.assertEqual(self.signed_in_with(), {serial})
        # The second factor and the developer services get it too.
        self.assertEqual(dict(gs.headers().pairs())[SERIAL], serial)
        with open(gs.anisette.state_path(), "rb") as f:
            self.assertEqual(plistlib.load(f)["serial_number"], serial)
        # The next sign-in, and a token renewed later, with the one on the disk.
        self.login()
        self.assertEqual(self.signed_in_with(), {serial})
        account.xcode_expiry_ms = 0
        account.save()
        gsa.resume()
        self.assertEqual(self.signed_in_with(), {serial})
        self.assertEqual(len(apple.asked_with), 2, "no other was made")

    def test_one_from_before_goes_on_without(self):
        apple = self.start()
        path, data = self.earlier()
        _, account = self.login()
        account.xcode_expiry_ms = 0
        account.save()
        gsa.resume()
        self.assertEqual(self.signed_in_with(), {None})
        self.assertEqual(apple.asked_with, [], "nobody signed in is asked for a new code")
        with open(path, "rb") as f:
            self.assertEqual(f.read(), data)

    def test_after_two_refusals_they_are_made_without(self):
        self.start(refuse=lambda n: n <= 3)
        gs, _ = self.login()
        made = self.made()
        self.assertEqual(made[2:], [None, None])
        self.assertNotEqual(made[0], made[1], "a fresh random one each")
        for serial in made[:2]:
            self.assertSerial(serial)
        self.assertEqual(self.apple.cpds[-1].get(SERIAL), None)
        self.assertNotIn(SERIAL, dict(gs.headers().pairs()))
        with open(gs.anisette.state_path(), "rb") as f:
            self.assertNotIn("serial_number", plistlib.load(f))

    def test_a_refusal_of_one_made_without_doesnt_count(self):
        self.start(refuse=lambda n: n <= 2)
        self.earlier()
        self.login()
        made = self.made()
        self.assertEqual(len(made), 2)
        self.assertNotEqual(made[0], made[1])
        self.assertEqual(self.apple.cpds[-1].get(SERIAL), made[1])

    def test_each_server_starts_with_it(self):
        self.start(refuse=lambda n: True)
        with self.assertRaises(gsa.Mismatch):
            self.login()
        made = self.made()
        self.assertEqual(len(made), gsa.IDENTITIES * 2)
        for half in (made[:gsa.IDENTITIES], made[gsa.IDENTITIES:]):
            for serial in half[:2]:
                self.assertSerial(serial)
            self.assertEqual(half[2:], [None] * (gsa.IDENTITIES - 2))

    def test_one_apple_wont_make_with_it_is_made_without(self):
        for turned_down in ((200, -29004), (403, 0), (503, 0)):
            with self.subTest(turned_down):
                self.setUp()
                apple = self.start(refuse=lambda n: n <= 2)
                apple.turned_down = turned_down
                self.login()
                # The first request is refused with it, then both are asked without. That may have been a passing
                # error, so the second identity is tried with it again; the third isn't.
                asked = apple.asked_with
                self.assertEqual([x is None for x in asked],
                                 [False, True, True, False, True, True, True, True])
                self.assertNotEqual(asked[0], asked[3])
                self.assertEqual(self.signed_in_with(), {None})
                self.assertEqual(len(self.servers[0].minted), 3)

    def test_throttling_isnt_about_the_serial_number(self):
        apple = self.start()
        apple.turned_down = (429, 0)
        with self.assertRaises(gsa.Stop):
            self.login()
        self.assertEqual(len(set(apple.asked_with)), 1)
        self.assertSerial(apple.asked_with[0])

    def test_nor_is_an_anisette_servers_own_failure(self):
        apple = self.start(infos=(SIERRA,), broken=[(0, "provisioning")])
        with self.assertRaises(gsa.AnisetteFailed):
            self.login()
        self.assertEqual(apple.asked_with, [])

    def test_20970_swaps_the_serial_number_once(self):
        apple = self.start()
        seen = []
        def refused(serial):
            if serial not in seen:
                seen.append(serial)
            return len(seen) == 1
        apple.serial_refused = refused
        gs, _ = self.login()
        # The whole true flow: the swap is said, the new identity is
        # provisioned, and signing in resumes -- the line never sits
        # on the serial-number stage while the rest happens.
        self.assertEqual(self.statuses,
                         ["Signing in to Apple", "Setting up a new sign-in identity", "Signing in to Apple",
                          "Retrying with a new random serial number", "Setting up a new sign-in identity",
                          "Signing in to Apple"])
        made = self.made()
        self.assertEqual(len(made), 2)
        self.assertNotEqual(made[0], made[1])
        self.assertEqual(gs.anisette.serial, made[1])
        self.assertEqual(self.signed_in_with(), {made[0], made[1]})

    def test_20970_twice_stops_with_the_same_words(self):
        apple = self.start()
        apple.serial_refused = lambda serial: True
        with self.assertRaises(gsa.WrongPassword) as caught:
            self.login()
        self.assertIn("before checking your password (-20970", str(caught.exception))
        self.assertEqual(len(self.made()), 2, "one swap, no more")
        self.assertEqual(self.statuses.count("Retrying with a new random serial number"), 1)

    def test_20970_never_overrides_one_set_by_hand(self):
        anisette.configure({"customSerialNumber": "MINE"})
        apple = self.start()
        apple.serial_refused = lambda serial: serial == "MINE"
        with self.assertRaises(gsa.WrongPassword):
            self.login()
        self.assertEqual(set(apple.asked_with), {"MINE"})
        self.assertNotIn("Retrying with a new random serial number", self.statuses)

    def test_a_wrong_password_doesnt_swap_it(self):
        self.start()
        with self.assertRaises(gsa.WrongPassword):
            self.login(password="wrong")
        self.assertEqual(len(self.made()), 1)
        self.assertNotIn("Retrying with a new random serial number", self.statuses)

    def test_one_set_by_hand_is_the_only_one_sent(self):
        anisette.configure({"customSerialNumber": "MINE"})
        apple = self.start(refuse=lambda n: n <= 3)
        gs, _ = self.login()
        self.assertEqual((set(apple.asked_with), self.signed_in_with()), ({"MINE"}, {"MINE"}))
        self.assertEqual(gs.anisette.serial, "")
        # Nor is it dropped behind the user's back when Apple won't make one with it.
        self.setUp()
        anisette.configure({"customSerialNumber": "MINE"})
        apple = self.start(infos=(SIERRA,))
        apple.turned_down = (200, -29004)
        with self.assertRaises(gsa.LoginError) as caught:
            self.login()
        self.assertEqual(set(apple.asked_with), {"MINE"})
        self.assertIn("Apple refused the sign-in identity (-29004 No.)", str(caught.exception))
        self.assertIn("Reset it in Settings › Client config", str(caught.exception))

    def test_typing_it_by_hand_is_another_device(self):
        # As in 2.6.0, where it was the way past -29004: whoever did it stays signed in.
        fields = {"customSerialNumber": "C02000000000"}
        self.assertTrue(anisette.configure(fields))
        self.assertEqual(anisette.client_config(), fields)
        self.assertFalse(anisette.configure(fields))

    def test_the_hand_over_names_it(self):
        self.start()
        self.patch(app_mod.p12, "pkcs12", lambda *a: b"p12")
        cert, team = mock.Mock(machine_id="M"), portal.Team("TEAM", "Me", "", True)
        a = app_mod.App()
        pair = self.login()
        self.assertEqual(a.sign_in_handoff(pair, team, cert).anisette_serial, pair[0].anisette.serial)
        self.assertSerial(pair[0].anisette.serial)
        self.setUp()
        self.start()
        self.earlier()
        self.assertEqual(a.sign_in_handoff(self.login(), team, cert).anisette_serial, "")


MINE = "<iMac20,1> <Mac OS X;15.1;24B83> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
DEVICE = "1B4E28BA-2FA1-11D2-883F-0016D3CCA427"
CONFIG = {"clientInfo": MINE, "userAgent": "mine/1.0", "customDeviceID": DEVICE, "customLocalUserID": "LU",
          "customSerialNumber": "C02ABC", "customRoutingInfo": "50660608", "customLocale": "it_IT",
          "customTimeZone": "CET", "customXcodeVersion": "26.0 (26A242)"}


class ClientConfig(Case):
    """Settings › Client config: SideStore's fields, in place of siboot's own
    values."""

    def test_with_none_everything_is_as_it_was(self):
        apple = GrandSlam()
        self.serve(apple)
        gs, _ = self.login()
        # The identities an earlier siboot left are found by their names.
        kind = hashlib.sha256(anisette.CURRENT_MAC_CLIENT_INFO.encode()).hexdigest()[:8]
        self.assertTrue(gs.anisette.state_path().endswith("-%s.plist" % kind))
        for cpd in apple.cpds:
            self.assertEqual(set(cpd), {"bootstrap", "icscrec", "loc", "pbe", "prkgen", "svct", "X-Mme-Device-Id",
                                        "X-Apple-I-MD", "X-Apple-I-MD-M", SERIAL})
            self.assertEqual(cpd["loc"], "en_US")
            self.assertRegex(cpd[SERIAL], r"^C02[0-9]{9}$")
        for h in apple.headers:
            self.assertEqual(h["X-Xcode-Version"], "14.2 (14C18)")
            self.assertFalse({"X-Apple-I-Md-Rinfo", "X-Apple-Locale", "X-Apple-I-Timezone"}
                             & {k.title() for k in h}, h)

    def test_each_field_is_sent(self):
        self.assertTrue(anisette.configure(CONFIG))
        self.assertEqual(anisette.client_config(), CONFIG)
        apple = GrandSlam()
        self.serve(apple)
        gs, account = self.login()
        self.assertEqual(set(apple.clients), {MINE})
        for h in apple.headers:
            self.assertEqual((h["User-Agent"], h["X-Xcode-Version"]), ("mine/1.0", "26.0 (26A242)"))
        extra = {anisette.CLIENT_FIELDS[k]: CONFIG[k] for k in anisette.EXTRA_FIELDS}
        for cpd in apple.cpds:
            self.assertEqual({k: cpd.get(k) for k in extra}, extra)
            self.assertEqual((cpd["loc"], cpd["X-Mme-Device-Id"]), ("it_IT", DEVICE))
        provisioning = [{k.title(): v for k, v in h.items()} for h in apple.headers if h["path"] in ("/start", "/finish")]
        self.assertEqual(len(provisioning), 2)
        for h in provisioning:
            self.assertEqual({k: h.get(k.title()) for k in extra}, extra)
            self.assertEqual(h["X-Mme-Device-Id"], DEVICE)
        # A second factor and the developer services get them with the same headers.
        self.assertEqual({k: dict(gs.headers().pairs()).get(k) for k in extra}, extra)
        self.assertEqual(gs.headers().routing_info, "50660608")
        # The token renewed later, through the same identity.
        self.assertEqual(gsa.saved_route(), (self.servers[0].url, anisette.CUSTOM))
        account.xcode_expiry_ms = 0
        account.save()
        self.assertTrue(gsa.resume()[1].token_fresh())
        self.assertEqual(self.identities(), self.servers[0].minted)

    def test_a_client_info_set_by_hand_is_the_only_one_tried(self):
        anisette.configure({"clientInfo": MINE})
        apple = GrandSlam(refuse=lambda n: True)
        self.serve(apple)
        with self.assertRaises(gsa.Other) as e:
            self.login()
        self.assertEqual(set(apple.clients), {MINE})
        self.assertIn("-29004", str(e.exception))
        self.assertIn("Reset it in Settings › Client config", str(e.exception))
        # Siboot's own again, no word of it.
        anisette.configure({})
        with self.assertRaises(gsa.Mismatch) as e:
            self.login()
        self.assertNotIn("Client config", str(e.exception))

    def test_a_pcs_server_takes_a_client_info_set_by_hand(self):
        """Only siboot's own choice of a Mac needs a server that names one."""
        anisette.configure({"clientInfo": MINE})
        apple = GrandSlam()
        self.serve(apple, [PC])
        self.login()
        self.assertEqual(set(apple.clients), {MINE})

    def test_a_user_agent_alone_goes_with_what_siboot_reports(self):
        self.assertFalse(anisette.configure({"userAgent": "mine/1.0"}))
        adv = {"client_info": SIERRA, "user_agent": "akd/1.0"}
        self.assertEqual(anisette.claims(), anisette.CLAIMS)
        self.assertEqual([anisette.claim_info(c, adv) for c in anisette.CLAIMS], [
            {"client_info": anisette.CURRENT_MAC_CLIENT_INFO, "user_agent": "mine/1.0"},
            {"client_info": SIERRA, "user_agent": "mine/1.0"}])

    def test_another_device_signs_in_again(self):
        self.serve(GrandSlam())
        self.login()[1].save()
        a = app_mod.App()
        self.patch(a, "ask", lambda *args, **kw: self.fail("asked for the password"))
        a.apple()
        # Not another device: the sign-in goes on, with the new values.
        self.assertEqual(a.set_anisette_client({"customLocale": "it_IT"}), "Saved.")
        self.assertEqual(a.apple()[0].headers().cpd()["loc"], "it_IT")
        # Another one: the email is all that's kept.
        said = a.set_anisette_client({"customLocale": "it_IT", "customDeviceID": DEVICE})
        self.assertIn("asks for your password", said)
        self.assertEqual((gsa.Account.load().email, gsa.Account.load().xcode_token), ("me@example.com", ""))
        asked = []
        self.patch(a, "ask", lambda kind, *args, **kw: asked.append((kind, kw["email"])))
        with self.assertRaises(app_mod.Cancelled):
            a.apple()
        self.assertEqual(asked, [("signin", "me@example.com")])
        gs, account = self.login()
        account.save()
        self.assertEqual(gs.anisette.device_id(), DEVICE)
        self.assertEqual(len(self.identities()), 2)             # an identity of its own
        # And back: the first identity is there still, the sign-in isn't its.
        self.assertIn("asks for your password", a.set_anisette_client({}))
        with self.assertRaises(RuntimeError):
            gsa.resume()
        self.assertEqual(a.set_anisette_client({"customDeviceID": DEVICE}), "Saved.")       # not signed in: nothing lost

    def test_not_while_something_works_with_the_apple_id(self):
        go = threading.Event()
        self.addCleanup(go.set)
        a = app_mod.App()
        self.assertTrue(a.spawn_task("apps", "Refreshing", lambda x: go.wait(5) and ""))
        with self.assertRaises(app_mod.Failure) as e:
            a.set_anisette_client(CONFIG)
        self.assertEqual(str(e.exception), app_mod.BUSY)
        self.assertEqual(anisette.client_config(), {})

    def test_what_a_header_cant_hold(self):
        for bad in ("two\nlines", "naïve", "tab\there"):
            with self.assertRaises(ValueError) as e:
                anisette.configure({"customLocale": "it_IT", "customSerialNumber": bad})
            self.assertIn("X-Apple-I-SRL-NO", str(e.exception))
        self.assertEqual(anisette.client_config(), {})
        # Spaces around, unknown names, other types, and siboot's own values.
        anisette.configure({"customLocale": " it_IT ", "customTimeZone": "  ", "x": "y", "customSerialNumber": 5,
                            "clientInfo": anisette.CURRENT_MAC_CLIENT_INFO, "customXcodeVersion": "14.2 (14C18)"})
        self.assertEqual(anisette.client_config(), {"customLocale": "it_IT"})

    def test_config_files(self):
        anisette.configure(CONFIG)
        self.assertEqual(anisette.read_config(anisette.config_file()), CONFIG)
        # With none set there's siboot's own in it, which SideStore needs; read back, that's none again.
        anisette.configure({})
        fields = anisette.read_config(anisette.config_file())
        self.assertEqual(fields, {"clientInfo": anisette.CURRENT_MAC_CLIENT_INFO,
                                  "userAgent": anisette.CURRENT_MAC_USER_AGENT})
        anisette.configure(fields)
        self.assertEqual(anisette.client_config(), {})
        # The other names SideStore reads.
        self.assertEqual(anisette.read_config(json.dumps({
            "client_info": MINE, "user_agent": "u", "deviceUniqueIdentifier": DEVICE, "localUserID": "LU",
            "serial_number": "no", "custom_serial_number": "C02", "routingInfo": 1, "locale": "it_IT",
            "custom_time_zone": "CET", "xcodeVersion": "26.0", "customLocale": ""}).encode()), {
                "clientInfo": MINE, "userAgent": "u", "customDeviceID": DEVICE, "customLocalUserID": "LU",
                "customSerialNumber": "C02", "customTimeZone": "CET", "customXcodeVersion": "26.0"})
        for wrong in (b"", b"[1]", b'"text"', b"{}", b'{"clientInfo": 1}', b"\xff\xfe", b'{"a": "b"}'):
            with self.assertRaises(ValueError, msg=wrong) as e:
                anisette.read_config(wrong)
            self.assertIn("isn't an anisette client config", str(e.exception))

    def test_what_the_server_says(self):
        self.serve(GrandSlam(), [SIERRA, PC], {0: "info"})
        a = app_mod.App()
        self.assertEqual(a.anisette_server_info(), {"server": gsa.host_of(self.servers[1].url), "fields": {
            "clientInfo": PC, "userAgent": "akd/1.0"}})
        anisette.choose(self.servers[0].url)
        self.addCleanup(anisette.choose, "")
        with self.assertRaises(app_mod.Failure):                # the one picked, and no other
            a.anisette_server_info()

    def test_sidestore_gets_it_with_the_identity(self):
        prefs = {"customAnisetteClientInfo": SIERRA.replace("10.12.6", "15.0"), "menuAnisetteURL": anisette.MAC[0],
                 "firstLaunch": True}
        kept = dict(prefs)
        handoff.sidestore_anisette(prefs)
        self.assertEqual(prefs["customAnisetteClientInfo"], kept["customAnisetteClientInfo"])
        anisette.configure({"clientInfo": MINE, "customDeviceID": DEVICE, "customLocale": "it_IT"})
        self.assertIn("siboot V's client config", handoff.sidestore_anisette(prefs))
        self.assertEqual({k: v for k, v in prefs.items() if k.startswith("customAnisette")}, {
            "customAnisetteClientInfo": MINE, "customAnisetteUserAgent": anisette.CURRENT_MAC_USER_AGENT,
            "customAnisetteDeviceID": DEVICE, "customAnisetteLocale": "it_IT"})
        # Its serial number is the config's where that has one, in a new SideStore too.
        anisette.configure({"customSerialNumber": "MINE"})
        new = {}
        handoff.sidestore_anisette(new)
        self.assertEqual(new["customAnisetteSerialNumber"], "MINE")


class Servers(unittest.TestCase):
    def test_order(self):
        self.assertEqual([gsa.host_of(s) for s in anisette.SERVERS], [
            "ani.iloader.app", "new.ani.sidestore.io", "ani3.stikstore.app", "ani2.stikstore.app", "ani2.iloader.app",
            "mac-ani.jkcoxson.com", "ani.jkcoxson.com", "win.ani.sidestore.io"])

    def test_which_take_each_others_identities(self):
        # What Madeira is handed: the server the identity is from, then those that take it.
        self.assertEqual(anisette.same_kind("https://ani3.stikstore.app")[:2],
                         ["https://ani3.stikstore.app", "https://ani.iloader.app"])
        self.assertEqual(anisette.same_kind("https://ani.jkcoxson.com"),
                         ["https://ani.jkcoxson.com", "https://mac-ani.jkcoxson.com"])
        self.assertEqual(anisette.same_kind("https://ani.example"), ["https://ani.example"])

    def test_sidestore_keeps_a_mac_server_not_lillqs(self):
        for url, kept in (("https://ani.jkcoxson.com", True), ("https://ani2.stikstore.app/", True),
                          ("https://anisette.lillq.me", False)):
            prefs = {"menuAnisetteURL": url}
            handoff.sidestore_anisette(prefs)
            self.assertEqual(prefs["menuAnisetteURL"] == url, kept, url)


class Dropped:
    """A signed-in GrandSlam whose connection to the developer services drops
    at `endpoint`."""

    def __init__(self, endpoint, replies=None):
        self.endpoint, self.replies, self.http = endpoint, replies or {}, self
        self.asked = []

    def portal_headers(self):
        return anisette.Headers("machine", "otp", "17106176", "device")

    def base_headers(self, as_json):
        return bhttp.Headers()

    def post(self, url, headers=None, body=None):
        name = url.split("?")[0].rsplit("/", 1)[-1].removesuffix(".action")
        self.asked.append(name)
        if name == self.endpoint:
            raise bhttp.HttpError("it did not answer in time", True)
        return self.Answer(plistlib.dumps(self.replies.get(name, {"resultCode": 0})))

    class Answer:
        status, ok = 200, True

        def __init__(self, body):
            self.body = body

        def read(self):
            return self.body


class LostConnection(unittest.TestCase):
    def context(self, endpoint, replies=None):
        p = portal.Portal(Dropped(endpoint, replies), gsa.Account("a@example.com", xcode_token="t"))
        return install.Context(p, portal.Team("TEAM", "Me", "", True), "UDID", "iPhone",
                               lambda *a: None, lambda text: None, lambda *a: None)

    def test_registering_the_iphone(self):
        # Not "Apple wouldn't register this iPhone", nor the guide about its limit of devices.
        with self.assertRaises(portal.Lost) as caught:
            install.shared(self.context("listDevices"))
        f = app_mod.sign_failure(caught.exception)
        self.assertTrue(str(f).startswith("siboot V lost the connection to Apple while signing the app. Nothing is "
                                          "wrong with the app or your Apple ID"), str(f))
        self.assertIn("developerservices2.apple.com: it did not answer in time", str(f))
        self.assertIsNone(f.guide)

    def test_apples_own_refusal_still_says_so(self):
        ctx = self.context("none", {"addDevice": {"resultCode": 35, "userString": "no more devices"}})
        with self.assertRaises(install.InstallError) as caught:
            install.shared(ctx)
        self.assertEqual(app_mod.sign_failure(caught.exception).guide["title"], "Apple wouldn't register this iPhone")

    def test_no_app_is_signed_without_its_group_for_a_dropped_connection(self):
        p = self.context("assignApplicationGroupToAppId").portal
        app = portal.AppId("1", "com.example", "App", {"APG3427HIY": True}, 0)
        with self.assertRaises(portal.Lost):
            p.assign_group("TEAM", app, "G")
        with self.assertRaises(portal.Lost):
            self.context("addApplicationGroup").portal.group_id("TEAM", "group.com.example")
        refused = {"assignApplicationGroupToAppId": {"resultCode": 1, "userString": "no"}}
        self.assertFalse(self.context("none", refused).portal.assign_group("TEAM", app, "G"))


if __name__ == "__main__":
    unittest.main()

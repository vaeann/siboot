"""Unit tests of the engine siboot shares with siboot for a-Shell (from
siboot's own): anisette claims, the developer portal, the log's trim, the
second factor's menu, the HTTP client.

    python3 -I tests/test_engine.py"""

import os
import socket
import subprocess
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402
from siboot import crypto, http, log  # noqa: E402
from siboot.apple import anisette, gsa, portal  # noqa: E402

OLD_MAC = "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"


class Anisette(unittest.TestCase):
    def info(self, c, ua):
        return {"client_info": c, "user_agent": ua}

    def test_claims_on_a_macos_library_server(self):
        adv = self.info(OLD_MAC, "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0")
        self.assertEqual(anisette.claim_info(anisette.ADVERTISED, adv), adv)
        self.assertEqual(anisette.claim_info(anisette.CURRENT_MAC, adv)["client_info"],
                         anisette.CURRENT_MAC_CLIENT_INFO)
        for c in anisette.CLAIMS:
            self.assertIsNotNone(anisette.Anisette.for_claim("https://example.invalid", adv, c))

    def test_a_windows_server_is_only_itself(self):
        adv = self.info("<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>",
                        "akd/1.0 CFNetwork/808.1.4")
        self.assertIsNotNone(anisette.Anisette.for_claim("https://example.invalid", adv, anisette.ADVERTISED))
        self.assertIsNone(anisette.Anisette.for_claim("https://example.invalid", adv, anisette.CURRENT_MAC))

    def test_android_library_is_recognised(self):
        self.assertTrue(anisette.android_adi(self.info(
            "<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>", "")))
        self.assertTrue(anisette.android_adi(self.info("<Pixel 6> <Android;12;0> <com.apple.AuthKit/1 (com.apple.akd/1.0)>", "")))
        self.assertFalse(anisette.android_adi(self.info(OLD_MAC, "")))


class Portal(unittest.TestCase):
    def test_csr_verifies_with_openssl(self):
        path = os.path.join(helpers.scratch("csr"), "csr.pem")
        with open(path, "w") as f:
            f.write(portal.build_csr(crypto.rsa_generate()))
        out = subprocess.run(["openssl", "req", "-in", path, "-noout", "-verify", "-subject"], capture_output=True,
                             text=True)
        text = out.stdout + out.stderr
        self.assertIn("verify OK", text)
        self.assertIn("siboot", text)

    def test_free_and_paid_teams(self):
        team = lambda kind, ms: {"type": kind, "memberships": [{"name": n} for n in ms]}
        self.assertTrue(portal.is_free(team("Individual", ["Xcode Free Provisioning Program"])))
        self.assertTrue(portal.is_free(team("Individual", [])))
        self.assertFalse(portal.is_free(team("Individual", ["Apple Developer Program"])))
        self.assertFalse(portal.is_free(team("Individual", ["Apple Developer Program", "Xcode Free Provisioning Program"])))
        self.assertFalse(portal.is_free(team("Company/Organization", [])))

    def test_names_are_cleaned(self):
        self.assertEqual(portal.clean_name("LiveContainer+SideStore"), "LiveContainer SideStore")
        self.assertEqual(portal.clean_name("!!!"), "siboot App")


class Small(unittest.TestCase):
    def test_long_logs_keep_their_last_lines(self):
        path = os.path.join(helpers.scratch("log"), "log.txt")
        text = "".join("line %d\n" % n for n in range(300000))
        with open(path, "w") as f:
            f.write(text)
        log.trim(path)
        with open(path) as f:
            kept = f.read()
        self.assertTrue(400000 < len(kept) <= log.TRIMMED)
        self.assertTrue(kept.startswith("line ") and kept.endswith("line 299999\n") and text.endswith(kept))

    def test_clearing_the_log_deletes_file_and_memory(self):
        from siboot import state
        log.line("before the delete")
        path = state.path("siboot.log")
        self.assertTrue(os.path.exists(path))
        self.assertTrue(any("before the delete" in l for l in log.recent()))
        log.clear()
        self.assertFalse(os.path.exists(path))
        self.assertEqual(log.recent(), [])
        # Writing goes on afterwards, into a fresh file with only the new line.
        log.line("after the delete")
        with open(path) as f:
            kept = f.read()
        self.assertIn("after the delete", kept)
        self.assertNotIn("before the delete", kept)
        log.clear()
        log.clear()  # deleting an already empty log is fine

    def test_second_factor_ways(self):
        listed = {"trustedPhoneNumbers": [{"id": 3, "pushMode": "voice", "numberWithDialCode": "+90 (•••) •••-••12"},
                                          {"id": 2, "pushMode": "sms", "nonFTEU": True}],
                  "authenticationType": "hsa2"}
        ways = gsa.ways_of(listed)
        self.assertEqual(ways.numbers, [(3, "+90 (•••) •••-••12", True), (2, "your trusted number", False)])
        self.assertFalse(ways.no_devices)
        nothing = gsa.ways_of({"noTrustedDevices": True})
        self.assertEqual((nothing.numbers, nothing.no_devices), ([], True))
        menu = gsa.prompt(("phone", 2, False), ways, "That code was wrong. Try again.")
        self.assertEqual(menu.message, "That code was wrong. Try again. Enter the code Apple texted to your trusted number.")
        self.assertEqual([v for v, _ in menu.options], ["call:3", "text:2", "call:2", "devices", "again"])
        self.assertEqual(gsa.answer_of("call:3"), ("way", ("phone", 3, True)))
        self.assertEqual(gsa.answer_of("text:2"), ("way", ("phone", 2, False)))
        self.assertEqual(gsa.answer_of("devices"), ("way", gsa.DEVICES))
        self.assertEqual(gsa.answer_of("again"), ("again",))
        self.assertEqual(gsa.answer_of(" 123-456 "), ("code", "123456"))
        refused = {"serviceErrors": [{"code": "-28248", "title": "Verification Failed",
                                      "message": "Verification codes can't be sent to this phone number at this time."}]}
        self.assertEqual(gsa.service_error(refused), (
            "-28248", "Verification Failed: Verification codes can't be sent to this phone number at this time."))
        self.assertIsNone(gsa.service_error(None))

    def test_redirects_chunks_gzip_and_kept_connections(self):
        import gzip
        listener = socket.create_server(("127.0.0.1", 0))
        port = listener.getsockname()[1]

        def serve():
            for connections in (1, 2):
                conn, _ = listener.accept()
                threading.Thread(target=answer, args=(conn, connections), daemon=True).start()

        def answer(conn, connections):
            with conn:
                f = conn.makefile("rb")
                while True:
                    line = f.readline()
                    if not line:
                        break
                    path, length = line.split(b" ")[1].decode(), 0
                    while True:
                        h = f.readline()
                        if h == b"\r\n":
                            break
                        if h.lower().startswith(b"content-length:"):
                            length = int(h.split(b":")[1])
                    body = f.read(length)
                    if path == "/old":
                        conn.sendall(b"HTTP/1.1 302 Found\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n")
                    elif path == "/new":
                        packed = gzip.compress(b"hello, unpacked")
                        a, b = packed[:len(packed) // 2], packed[len(packed) // 2:]
                        out = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n"
                        for part in (a, b):
                            out += b"%x\r\n" % len(part) + part + b"\r\n"
                        conn.sendall(out + b"0\r\n\r\n")
                    else:
                        reply = b"%s %d %s" % (body, connections, path.encode())
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(reply) + reply)

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        c = http.Client(timeout=10)
        r = c.get("http://127.0.0.1:%d/old" % port)
        self.assertEqual((r.status, r.text()), (200, "hello, unpacked"))
        r = c.post("http://127.0.0.1:%d/echo" % port, body=b"posted")
        self.assertEqual(r.text(), "posted 1 /echo")        # still the first connection
        r = http.Client(timeout=10, fresh=True).get("http://127.0.0.1:%d/x" % port)
        self.assertEqual(r.text(), " 2 /x")
        t.join(5)
        listener.close()


if __name__ == "__main__":
    unittest.main()

"""siboot's own: what the Install tab installs (catalog), how each app is
signed (install), what it's handed (handoff), Tools › Sources, the page's
server, and an install run through its eight steps with the iPhone and Apple
stood in for. The Rust build's tests, ported, and more.

    python3 -I tests/test_siboot.py"""

import base64
import contextlib
import datetime
import hashlib
import http.server
import io
import json
import os
import plistlib
import socket
import sys
import threading
import time
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402
from helpers import identity, macho, make_ipa, scratch  # noqa: E402
from siboot import app as app_mod, catalog, handoff, http as http_mod, install, main, mobiledata, sources, state, web  # noqa: E402
from siboot.apple import portal  # noqa: E402
from siboot.device import jit, services  # noqa: E402
from siboot.pairing import identity as pairing_identity, netinfo  # noqa: E402
from siboot.sign import bundle, p12  # noqa: E402

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402


def info(bid, exe, extra=None):
    d = {"CFBundleIdentifier": bid, "CFBundleExecutable": exe, "CFBundleName": exe,
         "CFBundleShortVersionString": "1.0"}
    d.update(extra or {})
    return plistlib.dumps(d)


def record():
    return pairing_identity.PairingRecord(pairing_identity.HostIdentity.generate(), pairing_identity.Peer(
        "00008140-TEST", "11111111-2222-3333-4444-555555555555", "Test iPhone", "iPhone17,1", bytes(16), bytes(32)))


class Server:
    """A local web server answering from `routes` {path: (status, headers, body)}."""

    def __init__(self, routes):
        self.routes, self.hits = routes, []
        owner = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self, body=True):
                owner.hits.append(self.path)
                status, headers, data = owner.routes.get(self.path, (404, {}, b""))
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if body:
                    self.wfile.write(data)

            def do_GET(self):
                self.answer()

            def do_HEAD(self):
                self.answer(False)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def ipa_bytes(bid="com.example.app", extra_files=()):
    path = os.path.join(scratch("ipa"), "a.ipa")
    make_ipa(path, [("Payload/A.app/Info.plist", info(bid, "A"), 0o644), ("Payload/A.app/A", macho(0x8000), 0o755)]
             + list(extra_files))
    with open(path, "rb") as f:
        return f.read()


# ---------------------------------------------------------------- catalog

class Catalog(unittest.TestCase):
    def test_tags_and_versions(self):
        self.assertEqual(catalog.tag_of("https://github.com/x/y/releases/download/v2.2.0/SideInstaller.ipa"), "v2.2.0")
        self.assertEqual(catalog.tag_of("https://github.com/x/y/releases/tag/0.7.0-alpha"), "0.7.0-alpha")
        self.assertIsNone(catalog.tag_of("https://github.com/x/y/releases/latest"))
        self.assertEqual(catalog.upload_id(
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/abc-def?sp=r"), "abc-def")
        self.assertEqual(catalog.version_numbers("v0.2.0"), [0, 2, 0])
        self.assertEqual(catalog.version_numbers("2.3rc"), [2, 3])
        self.assertTrue(catalog.madeira_stable("v0.2.0") and catalog.madeira_stable("0.10.1"))
        for tag in ("v0.1.3", "v0.2.0-beta", "nightly"):
            self.assertFalse(catalog.madeira_stable(tag), tag)
        self.assertTrue(catalog.at_least([27, 2], [17, 4]) and not catalog.at_least([2, 2, 9], [2, 3]))

    def test_builds_are_recognized_by_their_bundle_id(self):
        r = catalog.recognize
        self.assertEqual(r("com.SideStore.SideStore", False), catalog.SIDESTORE)
        self.assertEqual(r("com.SideStore.SideStore.ABCDE12345", False), catalog.SIDESTORE)
        self.assertEqual(r("com.kdt.livecontainer", True), catalog.LIVECONTAINER)
        self.assertIsNone(r("com.kdt.livecontainer", False))
        self.assertEqual(r("com.willfaust.madeora", False), catalog.MADEIRA)
        self.assertEqual(r("com.rileytestut.AltStore", False), catalog.ALTSTORE)
        self.assertIsNone(r("com.rileytestut.AltStore.Beta", False))
        self.assertEqual(r("com.frizzlem.sideinstaller", False), catalog.SIDEINSTALLER)
        self.assertIsNone(r("com.example.app", False))
        self.assertEqual(catalog.channels(catalog.MADEIRA), [catalog.NIGHTLY])
        self.assertEqual(os.path.basename(catalog.kept_path(catalog.SIDESTORE, catalog.NIGHTLY)), "SideStore-nightly.ipa")
        self.assertEqual(os.path.basename(catalog.kept_path(catalog.ALTSTORE, catalog.STABLE, "2.3.3")),
                         "AltStore (2.3.3).ipa")

    def test_redirects_are_read_not_followed(self):
        s = Server({"/r": (302, {"Location": "/x/releases/download/v1.2/A.ipa"}, b""), "/missing": (404, {}, b"")})
        try:
            self.assertEqual(catalog.redirect_of(s.url + "/r"), "https://github.com/x/releases/download/v1.2/A.ipa")
            with self.assertRaises(catalog.CatalogError) as e:
                catalog.redirect_of(s.url + "/missing")
            self.assertIn("404", str(e.exception))
            self.assertNotIn("/x/releases/download/v1.2/A.ipa", s.hits)
        finally:
            s.close()

    def test_downloads_are_checked_kept_and_reused(self):
        ipa = ipa_bytes("com.SideStore.SideStore")
        sha = hashlib.sha256(ipa).hexdigest()
        zipped = os.path.join(scratch("ci"), "build.zip")
        with zipfile.ZipFile(zipped, "w") as z:
            z.writestr("Madeira.ipa", ipa)
        with open(zipped, "rb") as f:
            ci = f.read()
        s = Server({"/a.ipa": (200, {}, ipa), "/page": (200, {}, b"<html>no</html>"),
                    "/ci.zip": (200, {}, ci)})
        try:
            dest = catalog.kept_path(catalog.SIDESTORE, catalog.STABLE)
            seen = []
            got = catalog.download(catalog.SIDESTORE, catalog.STABLE, catalog.Release("0.6.2", s.url + "/a.ipa", "v0.6.2", sha),
                                   dest, lambda done, total: seen.append((done, total)))
            self.assertEqual(got, dest)
            self.assertEqual(seen[-1], (len(ipa), len(ipa)))
            kept = catalog.kept(dest)
            self.assertEqual((kept["version"], kept["sha256"], kept["size"]), ("0.6.2", sha, len(ipa)))
            # The same release again: nothing is downloaded.
            hits = len(s.hits)
            catalog.download(catalog.SIDESTORE, catalog.STABLE, catalog.Release("0.6.2", s.url + "/a.ipa", "v0.6.2"),
                             dest, lambda d, t: None)
            self.assertEqual(len(s.hits), hits)
            self.assertIn(("SideStore.ipa", "0.6.2"), [(os.path.basename(p), k["version"]) for p, k in catalog.all_kept()])
            # A SHA-256 that isn't the file's, or an error page, is refused and leaves nothing.
            other = catalog.kept_path(catalog.SIDESTORE, catalog.NIGHTLY)
            with self.assertRaises(catalog.CatalogError):
                catalog.download(catalog.SIDESTORE, catalog.NIGHTLY, catalog.Release("n", s.url + "/a.ipa", "k", "0" * 64),
                                 other, lambda d, t: None)
            with self.assertRaises(catalog.CatalogError) as e:
                catalog.download(catalog.SIDESTORE, catalog.NIGHTLY, catalog.Release("n", s.url + "/page", "k2"),
                                 other, lambda d, t: None)
            self.assertIn("isn't an IPA", str(e.exception))
            self.assertFalse(os.path.exists(other))
            # A CI build: the zip's SHA-256 checked, the IPA inside kept.
            madeira = catalog.kept_path(catalog.MADEIRA, catalog.NIGHTLY)
            catalog.download(catalog.MADEIRA, catalog.NIGHTLY, catalog.Release(
                "abcdef1", s.url + "/ci.zip", hashlib.sha256(ci).hexdigest(), hashlib.sha256(ci).hexdigest(), True),
                madeira, lambda d, t: None)
            with open(madeira, "rb") as f:
                self.assertEqual(f.read(), ipa)
            catalog.delete_kept("SideStore.ipa")
            self.assertFalse(os.path.exists(dest) or os.path.exists(dest[:-4] + ".json"))
            with self.assertRaises(catalog.CatalogError):
                catalog.delete_kept("../x.ipa")
        finally:
            s.close()


# ---------------------------------------------------------------- install

class FakePortal:
    """The developer portal as a free team's: App IDs made on request, a
    group, a profile whose entitlements and dates are Apple's."""

    def __init__(self, cert, refuse_memory=False):
        self.cert, self.refuse_memory = cert, refuse_memory
        self.calls = []
        self.listed = []

    def certificates(self, team):
        """listAllDevelopmentCerts' dictionaries."""
        self.calls.append(("certificates", team))
        return self.listed

    def add_app_id(self, team, identifier, name):
        self.calls.append(("add_app_id", identifier))
        return portal.AppId("ID-" + identifier, identifier, name, {}, 0)

    def add_capability(self, team, app, capability):
        self.calls.append(("add_capability", app.identifier, capability))
        if self.refuse_memory:
            raise portal.PortalError("not for you")

    def group_id(self, team, group):
        self.calls.append(("group_id", group))
        return "GRP-" + group

    def assign_group(self, team, app, group_id):
        self.calls.append(("assign_group", app.identifier, group_id))
        return True

    def profile(self, team, app):
        p = {"Entitlements": {"application-identifier": "%s.%s" % (team, app.identifier), "get-task-allow": True},
             "ExpirationDate": datetime.datetime(2030, 1, 2, 3, 4, 5), "DeveloperCertificates": [self.cert.der]}
        return b"cms-head" + plistlib.dumps(p) + b"cms-tail"


class Install(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ident, key_path, cert_path = identity()
        cls.cert = portal.DevCert(ident.leaf, ident.key, "SERIAL123456", "MACHINE-ID")
        cls.chain = install.chain
        install.chain = lambda leaf: []         # a test certificate chains to no Apple CA

    @classmethod
    def tearDownClass(cls):
        install.chain = cls.chain

    def test_extensions_go_under_the_app(self):
        self.assertEqual(install.new_identifier("com.SideStore.SideStore", "T1"), "com.SideStore.SideStore.T1")
        self.assertEqual(install.new_identifier("com.a.b.T1", "T1"), "com.a.b.T1")
        self.assertEqual(install.extension_identifier("com.a.b.Widget", "com.a.b", "com.a.b.T1"), "com.a.b.T1.Widget")
        self.assertEqual(install.extension_identifier("org.other.Widget", "com.a.b", "com.a.b.T1"), "com.a.b.T1.Widget")

    def test_the_pairing_is_sealed_for_altstore(self):
        sealed = install.seal_pairing(b"pairing", "MACHINE")
        self.assertEqual(len(sealed), 12 + 7 + 16)
        opened = AESGCM(hashlib.sha256(b"MACHINE").digest()).decrypt(sealed[:12], sealed[12:], None)
        self.assertEqual(opened, b"pairing")

    def test_every_apple_certificate_chains_to_a_root(self):
        from siboot import der
        for name in install.INTERMEDIATES:
            i = der.cert_info(install._cert(name))
            self.assertTrue(any(der.cert_info(install._cert(r)).subject == i.issuer for r in install.ROOTS), name)
        self.assertEqual(install.date(0), "1970-01-01")

    def sign(self, files, build=None, refuse_memory=False, team_free=True, app_ids=()):
        src = os.path.join(scratch("in"), "in.ipa")
        make_ipa(src, files)
        fake = FakePortal(self.cert, refuse_memory)
        team = portal.Team("TEAM123456", "Test", "", team_free)
        ctx = install.Context(fake, team, "00008140-TEST", "Test iPhone", lambda *a: None, lambda t: None,
                              lambda t, p: None)
        sh = install.Shared(self.cert, list(app_ids))
        self.record = record()
        prepared = install.sign(ctx, sh, src, build, self.record)
        with zipfile.ZipFile(prepared.ipa) as z:
            out = {n: z.read(n) for n in z.namelist()}
        return prepared, fake, out

    def test_sidestore_is_set_up_as_altserver_does(self):
        prepared, fake, out = self.sign([
            ("Payload/SideStore.app/Info.plist", info("com.SideStore.SideStore", "SideStore"), 0o644),
            ("Payload/SideStore.app/SideStore", macho(0x8000), 0o755),
            ("Payload/SideStore.app/PlugIns/W.appex/Info.plist", info("com.SideStore.SideStore.Widget", "W"), 0o644),
            ("Payload/SideStore.app/PlugIns/W.appex/W", macho(0x8000), 0o755)])
        self.assertEqual((prepared.bundle_id, prepared.build), ("com.SideStore.SideStore.TEAM123456", catalog.SIDESTORE))
        self.assertEqual(prepared.expires, int(datetime.datetime(2030, 1, 2, 3, 4, 5,
                                                                 tzinfo=datetime.timezone.utc).timestamp()))
        # One App ID; no Increased Memory Limit for a store that renews its own; its group.
        self.assertEqual([c for c in fake.calls if c[0] == "add_app_id"], [("add_app_id", "com.SideStore.SideStore.TEAM123456")])
        self.assertFalse(any(c[0] == "add_capability" for c in fake.calls))
        self.assertIn(("group_id", "group.com.SideStore.SideStore.TEAM123456"), fake.calls)
        main = plistlib.loads(out["Payload/SideStore.app/Info.plist"])
        widget = plistlib.loads(out["Payload/SideStore.app/PlugIns/W.appex/Info.plist"])
        self.assertEqual(main["CFBundleIdentifier"], "com.SideStore.SideStore.TEAM123456")
        self.assertEqual(widget["CFBundleIdentifier"], "com.SideStore.SideStore.TEAM123456.Widget")
        self.assertEqual(main["ALTAppGroups"], ["group.com.SideStore.SideStore.TEAM123456"])
        self.assertEqual(widget["ALTAppGroups"], ["group.com.SideStore.SideStore.TEAM123456"])
        self.assertEqual(main["ALTCertificateID"], "SERIAL123456")
        cert, _ = p12.open_p12(out["Payload/SideStore.app/ALTCertificate.p12"], "MACHINE-ID")
        self.assertEqual(cert, self.cert.der)

    def test_altstore_gets_its_device_and_the_sealed_pairing(self):
        _, _, out = self.sign([("Payload/AltStore.app/Info.plist", info("com.rileytestut.AltStore", "AltStore"), 0o644),
                               ("Payload/AltStore.app/AltStore", macho(0x8000), 0o755)])
        main = plistlib.loads(out["Payload/AltStore.app/Info.plist"])
        self.assertEqual(main["ALTDeviceID"], "00008140-TEST")
        sealed = out["Payload/AltStore.app/ALTPairingFile.dat"]
        opened = AESGCM(hashlib.sha256(b"MACHINE-ID").digest()).decrypt(sealed[:12], sealed[12:], None)
        self.assertEqual(opened, self.record.remote_only_xml())

    def test_livecontainer_with_sidestore_inside(self):
        prepared, fake, out = self.sign([
            ("Payload/LiveContainer.app/Info.plist", info("com.kdt.livecontainer", "LiveContainer"), 0o644),
            ("Payload/LiveContainer.app/LiveContainer", macho(0x8000), 0o755),
            ("Payload/LiveContainer.app/Frameworks/SideStore.framework/Info.plist",
             info("com.SideStore.SideStore", "SideStore"), 0o644),
            ("Payload/LiveContainer.app/Frameworks/SideStore.framework/SideStore", macho(0x8000), 0o755)])
        self.assertEqual(prepared.build, catalog.LIVECONTAINER)
        self.assertEqual(prepared.sidestore_executable, "Payload/LiveContainer.app/Frameworks/SideStore.framework/SideStore")
        self.assertIn(("group_id", "group.com.SideStore.SideStore.TEAM123456"), fake.calls)
        fw = plistlib.loads(out["Payload/LiveContainer.app/Frameworks/SideStore.framework/Info.plist"])
        self.assertEqual(fw["ALTCertificateID"], "SERIAL123456")
        self.assertIn("Payload/LiveContainer.app/Frameworks/SideStore.framework/ALTCertificate.p12", out)
        self.assertNotIn("ALTCertificateID", plistlib.loads(out["Payload/LiveContainer.app/Info.plist"]))

    def test_madeira_needs_increased_memory_and_no_group(self):
        files = [("Payload/Madeira.app/Info.plist", info("com.willfaust.madeora", "Madeira"), 0o644),
                 ("Payload/Madeira.app/Madeira", macho(0x8000), 0o755)]
        _, fake, _ = self.sign(files)
        self.assertIn(("add_capability", "com.willfaust.madeora.TEAM123456", "INCREASED_MEMORY_LIMIT"), fake.calls)
        self.assertFalse(any(c[0] == "group_id" for c in fake.calls))
        with self.assertRaises(install.InstallError) as e:
            self.sign(files, refuse_memory=True)
        self.assertIn("Increased Memory Limit", str(e.exception))
        # Another app goes on without it.
        prepared, _, _ = self.sign([("Payload/A.app/Info.plist", info("com.example.a", "A"), 0o644),
                                    ("Payload/A.app/A", macho(0x8000), 0o755)], refuse_memory=True)
        self.assertEqual(prepared.bundle_id, "com.example.a.TEAM123456")

    def test_a_free_team_out_of_app_ids(self):
        full = [portal.AppId(str(n), "com.x%d.TEAM123456" % n, "X", {}, 1900000000 + n) for n in range(10)]
        with self.assertRaises(install.InstallError) as e:
            self.sign([("Payload/A.app/Info.plist", info("com.example.a", "A"), 0o644),
                       ("Payload/A.app/A", macho(0x8000), 0o755)], app_ids=full)
        self.assertIn("all 10 App IDs", str(e.exception))
        self.assertIsNotNone(app_mod.sign_failure(e.exception).guide)
        sh = install.Shared(self.cert, full[:7])
        team = portal.Team("TEAM123456", "Test", "", True)
        self.assertEqual(install.app_id_cost(sh, "com.example.a", team), (1, 3, 1900000000))
        self.assertIsNone(install.app_id_cost(sh, "com.x1", team))
        self.assertIsNone(install.app_id_cost(sh, "com.example.a", portal.Team("T", "", "", False)))


# ---------------------------------------------------------------- handoff

class Afc:
    """An app's container in memory, as house_arrest vends it."""

    def __init__(self, files):
        self.files = files

    def mkdir(self, path):
        pass

    def remove(self, path):
        self.files.pop(path, None)

    def write_file(self, path, f, total, progress=None):
        self.files[path] = f.read(total)

    def read_file(self, path, limit):
        if path not in self.files:
            raise services.ServiceError("AFC error 8")
        return self.files[path]

    def read_dir(self, path):
        names = {p[len(path) + 1:].split("/")[0] for p in self.files if p.startswith(path + "/")}
        if not names:
            raise services.ServiceError("AFC error 8")
        return sorted(names) + [".", ".."]

    def close(self):
        pass


class Certificates(unittest.TestCase):
    """listAllDevelopmentCerts also has Xcode's "Apple Development"
    certificates, which revokeDevelopmentCert refuses (7252)."""

    def listed(self, leaf):
        return [
            {"serialNumber": "IOS1", "machineName": "SideStore", "certificatePlatform": "ios", "certContent": leaf},
            {"serialNumber": "IOS2", "machineName": "AltStore", "certificateType": {"name": "iOS Development",
                                                                                   "platform": "ios"}},
            {"serialNumber": "XCODE", "name": "Apple Development: Someone",
             "certificateType": {"name": "Apple Development"}},
            {"serialNumber": "MAC", "certificatePlatform": "mac"},
            {"serialNumber": "UNSAID", "machineName": "Old tool"},
        ]

    def test_only_ios_certificates_are_listed(self):
        ident, _, _ = identity()
        p = portal.Portal(None, None)
        p.certificates = lambda team: self.listed(ident.leaf)
        certs = p.certificate_list("T1", ident.key)
        self.assertEqual(sorted(c.serial for c in certs), ["IOS1", "IOS2", "UNSAID"])
        self.assertEqual(certs.apple_development, 2)
        self.assertEqual([c.serial for c in certs if c.current], ["IOS1"])
        self.assertEqual(p.certificate_with_key("T1", ident.key).serial, "IOS1")

    def test_a_full_team_says_what_was_left_out(self):
        asked = []

        class Full:
            def certificate(self, team):
                raise portal.PortalError("no room", portal.CERTS_FULL)

            def certificate_list(self, team):
                certs = portal.CertList([portal.CertSummary("IOS1", "SideStore", 0, False)])
                certs.apple_development = 1
                return certs

        ctx = type("Ctx", (), {})()
        ctx.team, ctx.portal = type("Team", (), {"id": "T1"})(), Full()
        ctx.status = lambda text: None
        ctx.ask = lambda title, message, options: asked.append((message, options)) or install.KEEP_IT
        with self.assertRaises(install.InstallError):
            install.certificate(ctx)
        message, options = asked[0]
        self.assertIn("Not listed: an Apple Development certificate", message)
        self.assertEqual(len(options), 2)


def sign_in():
    return handoff.SignIn("a@b.c", "000123-45-6789", "ABCDE12345", "tok", 1900000000, b"\x01\x02\x03", "MACHINE-ID",
                          bytes([7] * 16), bytes([9] * 40), ["https://ani.example", "http://insecure.example"])


class Handoff(unittest.TestCase):
    def setUp(self):
        self.containers = {}
        self.vend = services.app_container
        services.app_container = lambda session, bid, documents: Afc(self.containers.setdefault((bid, documents), {}))

    def tearDown(self):
        services.app_container = self.vend

    def test_sidestore_gets_its_certificate_and_its_anisette(self):
        j = json.loads(handoff.account_config(sign_in()))
        self.assertEqual((j["version"], j["certificateData"], j["certificatePassword"]), ("2.0", "AQID", "MACHINE-ID"))
        self.assertEqual(base64.b64decode(j["anisetteIdentifier"]), bytes([7] * 16))
        self.assertNotIn("password", j)
        prefs = {"menuAnisetteURL": "https://ani.sidestore.io",
                 "customAnisetteClientInfo": "<MacBookPro18,3> <macOS;26.6;25F84>"}
        self.assertEqual(len(handoff.sidestore_anisette(prefs)), 4)
        self.assertEqual(prefs["menuAnisetteURL"], handoff.SIDESTORE_SERVER)
        self.assertEqual(handoff.sidestore_anisette(prefs), [], "a second pass changes nothing")
        self.assertTrue(handoff.keeps_client_info("<MacBookPro16,1> <Mac OS X;10.15.7;19H2>"))
        self.assertFalse(handoff.keeps_client_info("<MacBookPro13,3> <Mac OS X;10.12.6;16G29>"))

    def test_madeira_gets_only_https_servers(self):
        d = handoff.madeira_signing(sign_in())
        self.assertEqual(d["teamID"], "ABCDE12345")
        self.assertEqual(len(d["anisetteIdentifier"]), 16)
        self.assertEqual(d["anisetteServers"], ["https://ani.example"])
        self.assertEqual(d["tokenExpires"], datetime.datetime(2030, 3, 17, 17, 46, 40))
        plistlib.dumps(d, fmt=plistlib.FMT_XML)
        insecure = sign_in()
        insecure.anisette_servers.reverse()
        self.assertIsNone(handoff.madeira_signing(insecure), "the server in use must be https")

    def test_apps_are_matched_by_name_and_stikdebug_by_bundle(self):
        app = lambda bid, name: {"CFBundleIdentifier": bid, "CFBundleDisplayName": name}
        apps = [app("com.SideStore.SideStore.T", "SideStore"), app("com.stik.stikdebug.T", "StikDebug"),
                app("com.example.x", "Feather"), app("com.other", "Notes")]
        self.assertEqual([t.name for t, _, _ in handoff.match_targets(apps)], ["SideStore", "Feather", "StikDebug (Sideloaded)"])
        self.assertEqual(handoff.vended("Documents/pairingFile.plist", False), "/pairingFile.plist")
        self.assertIsNone(handoff.vended("Library/x.plist", False))

    def test_sidestore_hand_over(self):
        rec = record()
        signed = handoff.Signed({})
        handed = handoff.hand_over(None, catalog.SIDESTORE, "com.SideStore.SideStore.T", rec, signed, sign_in())
        files = self.containers[("com.SideStore.SideStore.T", False)]
        rp = rec.remote_only_xml()
        self.assertEqual(files["/Documents/ALTPairingFile.mobiledevicepairing"], rp)
        self.assertEqual(files["/Documents/PairingFile_RemoteRP.plist"], rp)
        prefs = plistlib.loads(files["/Library/Preferences/com.SideStore.SideStore.T.plist"])
        self.assertEqual((prefs["isPairingReset"], prefs["activePairingProtocol"]), (False, "rppairing"))
        self.assertEqual(prefs["menuAnisetteURL"], handoff.SIDESTORE_SERVER)
        self.assertEqual(json.loads(files["/Documents/Account.sideconf"])["email"], "a@b.c")
        self.assertTrue(handed.pairing and handed.certificate)

    def test_livecontainer_and_a_prompting_sidestore(self):
        src = os.path.join(scratch("lc"), "lc.ipa")
        make_ipa(src, [("Payload/L.app/Frameworks/SideStore.framework/SideStore", b"..acctFileChecksum..", 0o755)])
        signed = handoff.Signed({}, src, "Payload/L.app/Frameworks/SideStore.framework/SideStore")
        self.assertTrue(signed.executable_contains(handoff.PROMPTING_IMPORTER))
        handed = handoff.hand_over(None, catalog.LIVECONTAINER, "com.kdt.livecontainer.T", record(), signed, sign_in())
        files = self.containers[("com.kdt.livecontainer.T", False)]
        self.assertIn("/Documents/SideStore/Documents/PairingFile_RemoteRP.plist", files)
        self.assertIn("/Documents/SideStore/Library/Preferences/com.SideStore.SideStore.plist", files)
        self.assertNotIn("/Documents/SideStore/Documents/Account.sideconf", files)
        self.assertFalse(handed.certificate)
        self.assertEqual(handed.notes, ["This SideStore signs itself at its first sign-in."])

    def test_sideinstaller_madeira_and_altstore(self):
        rec = record()
        handoff.hand_over(None, catalog.SIDEINSTALLER, "com.frizzlem.sideinstaller.T", rec, handoff.Signed({}))
        files = self.containers[("com.frizzlem.sideinstaller.T", False)]
        self.assertEqual(files["/Library/Application Support/rp_pairing_file.plist"], rec.remote_only_xml())
        self.assertEqual(plistlib.loads(files["/Library/Preferences/com.frizzlem.sideinstaller.T.plist"])
                         ["importedPairingFileName"], "siboot.plist")
        handed = handoff.hand_over(None, catalog.MADEIRA, "com.willfaust.madeora.T", rec,
                                   handoff.Signed({handoff.MADEIRA_SIGNING_KEY: 1}), sign_in())
        files = self.containers[("com.willfaust.madeora.T", False)]
        self.assertIn("/Documents/StikJIT/pairingFile.plist", files)
        account = plistlib.loads(files["/Library/Application Support/SigningAccount.plist"])
        self.assertEqual(account["token"], "tok")
        self.assertTrue(handed.sign_in)
        handed = handoff.hand_over(None, catalog.MADEIRA, "com.willfaust.madeora.U", rec, handoff.Signed({}), sign_in())
        self.assertEqual(handed.notes, ["This Madeira can't refresh itself. Refresh it from My apps."])
        handoff.hand_over(None, catalog.ALTSTORE, "com.rileytestut.AltStore.T", rec, handoff.Signed({}))
        self.assertIn("/Documents/ALTPairingFile.plist", self.containers[("com.rileytestut.AltStore.T", False)])

    def test_sideinstaller_gets_the_certificate_it_was_signed_with(self):
        rec, s = record(), sign_in()
        handed = handoff.hand_over(None, catalog.SIDEINSTALLER, "com.frizzlem.sideinstaller.C", rec,
                                   handoff.Signed({}), s)
        files = self.containers[("com.frizzlem.sideinstaller.C", False)]
        self.assertEqual(files["/Library/Application Support/rp_pairing_file.plist"], rec.remote_only_xml())
        self.assertEqual(files["/Library/Application Support/handoff_certificate.p12"], s.p12)
        self.assertEqual(files["/Library/Application Support/handoff_certificate.password"], s.p12_password.encode())
        prefs = plistlib.loads(files["/Library/Preferences/com.frizzlem.sideinstaller.C.plist"])
        self.assertEqual((prefs["importedPairingFileName"], prefs["handoffCertificatePassword"]),
                         ("siboot.plist", s.p12_password))
        self.assertTrue(handed.pairing and handed.certificate)
        self.assertTrue(any("same Apple ID" in n for n in handed.notes))
        # Tools › Pairing: the pairing alone.
        handed = handoff.hand_over(None, catalog.SIDEINSTALLER, "com.frizzlem.sideinstaller.D", rec,
                                   handoff.Signed({}))
        files = self.containers[("com.frizzlem.sideinstaller.D", False)]
        self.assertNotIn("/Library/Application Support/handoff_certificate.p12", files)
        self.assertNotIn("handoffCertificatePassword",
                         plistlib.loads(files["/Library/Preferences/com.frizzlem.sideinstaller.D.plist"]))
        self.assertTrue(handed.pairing and not handed.certificate)


# ---------------------------------------------------------------- sources

SRC = {"url": "https://s", "name": "S", "error": ""}


class Sources(unittest.TestCase):
    def test_parses_versions_and_legacy(self):
        doc = {"name": "Demo", "apps": [
            {"name": "A", "bundleIdentifier": "a.b", "versions": [{"version": "2", "downloadURL": "https://x/a.ipa", "size": 5}]},
            {"name": "B", "bundleIdentifier": "c.d", "version": "1", "downloadURL": "https://x/b.ipa"},
            {"name": "C", "bundleIdentifier": ""}]}
        name, apps = sources.parse_source(doc, SRC)
        self.assertEqual(name, "Demo")
        self.assertEqual(len(apps), 2)
        self.assertEqual(apps[0]["versions"][0]["version"], "2")
        self.assertEqual(apps[1]["versions"][0]["url"], "https://x/b.ipa")

    def test_beta_tracks(self):
        doc = {"apps": [{"name": "S", "bundleIdentifier": "s",
                         "versions": [{"version": "0.6.4", "downloadURL": "https://x/s.ipa"}],
                         "releaseChannels": [
                             {"track": "nightly", "releases": [{"version": "0.7.0-2", "downloadURL": "https://x/n.ipa"}]},
                             {"track": "Alpha", "releases": [{"version": "0.7.0-1", "downloadURL": "https://x/a.ipa"}]},
                             {"track": "stable", "releases": [{"version": "0.6.4", "downloadURL": "https://x/s.ipa"}]},
                             {"track": "empty", "releases": []}]},
                        {"name": "T", "bundleIdentifier": "t", "releaseChannels": [
                            {"track": "stable", "releases": [{"version": "1", "downloadURL": "https://x/t.ipa"}]}]}]}
        _, apps = sources.parse_source(doc, SRC)
        self.assertEqual([(v["channel"], v["version"]) for v in apps[0]["versions"]],
                         [("", "0.6.4"), ("nightly", "0.7.0-2"), ("alpha", "0.7.0-1")])
        self.assertTrue(not apps[0]["versions"][0]["warning"] and apps[0]["versions"][1]["warning"])
        self.assertEqual(apps[1]["versions"][0]["channel"], "")

    def test_screenshots_in_every_format(self):
        doc = {"apps": [
            {"name": "A", "bundleIdentifier": "a", "downloadURL": "https://x/a.ipa",
             "screenshots": ["https://s/1.png", {"imageURL": "https://s/2.png", "width": 1, "height": 2}]},
            {"name": "B", "bundleIdentifier": "b", "downloadURL": "https://x/b.ipa",
             "screenshots": {"ipad": [{"imageURL": "https://s/pad.png"}], "iphone": ["https://s/phone.png"]}},
            {"name": "C", "bundleIdentifier": "c", "downloadURL": "https://x/c.ipa", "category": "Games",
             "screenshotURLs": ["https://s/old.png", "file:///etc/passwd"]}]}
        _, apps = sources.parse_source(doc, SRC)
        self.assertEqual(apps[0]["screenshots"], ["https://s/1.png", "https://s/2.png"])
        self.assertEqual(apps[1]["screenshots"], ["https://s/phone.png", "https://s/pad.png"])
        self.assertEqual((apps[2]["screenshots"], apps[2]["category"]), (["https://s/old.png"], "games"))

    def test_a_lost_connection_is_tried_again(self):
        listener = socket.create_server(("127.0.0.1", 0))
        port = listener.getsockname()[1]

        def serve():
            first, _ = listener.accept()
            first.close()
            second, _ = listener.accept()
            second.recv(1024)
            second.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            second.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        started = time.monotonic()
        r = sources.get(http_mod.Client(timeout=10), "http://127.0.0.1:%d/apps.json" % port, "application/json")
        self.assertEqual(r.status, 200)
        self.assertGreaterEqual(time.monotonic() - started, 1)
        t.join(5)
        listener.close()
        closed = socket.create_server(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        with self.assertRaises(http_mod.HttpError) as e:
            sources.get(http_mod.Client(timeout=10), "http://127.0.0.1:%d/" % port, "application/json")
        self.assertIn("refused", str(e.exception))

    def test_frizzlems_source_comes_first_and_stays(self):
        sources.save_sources([{"url": "https://other", "name": "Other"}, {"url": sources.BUILT_IN, "name": "x"}])
        listed = sources.sources()
        self.assertEqual([s["url"] for s in listed], [sources.BUILT_IN, "https://other"])
        self.assertEqual([s["name"] for s in sources.suggested(listed)], ["SideStore", "AltStore", "LiveContainer + SideStore"])


# ---------------------------------------------------------------- the page

class Page(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            os.environ["SIBOOT_DEVICE"] = "127.0.0.1:%d" % s.getsockname()[1]   # no iPhone, no network
        cls.app = app_mod.App()
        cls.key = os.urandom(16).hex()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        cls.quits = []
        cls.web = web.Web(cls.app, cls.port, cls.key, lambda: cls.quits.append(1))
        cls.web.start()

    @classmethod
    def tearDownClass(cls):
        cls.web.stop()
        os.environ.pop("SIBOOT_DEVICE", None)

    def request(self, method, path, body=None, headers=None):
        c = http_mod.Client(timeout=10, fresh=True)
        r = c.request(method, "http://127.0.0.1:%d%s" % (self.port, path), headers=headers or {}, body=body, follow=False)
        return r.status, r.headers, r.read()

    def action(self, **r):
        _, _, body = self.request("POST", "/%s/api/action" % self.key, json.dumps(r).encode(),
                                  {"Content-Type": "application/json", "Origin": "http://127.0.0.1:%d" % self.port})
        return json.loads(body)

    def test_sidestores_answer_is_read(self):
        data = bytes(i * 7 % 256 for i in range(300))
        b64 = base64.b64encode(data).decode()
        encoded = b64.replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
        self.assertEqual(web.certificate_link("data=%s&password=A1&B2" % encoded), (data, "A1&B2"))
        self.assertEqual(web.certificate_link("data=" + b64), (data, ""))
        self.assertIsNone(web.certificate_link("password=x"))
        self.assertIsNone(web.certificate_link("data=%%%"))
        self.assertEqual(web.percent_decode("a%2Bb%zz%4"), b"a+b%zz%4")

    def test_the_page_sets_text_never_markup(self):
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        for risky in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(risky, page)
        for name in web.ART:
            with open(os.path.join(helpers.ROOT, "siboot", "assets", name + ".png"), "rb") as f:
                self.assertTrue(f.read(4) == b"\x89PNG", name)
            self.assertIn(name, page, "%s is unused" % name)

    def test_the_key_the_host_and_the_origin(self):
        status, headers, page = self.request("GET", "/%s/" % self.key)
        self.assertEqual(status, 200)
        self.assertIn(b"siboot", page)
        self.assertIn("frame-ancestors 'none'", headers.get("Content-Security-Policy"))
        self.assertEqual(self.request("GET", "/%s" % self.key)[0], 301)
        self.assertEqual(self.request("GET", "/%s/" % ("0" * 32))[0], 404)
        with socket.create_connection(("127.0.0.1", self.port)) as s:      # a name that isn't the loopback's
            s.sendall(("GET /%s/ HTTP/1.0\r\nHost: evil.example:%d\r\n\r\n" % (self.key, self.port)).encode())
            self.assertTrue(s.recv(64).startswith(b"HTTP/1.0 403"))
        self.assertEqual(self.request("POST", "/%s/api/action" % self.key, b'{"action":"check"}',
                                      {"Content-Type": "application/json", "Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.request("POST", "/%s/api/action" % self.key, b'{"action":"check"}',
                                      {"Content-Type": "text/plain"})[0], 404)
        self.assertEqual(self.request("GET", "/%s/assets/SibootLogo.png" % self.key)[2][:4], b"\x89PNG")
        self.assertEqual(self.request("GET", "/%s/assets/../web.py" % self.key)[0], 404)
        ping = json.loads(self.request("GET", "/%s/api/ping" % self.key)[2])
        self.assertTrue(ping["siboot"] is True and ping["boot"] == app_mod.boot_id())

    def test_the_state_never_carries_a_password(self):
        s = json.loads(self.request("GET", "/%s/api/state" % self.key)[2])
        for k in ("device", "account", "choice", "builds", "run", "installed", "downloads", "anisette_servers"):
            self.assertIn(k, s)
        self.assertEqual([b["key"] for b in s["builds"]], list(catalog.ALL))
        self.assertEqual(len(s["run"]["steps"]), 8)

    def test_actions(self):
        self.assertEqual(self.action(action="nope")["ok"], False)
        self.assertEqual(self.action(action="open_url", url="file:///etc/passwd"),
                         {"ok": False, "message": "siboot doesn't open that link."})
        self.assertEqual(self.action(action="choose", build="sidestore", channel="nightly"), {"ok": True})
        self.assertEqual(self.app.snapshot()["choice"]["channel"], "nightly")
        self.assertEqual(self.action(action="choose", build="altstore", channel="nightly"), {"ok": True})
        self.assertEqual(self.app.snapshot()["choice"], {"build": "altstore", "channel": "stable", "version": None})
        # The install waits at its start, so the second finds siboot busy
        # however soon the first would fail (no iPhone here; after the other
        # tests, before the second request).
        go, first = threading.Event(), self.app.install_run

        def held(c, custom):
            go.wait(10)
            return first(c, custom)
        self.app.install_run = held
        try:
            r = self.action(action="install")
            self.assertTrue(r["ok"])
            r = self.action(action="install")
            self.assertEqual(r, {"ok": False, "message": app_mod.BUSY})
            self.action(action="cancel")
            self.assertEqual(self.app.snapshot()["run"]["error"], "Install cancelled.")
        finally:
            go.set()
            del self.app.install_run
        for _ in range(100):
            if not self.app.busy():
                break
            time.sleep(0.1)
        self.assertEqual(self.action(action="save_file", name="../evil.sh", data="AAAA")["ok"], False)
        saved = self.action(action="save_file", name="rp_pairing_file.plist", data=base64.b64encode(b"<plist/>").decode())
        self.assertTrue(saved["ok"])
        with open(os.path.join(state.exports(), "rp_pairing_file.plist"), "rb") as f:
            self.assertEqual(f.read(), b"<plist/>")

    def test_loopback_actions(self):
        """Turn on Loopback's buttons: WireGuard's App Store page opens (no
        other app's link does), Loopback.conf is saved in Files, and Check
        again answers (a stand-in iPhone here: on)."""
        opened = []
        self.app.open_app = lambda url: opened.append(url) or True
        try:
            link = self.app.snapshot()["loopback"]["wireguard_store"]
            self.assertEqual(self.action(action="open_url", url=link), {"ok": True})
            self.assertEqual(self.action(action="open_url", url="sing-box://import-remote-profile?url=x")["ok"], False)
            self.assertEqual(opened, [link])
        finally:
            del self.app.open_app
        saved = self.action(action="save_wireguard")
        self.assertTrue(saved["ok"])
        self.assertTrue(saved["message"].endswith("› siboot › Loopback.conf"), saved)
        with open(os.path.join(state.exports(), "Loopback.conf"), encoding="utf-8") as f:
            self.assertIn("Endpoint = 127.0.0.1:51820", f.read())
        self.assertEqual(self.action(action="check", now=True), {"ok": True, "on": True, "message": ""})

    def test_an_ipa_from_files(self):
        url = "/%s/api/upload" % self.key
        o = {"Origin": "http://127.0.0.1:%d" % self.port, "Content-Type": "application/octet-stream"}
        r = json.loads(self.request("POST", url, b"not a zip at all", o)[2])
        self.assertEqual(r, {"ok": False, "message": "That file isn't an IPA."})
        r = json.loads(self.request("POST", url, ipa_bytes("com.SideStore.SideStore"), o)[2])
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["custom"]["bundle_id"], r["custom"]["recognized"]), ("com.SideStore.SideStore", "sidestore"))
        self.assertEqual(self.app.snapshot()["choice"]["build"], "custom")

    def test_sidestores_certificate_link_answers_with_a_page(self):
        status, _, page = self.request("GET", "/%s/certificate?data=nothing" % self.key)
        self.assertEqual(status, 200)
        self.assertIn(b"Go back to a-Shell", page)
        for _ in range(50):
            if self.app.snapshot()["task"]:
                break
            time.sleep(0.05)
        self.assertEqual(self.app.snapshot()["task"]["error"], "SideStore's answer carried no certificate siboot can read.")
        link = web.sidestore_certificate_link(self.web)
        self.assertTrue(link.startswith("sidestore://certificate?callback_template=http%3A%2F%2F127.0.0.1%3A"))
        self.assertIn("%24%28BASE64_CERT%29", link)


# ---------------------------------------------------------------- the install run

class Session:
    udid, properties = "00008140-TEST", {}

    def close(self):
        pass


class Run(unittest.TestCase):
    """An install through its eight steps: the iPhone, Apple and the download
    stood in for; siboot's popups answered as the page would."""

    def setUp(self):
        self.saved = {}

        def patch(owner, name, value):
            self.saved[(owner, name)] = getattr(owner, name)
            setattr(owner, name, value)

        self.patch = patch
        self.rec = record()
        self.ipa = os.path.join(scratch("dl"), "SideStore.ipa")
        with open(self.ipa, "wb") as f:
            f.write(ipa_bytes("com.SideStore.SideStore"))
        patch(app_mod.session_mod, "route", lambda: None)
        patch(app_mod.flow, "load_record", lambda: self.rec)
        patch(app_mod.App, "device", lambda a: Session())
        patch(app_mod.App, "apple", lambda a: (None, None))
        patch(app_mod.App, "team", lambda a, apple: portal.Team("TEAM123456", "Test", "", True))
        patch(app_mod.App, "sign_in_handoff", lambda a, apple, team, cert: None)
        patch(catalog, "latest", lambda build, channel, ios: catalog.Release("0.6.2", "https://x", "v0.6.2"))
        patch(catalog, "download", lambda build, channel, release, dest, progress: self.ipa)
        cert = portal.DevCert(b"der", None, "SERIAL", "MID")
        patch(install, "shared", lambda ctx: install.Shared(cert, []))
        self.signed = []
        patch(install, "sign", lambda ctx, sh, ipa, build, rec: self.signed.append((ipa, build)) or install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.SideStore.SideStore.TEAM123456", original_id="com.SideStore.SideStore",
            name="SideStore", version="0.6.2", build=catalog.SIDESTORE, expires=1900000000, cert_serial="SERIAL",
            info={}, executable="Payload/A.app/A", sidestore_executable=None))
        patch(install, "install", lambda session, prepared, status: status("Uploading", 50))
        self.handed = []
        patch(handoff, "hand_over", lambda *a: self.handed.append(a[1:3]) or handoff.Handed())
        install.save([])

    def tearDown(self):
        for (owner, name), value in self.saved.items():
            setattr(owner, name, value)

    def wait(self, siboot, cond, what):
        for _ in range(200):
            if cond(siboot.snapshot()):
                return
            time.sleep(0.05)
        self.fail("timed out: " + what)

    def test_sidestore_through_eight_steps(self):
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        run = siboot.snapshot()["run"]
        self.assertEqual(run["error"], "")
        self.assertEqual([s["state"] for s in run["steps"]], ["done"] * 8)
        self.assertEqual(run["done"], {"title": "SideStore is installed", "notes": [], "trust": True,
                                       "open": "sidestore://", "lc_certificate": None})
        self.assertEqual(self.signed, [(self.ipa, catalog.SIDESTORE)])
        self.assertEqual(self.handed, [(catalog.SIDESTORE, "com.SideStore.SideStore.TEAM123456")])
        kept = install.installed()
        self.assertEqual([(e.bundle_id, e.build, e.ipa, e.cert_serial) for e in kept],
                         [("com.SideStore.SideStore.TEAM123456", "sidestore", self.ipa, "SERIAL")])
        self.assertFalse(siboot.busy())

    def loopback_off(self):
        """Loopback off until the stand-in user turns it on (`on`)."""
        routes = iter([app_mod.session_mod.NO_VPN, None])
        self.patch(app_mod.session_mod, "route", lambda: next(routes))
        loopback = {"on": False}
        self.patch(app_mod.session_mod, "vpn_up", lambda tries=2, quiet=False: loopback["on"])
        return loopback

    def test_where_github_is_blocked_the_ipa_comes_first(self):
        """Loopback off: the IPA is got first, then Turn on Loopback shows
        until it answers, and closes by itself."""
        loopback = self.loopback_off()
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"] and s["question"].get("waiting"), "Turn on Loopback")
        s = siboot.snapshot()
        self.assertEqual((s["question"]["kind"], s["question"]["title"], s["question"]["waiting"]),
                         ("loopback", "Turn on Loopback", app_mod.WAITING_LOOPBACK))
        steps = {x["key"]: x["state"] for x in s["run"]["steps"]}
        self.assertEqual((steps["network"], steps["download"]), ("waiting", "done"))
        self.assertEqual(s["loopback"]["wireguard_store"], "https://apps.apple.com/app/id1441195209")
        self.assertNotIn("import", s["loopback"])
        self.assertEqual(s["loopback"]["conf"], "Loopback.conf")
        loopback["on"] = True
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        self.assertEqual(siboot.snapshot()["run"]["error"], "")

    def test_turn_on_loopback_cancelled(self):
        self.loopback_off()
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"], "Turn on Loopback")
        siboot.answer(siboot.snapshot()["question"]["id"], None)
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        self.assertEqual(siboot.snapshot()["run"]["error"], "Install cancelled.")

    def test_a_download_that_breaks_before_loopback_is_tried_again(self):
        loopback = self.loopback_off()
        tries = []

        def download(build, channel, release, dest, progress):
            tries.append(dest)
            if len(tries) == 1:
                raise catalog.CatalogError("The download broke off: reset")
            return self.ipa

        self.patch(catalog, "download", download)
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"], "Turn on Loopback")
        s = siboot.snapshot()
        self.assertEqual({x["key"]: x["state"] for x in s["run"]["steps"]}["download"], "pending")
        loopback["on"] = True
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        self.assertEqual((siboot.snapshot()["run"]["error"], len(tries)), ("", 2))

    def test_a_custom_ipa_asks_for_an_app_id_and_is_kept_by_its_name(self):
        siboot = app_mod.App()
        d = catalog.downloads_dir()
        os.makedirs(d, exist_ok=True)
        custom = os.path.join(d, "Custom.ipa")
        with open(custom, "wb") as f:
            f.write(ipa_bytes("com.example.mine"))
        siboot.set_custom(custom)
        self.patch(install, "sign", lambda ctx, sh, ipa, build, rec: install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.example.mine.TEAM123456", original_id="com.example.mine", name="A",
            version="1.0", build=None, expires=0, cert_serial="SERIAL", info={}, executable="", sidestore_executable=None))
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"], "the App ID question")
        q = siboot.snapshot()["question"]
        self.assertEqual((q["kind"], q["title"], q["button"]), ("confirm", "Use an App ID?", "Install"))
        self.assertIn("uses 1 of your 10 App IDs left this week", q["message"])
        siboot.answer(q["id"], True)
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        run = siboot.snapshot()["run"]
        self.assertEqual((run["error"], run["done"]["title"], run["done"]["open"]), ("", "A is installed", None))
        kept = os.path.join(d, "Custom (com.example.mine).ipa")
        self.assertTrue(os.path.isfile(kept) and not os.path.exists(custom))
        self.assertEqual(install.installed()[0].ipa, kept)
        self.assertEqual(siboot.snapshot()["custom"]["path"], kept)
        self.assertIn("A", [x["name"] for x in siboot.snapshot()["downloads"]])
        self.assertEqual(self.handed, [])

    def test_cancel_while_a_popup_waits(self):
        self.patch(app_mod.App, "apple", lambda a: a.ask("signin", "Sign in") or (_ for _ in ()).throw(
            app_mod.Cancelled("Sign-in cancelled.")))
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"], "the sign-in popup")
        siboot.cancel_install()
        run = siboot.snapshot()["run"]
        self.assertEqual((run["running"], run["error"]), (False, "Install cancelled."))
        self.assertEqual({s["key"]: s["state"] for s in run["steps"]}["signin"], "pending")
        for _ in range(100):
            if not siboot.busy():
                break
            time.sleep(0.05)
        self.assertFalse(siboot.busy())
        self.assertEqual(siboot.snapshot()["run"]["error"], "Install cancelled.")
        self.assertEqual(self.signed, [])

    def test_a_shell_mini_is_named_as_the_iphone_names_it(self):
        from siboot import ashell, main
        saved = os.environ.get("APPNAME")
        try:
            os.environ["APPNAME"] = "a-Shell-mini"
            self.assertEqual(ashell.app_name(), "a-Shell mini")
            self.assertEqual(app_mod.App().snapshot()["app_name"], "a-Shell mini")
            lines = main.checklist()
            self.assertIn("   (when a-Shell mini asks)", lines)
            self.assertTrue(all(len(l) <= main.COLUMNS for l in lines), lines)
            os.environ["APPNAME"] = "a-Shell"
            self.assertEqual(ashell.app_name(), "a-Shell")
        finally:
            if saved is None:
                os.environ.pop("APPNAME", None)
            else:
                os.environ["APPNAME"] = saved

    def test_steps_and_guides(self):
        steps = app_mod.steps_for(catalog.SIDESTORE)
        self.assertEqual((len(steps), steps[4]["title"], steps[6]["title"]), (8, "Download SideStore", "Install SideStore"))
        self.assertEqual(app_mod.steps_for(catalog.CUSTOM)[4]["title"], "Use your imported IPA")
        self.assertEqual(app_mod.steps_for(catalog.LIVECONTAINER)[4]["title"], "Download SS + LiveContainer")
        self.assertEqual(app_mod.sign_failure(Exception("Your Apple ID has used all 10 App IDs")).guide["title"], "Out of App IDs")
        self.assertIsNotNone(app_mod.sign_failure(Exception("Apple refused: developer error 2160")).guide)
        self.assertIsNone(app_mod.sign_failure(Exception("something else")).guide)
        self.assertEqual(app_mod.livecontainer_certificate_url(b"\xfb\xff", "a b"),
                         "livecontainer://certificate?cert=%2B%2F8%3D&password=a%20b")


class Tools(unittest.TestCase):
    """The tools' tasks with the iPhone and Apple stood in for: My apps'
    refresh (a new profile, or signed again), the app list and its days,
    SideStore's certificate, the pairing written into apps, Developer Mode."""

    @classmethod
    def setUpClass(cls):
        ident, _, _ = identity()
        cls.cert = portal.DevCert(ident.leaf, ident.key, "SERIAL", "MID")

    def setUp(self):
        self.saved = {}

        def patch(owner, name, value):
            self.saved[(owner, name)] = getattr(owner, name)
            setattr(owner, name, value)

        self.patch = patch
        self.fake = FakePortal(self.cert)
        self.fake.app_ids = lambda team: [portal.AppId("A1", "com.example.quick.TEAM123456", "Quick", {}, 0)]
        self.fake.teams = lambda: [portal.Team("TEAM123456", "Test", "", True)]
        patch(app_mod.App, "device", lambda a: Session())
        patch(app_mod.App, "apple", lambda a: (None, None))
        patch(app_mod.App, "portal", lambda a, apple: self.fake)
        patch(app_mod.App, "team", lambda a, apple: portal.Team("TEAM123456", "Test", "", True))
        patch(install, "shared", lambda ctx: install.Shared(self.cert, ctx.portal.app_ids("TEAM123456")))
        self.on_device = ["com.example.quick.TEAM123456", "com.example.slow.TEAM123456"]
        patch(services, "installed_apps", lambda s: [
            {"CFBundleIdentifier": b, "CFBundleDisplayName": b.split(".")[2].title(), "ProfileValidated": True,
             "SignerIdentity": "Apple Development: Test", "Entitlements": {"application-identifier": "TEAM123456." + b,
                                                                            "get-task-allow": True}}
            for b in self.on_device] + [{"CFBundleIdentifier": "com.apple.store", "ProfileValidated": False}])
        self.profiles = []
        patch(services, "install_profile", lambda s, profile: self.profiles.append(profile))
        patch(services, "profiles", lambda s: [self.fake.profile("TEAM123456", portal.AppId(
            "A1", "com.example.quick.TEAM123456", "Q", {}, 0))])
        self.signed = []
        patch(install, "sign", lambda ctx, sh, ipa, build, rec: self.signed.append(ipa) or install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.example.slow.TEAM123456", original_id="com.example.slow", name="Slow",
            version="1", build=None, expires=1900000000, cert_serial="SERIAL", info={}, executable="",
            sidestore_executable=None))
        patch(install, "install", lambda session, prepared, status: None)
        ipa = os.path.join(scratch("kept"), "slow.ipa")
        with open(ipa, "wb") as f:
            f.write(b"PK")
        entry = lambda b, serial, path="": install.Installed(bundle_id=b, original_id=b.rsplit(".", 1)[0],
                                                             name=b.split(".")[2].title(), ipa=path, team="TEAM123456",
                                                             cert_serial=serial)
        install.save([entry("com.example.quick.TEAM123456", "SERIAL"), entry("com.example.slow.TEAM123456", "OLD", ipa),
                      entry("com.example.gone.TEAM123456", "SERIAL")])

    def tearDown(self):
        for (owner, name), value in self.saved.items():
            setattr(owner, name, value)

    def task(self, siboot, tool, job):
        self.assertTrue(siboot.spawn_task(tool, "t", job))
        for _ in range(200):
            t = siboot.snapshot()["task"]
            if t and not t["running"]:
                return t
            time.sleep(0.05)
        self.fail("the task didn't end")

    def test_refresh_all(self):
        siboot = app_mod.App()
        t = self.task(siboot, "apps", lambda a: a.refresh())
        self.assertEqual((t["error"], t["result"]), ("", "Refreshed Quick, Slow."))
        self.assertEqual(len(self.profiles), 1, "the quick refresh: a new profile, nothing signed")
        self.assertEqual(len(self.signed), 1, "the other one signed again from its IPA")
        kept = {e.bundle_id: e for e in install.installed()}
        self.assertNotIn("com.example.gone.TEAM123456", kept, "an app gone from the iPhone is forgotten")
        self.assertEqual(kept["com.example.quick.TEAM123456"].expires, 1893553445)
        self.assertEqual(kept["com.example.slow.TEAM123456"].cert_serial, "SERIAL")
        apps = {a["bundle_id"]: a for a in siboot.snapshot()["apps"]}
        self.assertEqual(sorted(apps), ["com.example.quick.TEAM123456", "com.example.slow.TEAM123456"])
        self.assertEqual(apps["com.example.quick.TEAM123456"]["expires"], 1893553445)
        self.assertTrue(apps["com.example.quick.TEAM123456"]["by_siboot"])

    def command(self, *argv):
        """`siboot …` as typed: (its answer, what it printed)."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main.main(list(argv))
        return code, out.getvalue()

    def test_siboot_refresh_without_siboot_running(self):
        """A Shortcut's `siboot refresh` with no siboot running: refreshed
        without the page, answered in one line."""
        try:
            os.remove(state.path("running"))
        except OSError:
            pass
        self.assertEqual(self.command("refresh"), (0, "Refreshed Quick, Slow.\n"))
        self.assertEqual(self.command("refresh", "com.example.quick.TEAM123456"), (0, "Refreshed Quick.\n"))
        self.assertEqual(self.command("refresh", "com.not.mine")[0], 1)
        self.assertEqual(self.command("refresh", "a", "b")[0], 2)

    def test_siboot_refresh_stops_at_a_question(self):
        """What only the page can answer (here, which team) is cancelled and said."""
        try:
            os.remove(state.path("running"))
        except OSError:
            pass

        def team(a, apple):
            a.choose("Which team signs?", "", ["One", "Two"])
            raise app_mod.Cancelled("Cancelled.")

        self.patch(app_mod.App, "team", team)
        self.assertEqual(self.command("refresh"), (1, "Can't refresh: Which team signs? needs an answer on siboot's "
                                                      "page. Type siboot, then refresh from My apps.\n"))

    def test_siboot_refresh_asks_the_running_siboot(self):
        """With siboot running (another window), that one refreshes; the
        command follows it to its answer."""
        siboot = app_mod.App()
        key = os.urandom(16).hex()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        server = web.Web(siboot, port, key, lambda: None)
        server.start()
        try:
            main.Running(port, key).save()
            self.assertEqual(self.command("refresh", "com.example.quick.TEAM123456"), (0, "Refreshed Quick.\n"))
            self.assertEqual(siboot.snapshot()["task"]["result"], "Refreshed Quick.")
            # Typed in siboot's own window: the same refresh, answered there too.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                main.refresh_typed(siboot, main.Running(port, key), ["siboot", "refresh"])
                for _ in range(100):
                    if out.getvalue():
                        break
                    time.sleep(0.05)
            self.assertIn(out.getvalue(), ("Refreshed Quick, Slow.\n", "Refreshed Slow, Quick.\n"))
        finally:
            server.stop()
            os.remove(state.path("running"))

    def test_one_app_without_its_ipa(self):
        os.remove(install.installed()[1].ipa)
        siboot = app_mod.App()
        t = self.task(siboot, "apps", lambda a: a.refresh("com.example.slow.TEAM123456"))
        self.assertEqual(t["error"], "Refreshed 0 of 1. Slow: Slow: its IPA is gone; install it again from the Install tab")
        t = self.task(siboot, "apps", lambda a: a.refresh("com.not.mine"))
        self.assertIn("siboot didn't install this app", t["error"])

    def test_sidestores_certificate(self):
        password = "pw"
        data = p12.pkcs12(self.cert.der, self.cert.key, password, "SideStore")
        self.fake.certificate_list = lambda team, key=None: [portal.CertSummary("SERIALX", "SideStore", 0, True)]
        self.fake.certificate_with_key = lambda team, key: portal.Portal.certificate_with_key(self.fake, team, key)
        self.patch(portal, "signs_with", lambda key: False)
        used = []
        self.patch(portal, "use_key", lambda key: used.append(key))
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("certs", "Checking", lambda a: a.use_certificate(data, password)))
        for _ in range(100):
            q = siboot.snapshot()["question"]
            if q:
                break
            time.sleep(0.05)
        self.assertEqual((q["kind"], q["title"]), ("confirm", "Use SideStore's certificate?"))
        self.assertIn("“SideStore” (…ERIALX). Nothing is revoked.", q["message"])
        siboot.answer(q["id"], True)
        for _ in range(100):
            if not siboot.snapshot()["task"]["running"]:
                break
            time.sleep(0.05)
        self.assertEqual(siboot.snapshot()["task"]["result"], "siboot now signs with “SideStore”.")
        self.assertEqual(len(used), 1)
        with self.assertRaises(app_mod.Failure) as e:
            siboot.use_certificate(data, "wrong")
        self.assertIn("didn't open", str(e.exception))

    def sidestore_answer(self, data, password):
        """use_certificate as the /certificate link runs it: the popup's
        message, then the task's result once it's said yes to."""
        self.fake.certificate_list = lambda team, key=None: [portal.CertSummary("SERIALX", "SideStore", 0, True)]
        self.fake.certificate_with_key = lambda team, key: portal.Portal.certificate_with_key(self.fake, team, key)
        self.patch(portal, "signs_with", lambda key: False)
        self.patch(portal, "use_key", lambda key: None)
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("certs", "Checking", lambda a: a.use_certificate(data, password)))
        q = None
        for _ in range(100):
            q = siboot.snapshot()["question"]
            if q or not siboot.snapshot()["task"]["running"]:
                break
            time.sleep(0.05)
        if q:
            siboot.answer(q["id"], True)
        for _ in range(100):
            if not siboot.snapshot()["task"]["running"]:
                break
            time.sleep(0.05)
        t = siboot.snapshot()["task"]
        return t["result"] or t["error"]

    def test_sidestores_certificate_kept_from_altsign(self):
        """SideInstaller #130: SideStore 0.6.4 sends a certificate kept from
        0.5.x with its machine identifier, while AltSign wrote it with the
        empty password; the team isn't asked for its certificates then."""
        data = p12.pkcs12(self.cert.der, self.cert.key, "", "SideStore")
        self.assertEqual(self.sidestore_answer(data, "3A1F2C4B-MACHINE"), "siboot now signs with “SideStore”.")
        self.assertNotIn("certificates", [c[0] for c in self.fake.calls])

    def test_sidestores_certificate_with_another_certificates_id(self):
        """An archive whose password is the machine identifier (or serial)
        of one of the team's certificates, not the one SideStore sent."""
        for field, value in (("machineId", "OTHER-MACHINE-ID"), ("serialNumber", "5A3C9F01D2E4B6A8")):
            self.fake.listed = [{"machineId": "SENT-ID", "serialNumber": "1111"}, {field: value}]
            data = p12.pkcs12(self.cert.der, self.cert.key, value, "SideStore")
            self.assertEqual(self.sidestore_answer(data, "SENT-ID"), "siboot now signs with “SideStore”.")
        self.fake.listed = [{"machineId": "SENT-ID"}]
        data = p12.pkcs12(self.cert.der, self.cert.key, "nobody's", "SideStore")
        self.assertIn("didn't open", self.sidestore_answer(data, "SENT-ID"))

    def test_pairing_into_apps_and_developer_mode(self):
        self.on_device.append("com.example.feather")
        self.patch(services, "installed_apps", lambda s: [
            {"CFBundleIdentifier": "com.example.feather", "CFBundleDisplayName": "Feather"},
            {"CFBundleIdentifier": "com.other", "CFBundleDisplayName": "Notes"}])
        written = []
        self.patch(handoff, "write_into", lambda s, target, bid, rec: written.append((target.name, bid)))
        self.patch(app_mod.flow, "load_record", lambda: record())
        siboot = app_mod.App()
        t = self.task(siboot, "pairing", lambda a: a.load_targets())
        self.assertEqual(siboot.snapshot()["targets"], [{"target": "Feather", "bundle_id": "com.example.feather",
                                                         "name": "Feather", "copies": False}])
        t = self.task(siboot, "pairing", lambda a: a.write_pairing())
        self.assertEqual((t["result"], written), ("已写入 Feather。重新打开它即可使用。",
                                                  [("Feather", "com.example.feather")]))
        asked = []
        self.patch(services, "developer_mode", lambda s: False)
        self.patch(services, "developer_mode_request", lambda s, action: asked.append(action))
        t = self.task(siboot, "settings", lambda a: a.developer_mode(False))
        self.assertEqual((t["result"], asked), ("开发者模式现在位于「设置 › 隐私与安全性」。",
                                                [services.SHOW_DEVELOPER_MODE]))
        t = self.task(siboot, "jit", lambda a: a.load_jit_apps())
        self.assertEqual(siboot.snapshot()["jit_apps"], [])

    def test_pairing_into_every_copy(self):
        # Two copies of one app, and one that can't be written into: the rest get it all the same.
        self.patch(services, "installed_apps", lambda s: [
            {"CFBundleIdentifier": bid, "CFBundleDisplayName": name} for bid, name in (
                ("com.a.feather", "Feather"), ("com.b.feather", "Feather"), ("com.ksign", "Ksign"))])
        written, broken = [], ["com.ksign"]

        def write_into(s, target, bid, rec):
            if bid in broken:
                raise services.ServiceError("the app's Documents can't be reached.")
            written.append(bid)

        self.patch(handoff, "write_into", write_into)
        self.patch(app_mod.flow, "load_record", lambda: record())
        siboot = app_mod.App()
        self.task(siboot, "pairing", lambda a: a.load_targets())
        self.assertEqual([(t["bundle_id"], t["copies"]) for t in siboot.snapshot()["targets"]],
                         [("com.a.feather", True), ("com.b.feather", True), ("com.ksign", False)])
        t = self.task(siboot, "pairing", lambda a: a.write_pairing())
        self.assertEqual(t["error"], "没能写入 Ksign：the app's Documents can't be reached。配对文件已写入 "
                         "Feather (com.a.feather), Feather (com.b.feather)。")
        self.assertEqual(written, ["com.a.feather", "com.b.feather"])
        t = self.task(siboot, "pairing", lambda a: a.write_pairing("com.b.feather"))
        self.assertEqual(t["result"], "已写入 Feather (com.b.feather)。重新打开它即可使用。")
        t = self.task(siboot, "pairing", lambda a: a.write_pairing("com.ksign"))
        self.assertEqual(t["error"], "没能写入 Ksign：the app's Documents can't be reached。")


# ---------------------------------------------------------------- Mobile Data Mode

NETWORKS = {
    # en0 and pdp_ip0 as a-Shell's ifconfig shows them.
    "wifi": "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tinet 192.168.1.127 netmask 0xffffff00 broadcast 192.168.1.255\n",
    "mobile": "en0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n"
              "pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1500\n"
              "\tinet 10.98.76.54 --> 10.98.76.54 netmask 0xff000000\n",
    "airplane": "en0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n"
                "pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1500\n"
                "\tinet6 fe80::1c8e:aaaa:bbbb:cccc%pdp_ip0 prefixlen 64 scopeid 0x2\n",
}
# The loopback's tunnel: LocalDevVPN's, another loopback app's, WireGuard's with Loopback.conf.
VPN_IFACE = "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n\tinet 10.7.0.0 --> 10.7.0.1 netmask 0xffffff00\n"
OTHER_IFACE = "utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 4064\n\tinet 10.7.0.2 --> 10.7.0.2 netmask 0xffffff00\n"
WIREGUARD_IFACE = "utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420\n\tinet 10.7.0.10 --> 10.7.0.10 netmask 0xffffff00\n"


class MobileDataMode(unittest.TestCase):
    """SideInstaller's Mobile Data Mode (beta) in siboot: on mobile data alone
    what the user starts offers it, has Airplane Mode turned on for the
    tunnel and off for the internet, and keeps the tunnel. The iPhone's
    network is ifconfig's text, which the stand-in user changes as each
    popup says; the iPhone refuses a dial while it is on mobile data. The
    port search (session.endpoint) is stood in for: it has its own tests."""

    def setUp(self):
        self.saved = []
        self.env = os.environ.pop("SIBOOT_DEVICE", None)
        self.net = {"now": "mobile", "vpn": VPN_IFACE, "up": True}
        self.patch(netinfo, "run_ifconfig", lambda: (NETWORKS[self.net["now"]] + self.net["vpn"], "test"))
        self.patch(app_mod.session_mod, "vpn_up", lambda tries=2, quiet=False: self.net["up"])
        self.patch(app_mod.session_mod, "endpoint", lambda progress=None: ("10.7.0.1", 49152))
        self.patch(mobiledata, "internet", lambda timeout=2: True)
        self.logged = []
        self.patch(mobiledata, "log", self.logged.append)
        self.dials = []
        test = self

        class Dialled:
            udid, properties, services = "00008140-TEST", {}, {}

            def __init__(self, rec, where):
                test.dials.append(test.net["now"])
                if test.net["now"] == "mobile":
                    raise app_mod.session_mod.RefusedOnMobileData("refused on mobile data")
                self.alive = True

            def close(self):
                self.alive = False

            def discover(self):
                self.services = {jit.DEBUG_PROXY: 1}

        self.patch(app_mod.session_mod, "Session", Dialled)

        def developer_mode(s):
            if not s.alive:
                raise OSError("the tunnel closed")
            return True

        self.patch(services, "developer_mode", developer_mode)
        self.patch(services, "device_values", lambda s: {})
        self.rec = record()
        self.patch(app_mod.flow, "load_record", lambda: self.rec)
        # The install's other steps, stood in for as Run does.
        self.ipa = os.path.join(scratch("mobile"), "SideStore.ipa")
        with open(self.ipa, "wb") as f:
            f.write(ipa_bytes("com.SideStore.SideStore"))
        self.patch(app_mod.App, "apple", lambda a: (None, None))
        self.patch(app_mod.App, "team", lambda a, apple: portal.Team("TEAM123456", "Test", "", True))
        self.patch(app_mod.App, "sign_in_handoff", lambda a, apple, team, cert: None)
        self.patch(catalog, "latest", lambda build, channel, ios: catalog.Release("0.6.2", "https://x", "v0.6.2"))
        self.patch(catalog, "download", lambda build, channel, release, dest, progress: self.ipa)
        self.patch(install, "shared", lambda ctx: install.Shared(portal.DevCert(b"der", None, "SERIAL", "MID"), []))
        self.patch(install, "sign", lambda ctx, sh, ipa, build, rec: install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.SideStore.SideStore.TEAM123456", original_id="com.SideStore.SideStore",
            name="SideStore", version="0.6.2", build=catalog.SIDESTORE, expires=1900000000, cert_serial="SERIAL",
            info={}, executable="Payload/A.app/A", sidestore_executable=None))
        self.installed_on = []
        self.patch(install, "install", lambda session, prepared, status: self.installed_on.append(self.net["now"]))
        self.patch(handoff, "hand_over", lambda *a: handoff.Handed())
        install.save([])

    def patch(self, owner, name, value):
        self.saved.append((owner, name, getattr(owner, name)))
        setattr(owner, name, value)

    def tearDown(self):
        # Back on Wi-Fi, a note's watcher ends before the stand-ins go.
        self.net["now"] = "wifi"
        for _ in range(60):
            if not any(t.name == "mobile-note" for t in threading.enumerate()):
                break
            time.sleep(0.05)
        for owner, name, value in reversed(self.saved):
            setattr(owner, name, value)
        if self.env is not None:
            os.environ["SIBOOT_DEVICE"] = self.env

    def drive(self, siboot, done, offer=True):
        """The user: answers the offer, and turns Airplane Mode on or off as
        each popup says. The popups' stages, in order."""
        seen = []
        for _ in range(400):
            s = siboot.snapshot()
            q = s["question"]
            if q and q["kind"] == "mobile" and (not seen or seen[-1][0] != q["id"]):
                seen.append((q["id"], q["stage"], q["message"], q["steps"]))
                if q["stage"] == "offer":
                    siboot.answer(q["id"], offer)
                elif q["stage"] == "airplane_on":
                    self.net["now"] = "airplane"
                elif q["stage"] == "airplane_off":
                    self.net["now"] = "mobile"
            if done(s):
                self.seen = seen
                return [x[1] for x in seen]
            time.sleep(0.05)
        self.fail("timed out; popups so far: %s" % seen)

    def install(self, offer=True):
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        stages = self.drive(siboot, lambda s: not s["run"]["running"] and not siboot.busy(), offer)
        return siboot, stages

    def task(self, siboot, job, offer=True, quiet=False):
        self.assertTrue(siboot.spawn_task("apps", "Reading the iPhone", job, quiet=quiet))
        return self.drive(siboot, lambda s: not siboot.busy(), offer)

    def test_an_install_on_mobile_data(self):
        siboot, stages = self.install()
        snap = siboot.snapshot()
        self.assertEqual(snap["run"]["error"], "")
        self.assertEqual([x["state"] for x in snap["run"]["steps"]], ["done"] * 8)
        self.assertEqual(stages, ["offer", "airplane_on", "airplane_off"])
        self.assertEqual(self.dials, ["airplane"], "one tunnel, opened in Airplane Mode")
        self.assertEqual(self.installed_on, ["mobile"], "installed through it once mobile data was back")
        self.assertEqual(snap["mobile"], {"on": True, "connecting": False, "note": False})
        self.assertTrue(snap["device"]["vpn"])
        self.assertIn("Mobile Data Mode: accepted for Install.", self.logged)
        self.assertIn("Mobile Data Mode: asking for Airplane Mode off, for sign-in, download and signing.", self.logged)
        self.assertTrue(any(l.startswith("Mobile Data Mode: Install ended after ") and
                            "1 tunnel(s) opened in Airplane Mode, Airplane Mode asked for 2 time(s)." in l
                            for l in self.logged), self.logged)

    def test_through_another_loopback(self):
        """A loopback app siboot can't name may keep running in Airplane Mode:
        the popup says to keep Loopback on."""
        self.net["vpn"] = OTHER_IFACE
        siboot, stages = self.install()
        self.assertEqual(siboot.snapshot()["run"]["error"], "")
        self.assertEqual(stages, ["offer", "airplane_on", "airplane_off"])
        self.assertIn("Tap Airplane Mode to turn it on. Leave Wi-Fi off and Loopback on.", self.seen[1][3])
        self.assertIsNone(siboot.snapshot()["device"]["via"])

    def test_not_through_wireguard(self):
        """WireGuard stops in Airplane Mode: Mobile Data Mode isn't offered,
        and the install says to join Wi-Fi."""
        self.net["vpn"] = WIREGUARD_IFACE
        siboot, stages = self.install()
        run = siboot.snapshot()["run"]
        self.assertEqual(stages, [])
        self.assertEqual(run["error"], app_mod.session_mod.route_message(app_mod.session_mod.MOBILE_DATA_WIREGUARD))
        self.assertEqual(run["guide"]["title"], "Join Wi-Fi")
        self.assertEqual(self.dials, [])
        # A tool started by a tap: not offered either; the route check says why.
        self.task(siboot, lambda a: a.device())
        self.assertEqual(siboot.snapshot()["task"]["error"], app_mod.session_mod.route_message(app_mod.session_mod.MOBILE_DATA_WIREGUARD))
        self.assertIn("Mobile Data Mode: not offered for Reading the iPhone: WireGuard stops in Airplane Mode.",
                      self.logged)

    def test_what_you_start_asks_for_loopback(self):
        """Loopback off: a tool started by a tap shows Turn on Loopback, and
        goes on once it's on; a page's own load doesn't ask."""
        self.net.update(now="wifi", up=False)
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("apps", "Reading the iPhone", lambda a: a.device(), quiet=True))
        for _ in range(200):
            if not siboot.busy():
                break
            time.sleep(0.05)
        self.assertEqual(siboot.snapshot()["task"]["error"], app_mod.session_mod.route_message(app_mod.session_mod.NO_VPN))
        self.assertTrue(siboot.spawn_task("apps", "Reading the iPhone", lambda a: a.device()))
        for _ in range(200):
            q = siboot.snapshot()["question"]
            if q:
                break
            time.sleep(0.05)
        self.assertEqual((q["kind"], q["title"]), ("loopback", "Turn on Loopback"))
        self.net["up"] = True
        for _ in range(200):
            if not siboot.busy():
                break
            time.sleep(0.05)
        self.assertEqual(siboot.snapshot()["task"]["error"], "")
        self.assertEqual(self.dials, ["wifi"])

    def test_use_wifi_instead(self):
        siboot, stages = self.install(offer=False)
        run = siboot.snapshot()["run"]
        self.assertEqual(stages, ["offer"])
        self.assertEqual(run["error"], "Install cancelled.")
        self.assertEqual({x["key"]: x["state"] for x in run["steps"]}["connect"], "pending")
        self.assertEqual(self.dials, [])
        self.assertFalse(siboot.snapshot()["mobile"]["on"])

    def test_on_wifi_nothing_is_asked(self):
        self.net["now"] = "wifi"
        siboot, stages = self.install()
        self.assertEqual((stages, self.dials, siboot.snapshot()["run"]["error"]), ([], ["wifi"], ""))

    def test_a_tool_keeps_the_tunnel_and_says_airplane_mode_can_go_off(self):
        siboot = app_mod.App()
        self.assertEqual(self.task(siboot, lambda a: a.device_for_tool() and "read"), ["offer", "airplane_on"])
        self.assertEqual(siboot.snapshot()["task"]["result"], "read")
        self.assertTrue(siboot.snapshot()["mobile"]["note"], "ended in Airplane Mode")
        # Another task, Airplane Mode still on: the kept tunnel, nothing asked.
        self.assertEqual(self.task(siboot, lambda a: a.device_for_tool() and "again"), [])
        self.assertEqual(self.dials, ["airplane"])
        # Online again, the note goes by itself.
        self.net["now"] = "mobile"
        for _ in range(60):
            if not siboot.snapshot()["mobile"]["note"]:
                break
            time.sleep(0.05)
        self.assertFalse(siboot.snapshot()["mobile"]["note"])
        # The tunnel closed: the next task asks again, and says why.
        siboot.session.alive = False
        self.assertEqual(self.task(siboot, lambda a: a.device_for_tool() and "new"), ["offer", "airplane_on"])
        self.assertEqual(self.seen[-1][2], "The connection siboot kept has closed, so it needs a new one.")
        self.assertEqual(self.dials, ["airplane", "airplane"])

    def test_airplane_mode_off_before_apple(self):
        siboot = app_mod.App()
        self.task(siboot, lambda a: a.device_for_tool() and "read")
        self.assertEqual(self.net["now"], "airplane")
        # siboot's own apple(), with a sign-in whose token is still fresh.
        self.patch(app_mod.App, "apple", next(v for o, n, v in self.saved if o is app_mod.App and n == "apple"))
        siboot.apple_pair = (None, type("Fresh", (), {"token_fresh": lambda self: True})())
        self.assertEqual(self.task(siboot, lambda a: a.apple() and "signed in"), ["airplane_off"])
        self.assertEqual((self.net["now"], siboot.snapshot()["task"]["result"]), ("mobile", "signed in"))
        self.assertIn("Mobile Data Mode: asking for Airplane Mode off, for sign-in.", self.logged)

    def test_a_pages_own_load_isnt_run_on_mobile_data(self):
        siboot = app_mod.App()
        reply = web.action(siboot, {"action": "apps", "auto": True}, None)
        self.assertEqual(reply, {"ok": True})
        self.assertEqual(self.drive(siboot, lambda s: not siboot.busy()), [])
        self.assertIsNone(siboot.snapshot()["task"], "no error box for a load that wasn't a tap")
        self.assertEqual(self.dials, [])
        # A tap on Load apps is asked.
        self.patch(services, "installed_apps", lambda s: [])
        self.patch(services, "profiles", lambda s: [])
        self.assertEqual(web.action(siboot, {"action": "apps"}, None), {"ok": True})
        self.assertEqual(self.drive(siboot, lambda s: not siboot.busy()), ["offer", "airplane_on"])
        self.assertEqual(siboot.snapshot()["apps"], [])

    def test_siboot_refresh_without_the_page(self):
        siboot = app_mod.App()
        siboot.headless = True
        self.assertEqual(self.task(siboot, lambda a: a.device_for_tool()), [])
        self.assertEqual(siboot.snapshot()["task"]["error"], app_mod.session_mod.route_message(app_mod.session_mod.MOBILE_DATA))

    def test_pairing_needs_wifi(self):
        siboot = app_mod.App()
        self.assertTrue(siboot.spawn_task("pairing", "Pairing", lambda a: a.pair_again()))
        self.assertEqual(self.drive(siboot, lambda s: not siboot.busy()), [])
        self.assertEqual(siboot.snapshot()["task"]["error"], app_mod.PAIRING_NEEDS_WIFI)

    def test_a_dial_refused_as_mobile_data_came_back_asks_again(self):
        siboot = app_mod.App()
        turned = {"n": 0}

        def poll_then_off():
            # The first time Airplane Mode is on, mobile data is back before the dial.
            turned["n"] += 1
            return "mobile" if turned["n"] == 1 else "airplane"

        dial = app_mod.session_mod.Session

        def flaky(rec, where):
            if self.net["now"] == "airplane" and poll_then_off() == "mobile":
                self.net["now"] = "mobile"
            return dial(rec, where)

        self.patch(app_mod.session_mod, "Session", flaky)
        self.assertEqual(self.task(siboot, lambda a: a.device_for_tool() and "read"),
                         ["offer", "airplane_on", "airplane_on"])
        self.assertEqual(self.dials, ["mobile", "airplane"])
        self.assertEqual(siboot.snapshot()["task"]["result"], "read")

    def test_jit_asks_rsd_again_through_the_kept_tunnel(self):
        siboot = app_mod.App()
        self.task(siboot, lambda a: a.device_for_tool() and "read")
        s = siboot.session
        self.assertIs(siboot.services_again(s), s)
        self.assertEqual(self.dials, ["airplane"], "no new tunnel")
        # Not in Mobile Data Mode: a new session, as before.
        siboot.mobile.on = False
        self.net["now"] = "wifi"
        self.assertIsNot(siboot.services_again(s), s)
        self.assertEqual(self.dials, ["airplane", "wifi"])

    def test_a_served_apps_own_tunnel_asks_for_airplane_mode_again(self):
        # siboot X's: jit.enable opens a second tunnel for an app it serves (the
        # debugserver connection stays with the app); in Mobile Data Mode that
        # one is dialled through Airplane Mode too.
        siboot = app_mod.App()
        self.task(siboot, lambda a: a.device_for_tool() and "read")
        self.net["now"] = "mobile"
        own = self.task(siboot, lambda a: a._dial(app_mod.flow.load_record()) and "own")
        self.assertIn("airplane_on", own)
        self.assertEqual(self.dials, ["airplane", "airplane"])
        self.assertEqual(siboot.snapshot()["task"]["result"], "own")


class JitCommands(unittest.TestCase):
    """`siboot openjit APP` and `siboot openjit lc APP` (siboot X's, for
    Shortcuts)."""

    def run_main(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main.main(list(argv))
        return code, out.getvalue()

    def setUp(self):
        # No siboot running, and no pairing: the task fails, and says so in one line.
        self.kept = {}
        for name in ("running", "pairing.plist"):
            try:
                with open(state.path(name), "rb") as f:
                    self.kept[name] = f.read()
                os.remove(state.path(name))
            except OSError:
                pass

    def tearDown(self):
        for name, data in self.kept.items():
            with open(state.path(name), "wb") as f:
                f.write(data)

    def test_usage_fits_the_terminal_and_names_the_commands(self):
        self.assertTrue(all(len(l) <= main.COLUMNS for l in main.USAGE.splitlines()), main.USAGE)
        for cmd in ("siboot refresh", "siboot openjit APP", "siboot openjit lc APP"):
            self.assertIn(cmd, main.USAGE)
        self.assertEqual(self.run_main(["openjit"])[0], 2)
        self.assertEqual(self.run_main(["openjit", "a.b", "nonsense"])[0], 2)
        self.assertEqual(self.run_main(["openjit", "a.b", "universal", "more"])[0], 2)
        self.assertEqual(self.run_main(["openjit", "lc"])[0], 2)
        self.assertEqual(self.run_main(["openjit", "lc", "a.b", "nonsense"])[0], 2)
        self.assertEqual(self.run_main(["openjit", "lc", "a.b", "universal", "more"])[0], 2)

    def test_openjit_finds_the_app_by_either_id(self):
        install.save([install.Installed(bundle_id="com.example.emu.ABCDE12345", original_id="com.example.emu",
                                        name="Emu")])
        try:
            self.assertEqual(app_mod.jit_target("COM.EXAMPLE.EMU"), ("com.example.emu.ABCDE12345", "Emu"))
            self.assertEqual(app_mod.jit_target("com.example.emu.abcde12345"), ("com.example.emu.ABCDE12345", "Emu"))
            self.assertEqual(app_mod.jit_target("com.other.app"), ("com.other.app", "com.other.app"))
            code, out = self.run_main(["openjit", "com.example.emu", "legacy"])
            self.assertEqual(code, 1)
            self.assertTrue([l for l in out.splitlines() if l.strip()][-1].startswith("Can't open Emu with JIT: "),
                            out)
        finally:
            install.save([])

    def test_openjit_lc_names_the_app_as_livecontainer_was_read(self):
        from siboot import lcapps
        lcapps.save("com.kdt.livecontainer", [{"folder": "Emu.app", "bundle_id": "com.example.emu", "name": "Emu",
                                               "version": "1.0", "jit": True}])
        try:
            self.assertEqual(lcapps.name_of("COM.EXAMPLE.EMU"), "Emu")
            self.assertEqual(lcapps.name_of("com.other.app "), "com.other.app")
            code, out = self.run_main(["openjit", "lc", "com.example.emu"])
            self.assertEqual(code, 1)
            self.assertTrue([l for l in out.splitlines() if l.strip()][-1].startswith("Can't open Emu with JIT: "),
                            out)
        finally:
            os.remove(state.path(lcapps.SAVED))

    def test_openjit_asks_the_running_siboot(self):
        asked = []
        reply = {"api/action": {"ok": True}, "api/state": {"task": {"running": False, "result": "Emu runs with JIT."}}}
        fake = main.Running(1, "k" * 32)
        fake.ask = lambda path, body=None, timeout=4: asked.append((path, body)) or reply[path]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main.open_jit_lc("com.example.emu", "geode", fake), 0)
        self.assertEqual(out.getvalue(), "Emu runs with JIT.\n")
        self.assertEqual(asked[0], ("api/action", {"action": "jit", "lc": True, "bundle_id": "com.example.emu",
                                                   "name": "com.example.emu", "script": "geode"}))


def lc_app(info, lc=None):
    files = {"Info.plist": plistlib.dumps(info)}
    if lc is not None:
        files["LCAppInfo.plist"] = plistlib.dumps(lc, fmt=plistlib.FMT_BINARY)
    return files


def lc_container(apps):
    """LiveContainer's container: its apps' folders under Documents/Applications."""
    files = {}
    for folder, parts in apps.items():
        for name, data in parts.items():
            files["/Documents/Applications/%s/%s" % (folder, name)] = data
    return files


class InLiveContainer(unittest.TestCase):
    """Tools › JIT › In LiveContainer and `siboot openjit lc` (siboot X's):
    LiveContainer's apps as it lists them, and JIT as its own JIT launch
    gives it (LiveContainer with `-selected` and the app's folder)."""

    def files(self):
        return lc_container({
            "Emu.app": lc_app({"CFBundleIdentifier": "com.example.emu", "CFBundleDisplayName": "Emu",
                               "CFBundleShortVersionString": "2.1"}, {"isJITNeeded": True}),
            "Renamed.app": lc_app({"CFBundleIdentifier": "com.example.game.lc1234", "CFBundleName": "Game",
                                   "CFBundleVersion": "7"},
                                  {"doUseLCBundleId": True, "LCOrignalBundleIdentifier": "com.example.game",
                                   "LCDataUUID": "AAAA"}),
            "Hidden.app": lc_app({"CFBundleIdentifier": "com.example.hidden"}, {"isHidden": True}),
            "Locked.app": lc_app({"CFBundleIdentifier": "com.example.locked"}, {"isLocked": True}),
            "NoId.app": lc_app({"CFBundleName": "No id"}),
            "Broken.app": {"Info.plist": b"not a plist"},
            "notes.txt": {"x": b""},
        })

    def setUp(self):
        self.saved = []

    def patch(self, owner, name, value):
        self.saved.append((owner, name, getattr(owner, name)))
        setattr(owner, name, value)

    def tearDown(self):
        for owner, name, value in reversed(self.saved):
            setattr(owner, name, value)
        state.save_settings({"jit_scripts": {}})

    def test_the_apps_as_livecontainer_lists_them(self):
        from siboot import lcapps
        apps = lcapps.read(Afc(self.files()))
        self.assertEqual([(a["name"], a["bundle_id"], a["folder"], a["version"], a["jit"]) for a in apps],
                         [("Emu", "com.example.emu", "Emu.app", "2.1", True),
                          ("Game", "com.example.game", "Renamed.app", "7", False)])
        self.assertEqual(lcapps.read(Afc({})), [], "no Applications folder: no apps")

    def test_found_by_its_identifier_in_any_case_hidden_and_locked_left_out(self):
        from siboot import lcapps
        afc = Afc(self.files())
        self.assertEqual(lcapps.find(afc, " COM.EXAMPLE.GAME ")["folder"], "Renamed.app")
        moved = [{"folder": "Old.app", "bundle_id": "com.example.emu", "name": "Emu"}]
        self.assertEqual(lcapps.find(afc, "com.example.emu", moved)["folder"], "Emu.app", "a folder gone: read anew")
        hinted = [{"folder": "Emu.app", "bundle_id": "com.example.emu", "name": "Emu"}]
        self.assertEqual(lcapps.find(afc, "com.example.emu", hinted)["name"], "Emu")
        for gone in ("com.example.hidden", "com.example.locked", "com.example.none"):
            self.assertIsNone(lcapps.find(afc, gone), gone)

    def test_an_app_never_run_gets_its_data_container(self):
        from siboot import lcapps
        files = self.files()
        afc = Afc(files)
        self.assertTrue(lcapps.give_container(afc, "Emu.app", "com.example.emu"))
        lc = plistlib.loads(files["/Documents/Applications/Emu.app/LCAppInfo.plist"])
        name = lc["LCDataUUID"]
        self.assertEqual(lc["LCContainers"], [{"folderName": name, "name": name}])
        self.assertTrue(lc["isJITNeeded"], "the rest kept")
        info = plistlib.loads(files["/Documents/Data/Application/%s/LCContainerInfo.plist" % name])
        self.assertEqual((info["appIdentifier"], info["name"]), ("com.example.emu", name))
        self.assertTrue(0 <= info["keychainGroupId"] < lcapps.KEYCHAIN_GROUPS)
        self.assertFalse(lcapps.give_container(afc, "Emu.app", "com.example.emu"), "once")
        self.assertFalse(lcapps.give_container(afc, "Renamed.app", "com.example.game"), "it has one")
        files["/Documents/Applications/Two.app/LCAppInfo.plist"] = plistlib.dumps(
            {"LCContainers": [{"folderName": "BBBB", "name": "Work"}, {"folderName": "CCCC", "name": "Home"}]})
        self.assertTrue(lcapps.give_container(afc, "Two.app", "com.example.two"))
        two = plistlib.loads(files["/Documents/Applications/Two.app/LCAppInfo.plist"])
        self.assertEqual((two["LCDataUUID"], len(two["LCContainers"])), ("BBBB", 2), "its first as the default")

    def test_kept_between_runs(self):
        from siboot import lcapps
        self.assertIsNone(lcapps.saved())
        lcapps.save("com.kdt.livecontainer", [{"folder": "Emu.app", "bundle_id": "com.example.emu", "name": "Emu"},
                                              {"folder": 3, "bundle_id": "x"}])
        try:
            d = lcapps.saved()
            self.assertEqual((d["lc"], [a["bundle_id"] for a in d["apps"]]), ("com.kdt.livecontainer",
                                                                              ["com.example.emu"]))
        finally:
            os.remove(state.path(lcapps.SAVED))

    def test_jit_starts_livecontainer_with_the_app_selected(self):
        files = self.files()
        calls = {}
        a = app_mod.App()
        a.facts = {"ProductType": "iPhone16,2", "OSVersion": "27.0"}
        self.patch(app_mod.App, "jit_device", lambda self: "session")
        self.patch(app_mod.App, "lc_id", lambda self, s: "com.kdt.livecontainer")
        self.patch(services, "app_container", lambda s, bid, docs: calls.setdefault("vended", (bid, docs)) and Afc(files))
        self.patch(app_mod.flow, "load_record", lambda: None)
        self.patch(jit, "enable", lambda s, own, bid, name, progress, script, arguments=():
                   calls.update(enable=(s, bid, name, script, list(arguments))) or "started")
        self.assertEqual(a.enable_jit_lc("COM.EXAMPLE.EMU"), "started")
        self.assertEqual(calls["vended"], ("com.kdt.livecontainer", False))
        self.assertEqual(calls["enable"], ("session", "com.kdt.livecontainer", "Emu", jit.UNIVERSAL_JS,
                                           ["-selected", "Emu.app"]))
        self.assertIn("LCDataUUID", plistlib.loads(files["/Documents/Applications/Emu.app/LCAppInfo.plist"]))
        state.save_settings({"jit_scripts": {"lc:com.example.game": "legacy"}})
        a.enable_jit_lc("com.example.game")
        self.assertEqual(calls["enable"][2:], ("Game", jit.LEGACY_JS, ["-selected", "Renamed.app"]))
        a.enable_jit_lc("com.example.game", "geode")
        self.assertEqual(calls["enable"][3], jit.GEODE_JS, "the command's choice first")
        with self.assertRaises(app_mod.Failure) as e:
            a.enable_jit_lc("com.example.hidden")
        self.assertIn("hides or locks", str(e.exception))

    def test_the_page_asks_for_either_and_keeps_the_pick(self):
        siboot = app_mod.App()
        asked = []
        self.patch(app_mod.App, "enable_jit_lc", lambda self, bid, script: asked.append(("lc", bid, script)) or "lc")
        self.patch(app_mod.App, "enable_jit", lambda self, bid, name, script: asked.append(("app", bid, script)) or "a")
        self.patch(app_mod.App, "load_lc_apps", lambda self: asked.append(("read",)) or "")
        for r in ({"action": "jit", "lc": True, "bundle_id": "com.example.emu", "name": "Emu"},
                  {"action": "jit", "bundle_id": "com.example.app", "name": "App", "script": "legacy"},
                  {"action": "lc_apps"}):
            self.assertEqual(web.action(siboot, r, None), {"ok": True})
            deadline = time.monotonic() + 5
            while siboot.busy() and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertEqual(asked, [("lc", "com.example.emu", None), ("app", "com.example.app", "legacy"), ("read",)])
        self.assertIsNone(siboot.snapshot()["lc_apps"])
        # Tools › JIT's pick: kept in settings.json, known keys of the right type only.
        self.assertEqual(web.action(siboot, {"action": "settings", "settings": {
            "jit_scripts": {"com.example.app": "geode", "x": 3}, "nonsense": 1}}, None), {"ok": True})
        self.assertEqual(siboot.snapshot()["settings"],
                         {"jit_scripts": {"com.example.app": "geode"}, "theme": "mist", "keepalive": True})

    def test_the_launch_carries_the_arguments(self):
        sent = {}
        apps = jit.AppService.__new__(jit.AppService)
        apps.invoke = lambda feature, body, what: sent.update(body=body) or {"processToken": {"processIdentifier": 7}}
        self.assertEqual(apps.launch("com.kdt.livecontainer", True, ["-selected", "Emu.app"]), 7)
        self.assertEqual(sent["body"]["options"]["arguments"], ["-selected", "Emu.app"])
        apps.launch("com.example.app", False)
        self.assertEqual(sent["body"]["options"]["arguments"], [])


class Keepalive(unittest.TestCase):
    """后台保活: switch on (default) and a task running, hiding the page holds
    a-Shell (awake.hold) for ten minutes; coming back, the task ending, the
    switch going off, or the ten minutes running out stops it."""

    def test_holds_only_while_hidden_busy_and_switched_on(self):
        from siboot import awake
        holds = []
        real_hold, real_secs = awake.hold, app_mod.KEEPALIVE_SECS
        awake.hold = lambda: holds.append(False) or (lambda: holds.__setitem__(-1, True))
        state.save_settings({"keepalive": True})
        siboot = app_mod.App()
        at = [1000.0]
        def hidden():
            at[0] += 1000
            siboot.page_hidden(at[0])
        def visible():
            at[0] += 1000
            siboot.page_visible(at[0])
        try:
            hidden()
            self.assertEqual(holds, [], "no task: no hold")
            visible()
            siboot.busy_lock.acquire()
            hidden()
            self.assertEqual(holds, [False], "task running, hidden: held")
            visible()
            self.assertEqual(holds, [True], "back in front: stopped")
            state.save_settings({"keepalive": False})
            hidden()
            self.assertEqual(len(holds), 1, "switch off: no hold")
            visible()
            state.save_settings({"keepalive": True})
            hidden()
            self.assertEqual(holds, [True, False])
            state.save_settings({"keepalive": False})
            siboot.keepalive_sync()
            self.assertEqual(holds, [True, True], "switch off stops a hold")
            visible()
            state.save_settings({"keepalive": True})
            app_mod.KEEPALIVE_SECS = 0.2
            hidden()
            deadline = time.monotonic() + 5
            while not holds[-1] and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(holds[-1], "the minutes ran out: stopped")
            visible()
            app_mod.KEEPALIVE_SECS = real_secs
            hidden()
            self.assertFalse(holds[-1])
            siboot.busy_lock.release()
            deadline = time.monotonic() + 5
            while not holds[-1] and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(holds[-1], "task ended: stopped")
            visible()
        finally:
            awake.hold, app_mod.KEEPALIVE_SECS = real_hold, real_secs
            state.save_settings({"keepalive": True})
            if siboot.busy():
                siboot.busy_lock.release()


class JitFromTheAppsCode(unittest.TestCase):
    """BariStore 1.3.3 and siboot X: the JIT requests in an app's code (brk
    #0xf00d, brk #0x69) choose Auto's script when StikDebug's lists don't
    name the app; siboot reads them once, at the app's first JIT."""

    def setUp(self):
        self.saved = []

    def patch(self, owner, name, value):
        self.saved.append((owner, name, getattr(owner, name)))
        setattr(owner, name, value)

    def tearDown(self):
        for owner, name, value in reversed(self.saved):
            setattr(owner, name, value)
        install.save([])

    def ipa(self, words):
        exe = bytearray(macho(0x8000))
        for at, word in words:
            exe[at:at + 4] = word
        path = os.path.join(scratch("jit-code"), "emu.ipa")
        make_ipa(path, [("Payload/Emu.app/Info.plist", info("com.x.emu", "Emu"), 0o644),
                        ("Payload/Emu.app/Emu", bytes(exe), 0o755)])
        return path

    def test_read_from_the_ipa(self):
        from siboot.sign import codesign
        universal, legacy = (w for w, _ in codesign.JIT_REQUESTS)
        self.assertEqual(bundle.jit_requests(self.ipa([])), set())
        self.assertEqual(bundle.jit_requests(self.ipa([(0x2001, legacy)])), set(), "not an instruction")
        self.assertEqual(bundle.jit_requests(self.ipa([(0x2000, legacy)])), {"legacy"})
        self.assertEqual(bundle.jit_requests(self.ipa([(0x2000, legacy), (0x7ffc, universal)])),
                         {"legacy", "universal"})
        self.assertEqual(bundle.jit_requests(self.ipa([(0x8004, legacy)])), set(), "past __TEXT")

    def test_kept_with_the_app_and_read_once(self):
        e = install.Installed(bundle_id="com.x.emu.T", name="Emu", jit_requests=["legacy", 3], jit_read=True)
        again = install.Installed(**json.loads(json.dumps(e.json())))
        self.assertEqual((again.jit_requests, again.jit_read), (["legacy"], True))
        self.assertEqual((install.Installed().jit_requests, install.Installed().jit_read), ([], False))
        from siboot.sign import codesign
        install.save([install.Installed(bundle_id="com.x.emu.T", name="Emu",
                                        ipa=self.ipa([(0x2000, codesign.JIT_REQUESTS[1][0])]))])
        chosen = []
        a = app_mod.App()
        a.facts = {"ProductType": "iPhone16,2", "OSVersion": "27.0"}
        self.patch(app_mod.App, "jit_device", lambda self: "session")
        self.patch(app_mod.flow, "load_record", lambda: None)
        self.patch(jit, "enable", lambda s, own, bid, name, progress, script, arguments=(): chosen.append(script))
        a.enable_jit("com.x.emu.T", "Emu")
        self.assertEqual(chosen, [jit.LEGACY_JS])
        kept = install.installed()[0]
        self.assertEqual((kept.jit_requests, kept.jit_read), (["legacy"], True))
        self.assertEqual(app_mod.jit_requests_of("com.x.emu.T"), ["legacy"])
        self.patch(bundle, "jit_requests", lambda path: self.fail("read again"))
        a.enable_jit("com.x.emu.T", "Emu")
        a.enable_jit("com.x.emu.T", "Emu", "macios")
        self.assertEqual(chosen, [jit.LEGACY_JS, jit.LEGACY_JS, jit.MACIOS_JS])
        # Without TXM, attach and let go whatever was asked.
        a.facts = {"ProductType": "iPhone12,1", "OSVersion": "18.5"}
        a.enable_jit("com.x.emu.T", "Emu", "macios")
        self.assertEqual(chosen[-1], jit.DETACH)


if __name__ == "__main__":
    unittest.main()

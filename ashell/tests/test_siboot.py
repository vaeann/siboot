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
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest
import unittest.mock
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402
from helpers import identity, macho, make_ipa, scratch  # noqa: E402
from siboot import app as app_mod, catalog, handoff, http as http_mod, install, main, mobiledata, sources, state, web  # noqa: E402
from siboot.apple import anisette, gsa, portal  # noqa: E402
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
        self.assertEqual(r("com.kdt.livecontainer", False), catalog.LIVECONTAINER_ONLY)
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

    def __init__(self, cert, refuse_memory=False, refuse_app_id=False):
        self.cert, self.refuse_memory, self.refuse_app_id = cert, refuse_memory, refuse_app_id
        self.calls = []
        self.listed = []

    def certificates(self, team):
        """listAllDevelopmentCerts' dictionaries."""
        self.calls.append(("certificates", team))
        return self.listed

    def add_app_id(self, team, identifier, name):
        self.calls.append(("add_app_id", identifier))
        if self.refuse_app_id:
            raise portal.PortalError("maximum number of App IDs", 9120)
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

    def sign(self, files, build=None, refuse_memory=False, team_free=True, app_ids=(), reuse="", refuse_app_id=False):
        src = os.path.join(scratch("in"), "in.ipa")
        make_ipa(src, files)
        fake = FakePortal(self.cert, refuse_memory, refuse_app_id)
        team = portal.Team("TEAM123456", "Test", "", team_free)
        ctx = install.Context(fake, team, "00008140-TEST", "Test iPhone", lambda *a: None, lambda t: None,
                              lambda t, p: None)
        sh = install.Shared(self.cert, list(app_ids))
        self.record = record()
        prepared = install.sign(ctx, sh, src, build, self.record, reuse=reuse)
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
        # What Apple said is left stands over counting the list (Ann's
        # quota record): seven listed but one left, ten listed but two
        # left (expired ones hold no place).
        self.assertEqual(install.app_id_cost(install.Shared(self.cert, full[:7], left=1),
                                             "com.example.a", team), (1, 1, 1900000000))
        self.assertEqual(install.app_id_cost(install.Shared(self.cert, full, left=2),
                                             "com.example.a", team), (1, 2, 1900000000))

    def test_reusing_an_uninstalled_app_id(self):
        # Ann: the ten are used, Gnoix holds a place but isn't installed,
        # so another app signs under Gnoix's identifier exactly -- no new
        # App ID, no team added twice, extensions under it too.
        full = [portal.AppId(str(n), "com.x%d.TEAM123456" % n, "X%d" % n, {}, 1900000000 + n)
                for n in range(9)]
        full.append(portal.AppId("9", "cn.oily.gnoix.TEAM123456", "Gnoix", {}, 1900000100))
        prepared, fake, out = self.sign(
            [("Payload/A.app/Info.plist", info("com.example.a", "A"), 0o644),
             ("Payload/A.app/A", macho(0x8000), 0o755),
             ("Payload/A.app/PlugIns/W.appex/Info.plist", info("com.example.a.Widget", "W"), 0o644),
             ("Payload/A.app/PlugIns/W.appex/W", macho(0x8000), 0o755)],
            app_ids=full, reuse="cn.oily.gnoix.TEAM123456")
        self.assertEqual((prepared.bundle_id, prepared.original_id, prepared.reused),
                         ("cn.oily.gnoix.TEAM123456", "com.example.a", True))
        self.assertFalse(any(c[0] == "add_app_id" for c in fake.calls))
        self.assertEqual(plistlib.loads(out["Payload/A.app/Info.plist"])["CFBundleIdentifier"],
                         "cn.oily.gnoix.TEAM123456")
        self.assertEqual(plistlib.loads(out["Payload/A.app/PlugIns/W.appex/Info.plist"])["CFBundleIdentifier"],
                         "cn.oily.gnoix.TEAM123456.Widget")
        # Which App IDs may be reused: not installed, not wildcard, not
        # expired; an installed one is recognised with or without team.
        ids = [portal.AppId("1", "cn.oily.gnoix.TEAM123456", "Gnoix", {}, 2000),
               portal.AppId("2", "com.installed", "Installed", {}, 2000),
               portal.AppId("3", "com.here.TEAM123456", "Here", {}, 2000),
               portal.AppId("4", "com.wild.*", "Wild", {}, 2000),
               portal.AppId("5", "com.old.TEAM123456", "Old", {}, 500),
               portal.AppId("6", "FrizzleM.NightFlix.TEAM123456", "Nightflix", {}, 1500)]
        got = install.reusable_app_ids(ids, ["com.installed.TEAM123456", "com.here.TEAM123456"], at=1000)
        self.assertEqual([a.name for a in got], ["Nightflix", "Gnoix"])
        # Apple itself refusing a new one is the same full ten, with the
        # next freeing date, so the reuse popup can offer the list.
        with self.assertRaises(install.OutOfAppIds) as e:
            self.sign([("Payload/A.app/Info.plist", info("com.example.a", "A"), 0o644),
                       ("Payload/A.app/A", macho(0x8000), 0o755)],
                      app_ids=full[:3], refuse_app_id=True)
        self.assertEqual(e.exception.frees, 1900000000)
        # The record keeps the reused mark, so a refresh signs under the
        # same identifier again instead of taking a new place.
        entry = install.Installed(bundle_id="cn.oily.gnoix.TEAM123456", reused=True)
        self.assertTrue(install.Installed(**entry.json()).reused)


    def test_registering_an_app_id_spends_the_quota_there_and_then(self):
        # Ann: the quota Install shows is kept in step by the signing
        # itself -- a new App ID takes one off the record the moment
        # Apple registers it (whatever fails after), reusing or
        # covering one takes none, and Apple refusing for fullness
        # puts the record at none left.
        team = portal.Team("TEAM123456", "Test", "", True)
        spent, noted = [], []
        main = type("Main", (), {"name": "A"})()

        def context(fake):
            return install.Context(fake, team, "00008140-TEST", "Test iPhone", lambda *a: None,
                                   lambda t: None, lambda t, p: None,
                                   quota_note=lambda left, ids: noted.append(left),
                                   quota_spend=lambda app_id: spent.append(app_id.identifier))

        fake = FakePortal(self.cert)
        sh = install.Shared(self.cert, [], left=8)
        install.apple_profile(context(fake), sh, main, "com.example.a.TEAM123456", None, None)
        self.assertEqual((spent, sh.left), (["com.example.a.TEAM123456"], 7))
        # The same identifier again (a refresh, a cover install, a
        # reuse): no new App ID, nothing spent.
        install.apple_profile(context(fake), sh, main, "com.example.a.TEAM123456", None, None)
        self.assertEqual((len(spent), sh.left), (1, 7))
        # None left by Apple's word is full, however short the list is.
        with self.assertRaises(install.OutOfAppIds):
            install.apple_profile(context(fake), install.Shared(self.cert, [], left=0),
                                  main, "com.example.b.TEAM123456", None, None)
        self.assertEqual([c for c in fake.calls if c[0] == "add_app_id"],
                         [("add_app_id", "com.example.a.TEAM123456")])
        # Apple itself refusing: the record is put at none left.
        refusing = FakePortal(self.cert, refuse_app_id=True)
        with self.assertRaises(install.OutOfAppIds):
            install.apple_profile(context(refusing), install.Shared(self.cert, [], left=2),
                                  main, "com.example.b.TEAM123456", None, None)
        self.assertEqual(noted, [0])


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
        self.assertEqual(len(handoff.sidestore_anisette(prefs)), 5)
        self.assertEqual(prefs["menuAnisetteURL"], handoff.SIDESTORE_SERVER)
        self.assertEqual(handoff.sidestore_anisette(prefs), [], "a second pass changes nothing")
        self.assertTrue(handoff.keeps_client_info("<MacBookPro16,1> <Mac OS X;10.15.7;19H2>"))
        self.assertFalse(handoff.keeps_client_info("<MacBookPro13,3> <Mac OS X;10.12.6;16G29>"))

    def test_sidestore_signs_in_with_the_serial_number_its_identity_was_made_with(self):
        key = "customAnisetteSerialNumber"

        def after(saved=None, opened=False, made_with=None, asks=False):
            """What SideStore has saved after a hand-over. `made_with`: that of
            siboot's identity, None with no sign-in to hand over; `asks`: a
            build that isn't given it (`PROMPTING_IMPORTER`)."""
            prefs = dict({key: saved} if saved is not None else {}, **({"firstLaunch": True} if opened else {}))
            bid, given = "com.SideStore.SideStore.S", None
            self.containers.clear()
            files = self.containers.setdefault((bid, False), {})
            files["/Library/Preferences/%s.plist" % bid] = plistlib.dumps(prefs)
            if made_with is not None:
                given = sign_in()
                given.anisette_serial = made_with
            signed = handoff.Signed({})
            signed.executable_contains = lambda needle: asks
            handoff.hand_over(None, catalog.SIDESTORE, bid, record(), signed, given)
            self.assertEqual("/Documents/Account.sideconf" in files, given is not None and not asks)
            return plistlib.loads(files["/Library/Preferences/%s.plist" % bid]).get(key)

        for opened in (False, True):
            self.assertEqual(after(opened=opened, made_with="MADE"), "MADE")
            self.assertIsNone(after(opened=opened, made_with=""), "one from 2.6.0 or older has none")
        # With no identity from siboot a new SideStore makes its own; one opened before may be signed in already.
        for made_with, asks in ((None, False), ("MADE", True), ("", True)):
            self.assertRegex(after(made_with=made_with, asks=asks), r"^C02[0-9]{9}$")
            self.assertRegex(after(saved="", made_with=made_with, asks=asks), r"^C02[0-9]{9}$")
            self.assertIsNone(after(opened=True, made_with=made_with, asks=asks))
        # One saved in SideStore stays.
        for made_with in (None, "", "MADE"):
            self.assertEqual(after(saved="THEIRS", made_with=made_with), "THEIRS")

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

    def test_update_plist_keeps_a_string_holding_binary(self):
        # A preferences value can be a string holding binary, which an XML
        # plist can't carry: the rewrite is binary, and no change, no rewrite.
        files = {"/prefs.plist": plistlib.dumps({"blob": "a\x01b", "keep": 1}, fmt=plistlib.FMT_BINARY)}
        handoff.update_plist(Afc(files), "/prefs.plist", lambda d: d.__setitem__("keep", 2))
        self.assertTrue(files["/prefs.plist"].startswith(b"bplist00"))
        self.assertEqual(plistlib.loads(files["/prefs.plist"]), {"blob": "a\x01b", "keep": 2})
        before = files["/prefs.plist"]
        handoff.update_plist(Afc(files), "/prefs.plist", lambda d: None)
        self.assertIs(files["/prefs.plist"], before, "already as wanted: not rewritten")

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

    def test_an_error_popup_and_a_note_wait_their_turn(self):
        """Ann: progress in its button, errors a popup. The popup has
        its own slot: a note and a new task don't overwrite it, a
        second error queues behind it, and reading it clears neither
        the install's card nor the note behind it."""
        app = app_mod.App()
        app.i["run"]["error"] = "install stopped"
        self.assertTrue(app.spawn_task("portal", "Reading", lambda a: (_ for _ in ()).throw(
            app_mod.Failure("first"))))
        for _ in range(200):
            if not app.busy():
                break
            time.sleep(0.01)
        self.assertEqual(app.snapshot()["error_popup"], {"title": "Reading", "error": "first"})
        app.note("certs", "Use SideStore's certificate", result="done")
        self.assertTrue(app.spawn_task("portal", "Reading", lambda a: (_ for _ in ()).throw(
            app_mod.Failure("second"))))
        for _ in range(200):
            if not app.busy():
                break
            time.sleep(0.01)
        app.dismiss("error")
        self.assertEqual(app.snapshot()["error_popup"]["error"], "second")
        app.dismiss("error")
        snap = app.snapshot()
        self.assertIsNone(snap["error_popup"])
        self.assertEqual(snap["task"]["result"], "done")       # the note, not dropped
        self.assertEqual(snap["run"]["error"], "install stopped")
        app.dismiss("task")
        self.assertEqual(app.snapshot()["run"]["error"], "install stopped")
        # An unread note isn't overwritten by a new task either: it
        # waits, and is said when the task ends.
        app.note("location", "Route", result="arrived")
        self.assertTrue(app.spawn_task("portal", "Reading", lambda a: "read"))
        for _ in range(200):
            if not app.busy():
                break
            time.sleep(0.01)
        self.assertEqual(app.snapshot()["task"]["result"], "read")
        app.dismiss()                       # the default: the task alone
        self.assertEqual(app.snapshot()["task"]["result"], "arrived")
        self.assertEqual(app.snapshot()["run"]["error"], "install stopped")

    def test_cancelling_a_refresh_is_silent(self):
        app = app_mod.App()
        started = threading.Event()
        def job(a):
            started.set()
            for _ in range(500):
                a.check_cancel()
                time.sleep(0.01)
        self.assertTrue(app.spawn_task("portal", "Reading", job))
        self.assertTrue(started.wait(2))
        app.cancel_task()
        self.assertIsNone(app.snapshot()["task"])
        for _ in range(200):
            if not app.busy():
                break
            time.sleep(0.01)
        self.assertIsNone(app.snapshot()["task"])
        self.assertIsNone(app.snapshot()["error_popup"])

    def test_progress_and_errors_stay_where_they_were_started(self):
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertNotIn("taskBox('signing')", page)     # no signing task any more
        self.assertIn("ui.side.picker, ui.side.net, ui.keptOpen, S.downloads", page)
        self.assertIn("...(tool.id === 'certs' ? [S.signing, ui.pair, S.settings] : [])", page)
        self.assertIn("!ui.iphoneOpen && taskBox('settings')", page)
        self.assertIn("S.error_popup", page)
        self.assertIn("act('cancel_task')", page)
        self.assertIn("t.title === 'Reading the developer portal'", page)   # only reading hides in the button
        self.assertIn("'task running stuck'", page)                          # a change stays in reach
        self.assertIn("!S.error_popup && h('p', {class: 'error'}, error)", page)
        self.assertIn("!r.running && r.error && !stopped && !ui.runPopup", page)

    def test_the_account_card_swaps_its_middle_whole(self):
        """Ann: signed out, three features (personal signing, device
        pairing, sideloading) in a card as tall as signed in; the
        three rows arrive together once the team is read, never the
        email first with the rest fading in under it."""
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        order = [page.index("feature('%s'" % kind) for kind in ("signing", "pair", "sideload")]
        self.assertEqual(order, sorted(order))
        self.assertIn(".acct-body { height: 146px; }", page)
        self.assertIn("else if (progress) shown = ui.acctShown;", page)
        self.assertIn("'data-k': 'acct-' + shown.email", page)
        # One pane at a time, in flow: the cross-fading absolute panes
        # left the three rows overlapping when the leaving pane's
        # animation was cancelled and it was never removed (Ann).
        self.assertIn(".acct-pane { height: 100%; }", page)
        self.assertNotIn("classList.contains('acct-pane')", page)
        # The first feature's class must not be 'sign': the road page's
        # limit-sign circle (.sign) squeezed that row into a 44px
        # red-ringed disc and centred its text over the next row --
        # the overlap in Ann's screenshots, not the pane swap.
        self.assertIn(".acct-feature.signing {", page)
        self.assertNotIn("feature('sign',", page)
        self.assertNotIn(".acct-feature.sign {", page)
        # Ann: the three rows centred as one block; the first icon is
        # an iOS-style signature, not a person.
        self.assertIn("grid-template-columns: minmax(0, max-content)", page)
        self.assertIn("M3.2 19.4h17.6", page)
        self.assertNotIn("M14 10.7a3.4 3.4", page)

    def test_the_page_sets_text_never_markup(self):
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        for risky in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(risky, page)
        for name in web.ART:
            with open(os.path.join(helpers.ROOT, "siboot", "assets", name + ".png"), "rb") as f:
                self.assertTrue(f.read(4) == b"\x89PNG", name)
            self.assertIn(name, page, "%s is unused" % name)

    def test_settings_has_a_floating_collapse_all_button(self):
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn('id="collapse-all"', page)
        self.assertIn("ui.route === 'settings' && ui.portal === null && !ui.about", page)
        self.assertIn("settingsUnfolded() && window.scrollY > 160", page)
        self.assertIn("ui.iphoneOpen = ui.lookOpen = ui.aniOpen = ui.cmdOpen = ui.dlOpen = ui.notifyOpen = false", page)
        self.assertIn("ui.log = null", page)
        self.assertIn("window.scrollTo({top: 0", page)
        self.assertIn("bottom: calc(var(--tabbar) + env(safe-area-inset-bottom) + 18px)", page)
        # Ann picked the frosted round button with the two chevrons facing
        # each other (down over up), over the solid theme-color disc.
        self.assertIn("background: rgb(var(--raised-c) / .78); color: var(--accent);", page)
        self.assertIn("backdrop-filter: saturate(180%) blur(20px)", page)
        self.assertIn('d="M6 4l6 5.5 6-5.5M6 20l6-5.5 6 5.5"', page)
        # The disc stays 52px; the chevrons sit smaller inside it.
        self.assertIn("#collapse-all .icon { width: 19px; height: 19px;", page)

    def test_source_update_badge_is_a_circle_and_on_the_tools_tab(self):
        # Ann: the Sources tile badge was an ellipse; make it a true
        # circle, and put the same badge on the bottom Tools button.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn(".count { position: absolute; top: 12px; right: 12px; width: 24px; height: 24px; padding: 0; border-radius: 50%;", page)
        # The badge is a span inside the tile: the tile-title span rule
        # must not override its 13px/line-height 1, or the number sits
        # oversized and off-centre in the circle (Ann spotted it).
        self.assertIn(".grid > .tool-tile span:not(.count) {", page)
        self.assertIn(".grid > .tool-tile span:not(.count) { font-size: clamp(13px, 3.8dvh, 17px); }", page)
        self.assertNotIn(".grid > .tool-tile span {", page)
        self.assertIn(".tool-tile .count { top: 4px; right: 4px; width: 20px; height: 20px; }", page)
        self.assertIn("#tabbar button .count { top: 1px; right: auto; left: calc(50% + 5px); width: 18px; height: 18px; font-size: 11px; }", page)
        # Ann: the number sat off centre in both circles. Grid centring
        # centres the line box, not the digit ink; trim to cap height,
        # and no letter-spacing trailing the digit to shift it sideways.
        self.assertIn("text-box: trim-both cap alphabetic;", page)
        self.assertNotIn("letter-spacing: -.5px", page)
        self.assertIn("b.getAttribute('data-tab') === 'tools'", page)
        # The tab bar draws before the first state arrives: reading
        # S.updates with S null stopped the page, tab bar alone.
        self.assertIn("const updates = S && S.updates ? S.updates.length : 0;", page)
        self.assertIn("badge.textContent = updates;", page)

    def test_start_polls_before_it_renders_and_takes_the_first_state(self):
        # Ann: the blank page recovered on its own; checking the start
        # found two more of the same kind. The first render ran bare
        # before poll(), so a throw there stopped the polling, the
        # connection check and the timers with it. And the start's own
        # check made the poll drop the first state as possibly older
        # than a tap, so the page waited a round on the spinner.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        start = page[page.rindex("readHash();"):]
        self.assertLess(start.index("poll();"), start.index("try { render(); }"))
        self.assertLess(start.index("setInterval"), start.index("try { render(); }"))
        self.assertIn("try { render(); } catch (e) { reportPageError(e); }", start)
        self.assertIn("if (!S || (calm && since === actions)) {", page)

    def test_back_from_a_stop_the_page_is_back_in_about_a_second(self):
        # Ann: coming back from the background felt slow. The log put
        # the rebuild at a fixed 2.0 s, nearly all of it waiting: the
        # watch looked 4x a second, closing the listener waited up to
        # 0.5 s for its next wake, and a dead page was given 1.5 s
        # before being loaded again because a live one only retried
        # after 1.5 s. Now the watch looks 10x a second, the listener
        # wakes every 0.05 s, the page retries its first three
        # failures in 0.3 s, and the wait is 0.8 s -- a live page is
        # back inside it and isn't loaded again over it.
        self.assertEqual((web.Web.tick, web.Web.back), (0.1, 0.8))
        with open(os.path.join(helpers.ROOT, "siboot", "web.py"), encoding="utf-8") as f:
            server = f.read()
        self.assertIn('kwargs={"poll_interval": 0.05}', server)
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("const soon = lost && lost <= 3 && !document.hidden ? 300 : null;", page)
        self.assertIn("soon !== null ? soon : pipWanted ? 600", page)

    def test_source_apps_add_to_install_and_packages_say_their_source(self):
        # Ann: a source app adds to Install from its page or by long
        # press, as its repository; install packages say Repository or
        # Direct link, and 正式版/Nightly sit side by side.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("sourceHold(a, () => go('tools/sources/'", page)
        self.assertIn("'data-k': 'add-to-install'", page)
        self.assertIn("on ? 'On Install' : 'Add to Install'", page)
        # Ann, flat grouped option B: the description and Add to
        # Install are one group split by a hairline, not two tall
        # cards; the row is one fixed height in every state (the
        # no-repository reason is a note inside it), the plus sits
        # in a pale disc, and the repository is a pill that
        # ellipsises instead of squeezing the title.
        self.assertIn("class: 'card source-about'", page)
        self.assertIn(".card.source-about { padding: 0; gap: 0; overflow: hidden; }", page)
        self.assertIn(".source-about .desc + .row.add-install { border-top: 1px solid var(--hairline); }", page)
        self.assertIn(".row.add-install { height: 60px; min-height: 60px;", page)
        self.assertIn("class: 'add-disc'", page)
        self.assertIn("class: 'repo-pill'", page)
        self.assertIn(".repo-pill { flex: 0 1 auto; min-width: 0; max-width: 44%;", page)
        self.assertIn("class: 'add-note'", page)
        self.assertNotIn("style: 'max-width:42%'", page)
        self.assertIn("b.kind === 'repo' ? 'Repository' : 'Direct link'", page)
        # Ann: the folded picker row shows no Repository/Direct link
        # badge and no update arrow behind the name (option B) -- an
        # orange dot on the up/down icon's top-right corner says any
        # app in the list has an update. The list rows keep the
        # circle-arrow-up mark behind each name.
        self.assertNotIn("sourceBadge(now)", page)
        self.assertNotIn("updateTag(now)", page)
        self.assertIn("h('span', {class: 'pickname'}, h('span', {class: 'ellipsis'}, buildName(now)))", page)
        self.assertIn("builds.some(x => x.update)", page)
        self.assertIn("class: 'update-dot', role: 'img', 'aria-label': 'Update'", page)
        self.assertIn(".update-dot { position: absolute; top: -3px; right: -3px;", page)
        self.assertIn("class: 'update-mark', role: 'img', 'aria-label': 'Update'", page)
        self.assertIn("icon('circleUp')", page)
        self.assertNotIn("icon('up'), 'Update'", page)
        self.assertNotIn("icon('refresh'), 'Update'", page)
        # Ann: no update mark on the package-management rows; the
        # Install picker above is where updates show.
        packages = page[page.index("function packagesBody()"):page.index("function segment(")]
        self.assertNotIn("updateTag", packages)
        self.assertNotIn("updateBadge", packages)
        # Ann: built-ins delete and edit like one's own; one list
        # with a divider, hidden greyed below it, no restore button
        # -- dragging across the divider shows a package again.
        # Every row opens its form with its source filled in, and
        # the minus asks Delete for all.
        self.assertIn("S.hidden_builds", page)
        self.assertIn("class: 'pkg-divider'", packages)
        self.assertIn("h('span', {}, 'Hidden')", packages)
        self.assertIn("hiddenRows.map(row)", packages)
        self.assertIn(".row.pkg.pkg-hidden { color: var(--muted); }", page)
        self.assertNotIn("package_restore", page)
        self.assertNotIn("'Restore'", packages)
        self.assertNotIn("if (!b.builtin)", packages)
        self.assertIn("const source = b => b.kind === 'repo' ? b.repo : b.url;", packages)
        self.assertIn("onclick: () => localPopup({title: mix('Delete %@?', raw(b.name))", packages)
        self.assertIn("'aria-label': tr('Delete') + ' ' + b.name", packages)
        # Ann: in the open list the Update badge follows the name
        # and Repository/Direct link sit at the right edge -- no
        # tick column taking room; the picked row is highlighted
        # instead. The Edit row's icon centres in the app-icon
        # column. One geometry written on both the folded row and
        # the list rows -- subgrid left the list shifted on the
        # phone.
        self.assertIn(".field.picker, .menu button { display: grid; "
                      "grid-template-columns: 28px minmax(0, 1fr) auto;", page)
        self.assertIn("column-gap: 12px; padding: 10px 14px; }", page)
        self.assertNotIn("grid-template-columns: subgrid", page)
        self.assertIn("h('span', {class: 'pickname'}, h('span', {class: 'ellipsis'}, buildName(x)), updateTag(x))", page)
        self.assertIn("h('span', {class: 'source-slot'}, sourceBadge(x))", page)
        self.assertNotIn("tick-slot", page)
        self.assertNotIn("icon('check', 'tick')", page)
        self.assertIn("class: x.key === now.key ? 'on' : null", page)
        # Ann: the highlight's bottom line looked thicker than the
        # one above it -- the tint ran under the row's own
        # translucent bottom hairline and darkened it, while the
        # line above sits over plain raised. The tint stops at the
        # padding box, here and on the version-choice rows.
        self.assertIn(".menu button.on { background: rgb(var(--tint) / .12); "
                      "background-clip: padding-box; }", page)
        self.assertIn(".menu button.on:active { background: rgb(var(--tint) / .18); "
                      "background-clip: padding-box; }", page)
        self.assertIn(".row.choice.on { background: rgb(var(--tint) / .09); "
                      "background-clip: padding-box; }", page)
        self.assertIn(".menu button.edit-row > .icon { justify-self: center; }", page)
        # Ann: the two App ID popups are one popup in two states, in
        # one dress. A place left, Install takes a new one and the
        # uninstalled ones fold under her A row (icon in a round,
        # title and small line, count pill, chevron), starting
        # folded; none left, the same list starts open, no Report a
        # problem and no Try again, Close alone at the foot. One
        # shared fold draws both, its Reuse install a pill at each
        # row's right -- not the full-width primary -- and the fold
        # grows by its grid row so nothing under it jumps.
        self.assertIn("q.kind === 'app_id'", page)
        self.assertNotIn("reuse_app_id", page)
        self.assertIn("function reuseFold(q)", page)
        self.assertEqual(page.count("reuseFold(q)"), 3)   # its making, and both states
        self.assertIn("ui.reuseOpen && ui.reuseOpen.id === q.id ? ui.reuseOpen.open : !!q.full", page)
        self.assertIn("sig = JSON.stringify([S.question, ui.backupFor, ui.reuseOpen]);", page)
        self.assertIn("h('span', {class: 'reuse-toggle-icon', 'aria-hidden': 'true'}, icon('refresh'))", page)
        self.assertIn("h('span', {class: 'badge reuse-count'}, mix('%@ in all', raw(String(list.length))))", page)
        self.assertIn(".reuse-body { display: grid; grid-template-rows: 0fr;", page)
        self.assertIn(".reuse-fold.open .reuse-body { grid-template-rows: 1fr;", page)
        self.assertIn(".reuse-toggle[aria-expanded=\"true\"] .chev { transform: rotate(-90deg); }", page)
        self.assertIn("secondary('Reuse install', () => answer(q.id, a.identifier), "
                      "{small: true, cls: 'pill reuse-btn'})", page)
        self.assertIn(".btn.small.pill.reuse-btn { flex: none; width: auto;", page)
        self.assertIn("cls: 'reuse left'", page)
        self.assertIn("actions: closing('Cancel', cancel)});", page)
        self.assertIn("actions: closing('Close', cancel)});\n  }\n  if (q.kind === 'pairing_refused')", page)
        self.assertNotIn("reuse-head", page)
        # Ann: on the package-management page the Add button under
        # the list is centred, plus and label together; the
        # left-aligned row read as off-centre.
        self.assertIn(".btn.pkg-add { min-height: 48px; color: var(--accent);", page)
        self.assertNotIn(".btn.pkg-add { justify-content: flex-start;", page)
        self.assertNotIn(".btn.pkg-add .icon", page)
        # Ann: the divider is the rows' own border line with
        # "Hidden" sitting on it -- no capsule, no row of its own,
        # the line breaking around the word. A little height only
        # at either end of the list, and the drag pins the height
        # it started with so slots do not shift mid-drag.
        self.assertIn(".pkg-divider { position: relative; height: 0;", page)
        self.assertIn("transform: translate(-50%, -50%);", page)
        self.assertNotIn(".pkg-divider span { flex: none; padding: 2px 10px; border-radius: 999px;", page)
        self.assertNotIn(".pkg-divider::before", page)
        self.assertIn(".pkg-divider:first-child { height: 16px;", page)
        self.assertIn(".pkg-divider:last-child { height: 16px; }", page)
        self.assertIn("divider.style.height = heights.get(divider) + 'px';", packages)
        self.assertIn("divider.style.height = '';", packages)
        # Ann: 正式版/Nightly side by side, not rows one under the
        # other. Stable goes through the language table (正式版 in
        # Chinese); Nightly stays raw English.
        self.assertNotIn("channelRow", page)
        self.assertIn("channelPicker(b, S.choice.channel, ch => choose(b.key, ch), S.run.running)", page)
        self.assertIn("const channelLabel = c => c === 'stable' ? channelName(c) : raw(channelName(c));", page)
        self.assertIn("[ch, channelLabel(ch)]", page)
        self.assertIn("const label = channelLabel(S.choice.channel);", page)
        self.assertIn("picked.channels.includes('stable') ? 'stable' : picked.channels[0]", page)
        # Ann: the version-choice head's update mark is the picked
        # channel's alone -- a Nightly update does not mark 正式版.
        self.assertIn("(b.update_channels || []).includes(channel)", page)
        self.assertIn("updateTag(b, S.choice.channel)", page)

    def test_check_device_row_changes_state_in_place(self):
        # Ann: checking showed a second "Checking device connection"
        # row over the fading "Check device connection", then "Check
        # complete" over "Checking", then a blank row. The morph key
        # changed with the label, so each state was inserted as a new
        # row while the old one folded away. One stable key, one row.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("'data-k': 'check-device'", page)
        self.assertNotIn("'data-k': ui.checking", page)
        # The direct-with-backup note under the status rows is gone
        # (Ann), not rendered as an empty line.
        self.assertNotIn("until it is set up, Loopback software is still used", page)
        self.assertIn("d.direct ? (d.backup ? null", page)
        self.assertIn("deviceNote && meta(deviceNote)", page)
        # Ann: when the check lands the three refreshed rows must not
        # deepen in colour -- no checked tint on them, ever.
        self.assertNotIn(".row.status-check.checked", page)
        self.assertNotIn("ui.checkDone ? ' checked'", page)

    def test_an_unfolded_entry_title_keeps_the_folded_margins(self):
        # Ann: unfolding a Settings entry moved its title down -- the
        # folded card pads 8 at the top and 16 at the sides (margin -4),
        # the unfolded one fell back to the card's 20 all round. The
        # unfolded title now keeps the folded margins, so it stays put;
        # only the foot under the content keeps 20, and a folded entry
        # still ends 8 under its row. The log card, the same shape,
        # follows the same rule. (The Version choice and Customize
        # folds already pad the same folded and unfolded.)
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn(".card:has(> .entry-head),\n"
                      ".card:has(> .log-head) { padding: 8px 16px 20px; margin-block: -4px; }", page)
        self.assertIn('.card:has(> .entry-head[aria-expanded="false"]) { padding-bottom: 8px; }', page)
        self.assertNotIn('.card:has(> .entry-head[aria-expanded="false"]),\n'
                         '.card:has(> .log-head[aria-expanded="false"]) { padding: 8px 16px;', page)

    def test_unused_profiles_fold_away_by_default(self):
        # Ann: the unused profiles list runs long (every extension and
        # older copy), so it folds like a Settings group -- the head
        # carries the count and chevron, and the note and rows only
        # show once unfolded.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("unusedOpen: false", page)
        self.assertIn("entryHead('file', 'Unused profiles', String(S.unused.length), ui.unusedOpen,", page)
        self.assertIn("ui.unusedOpen && meta('Made for App IDs", page)
        self.assertIn("ui.unusedOpen && h('div', {class: 'rows'}, S.unused.map(unused))", page)
        self.assertNotIn("sectionTitle('file', 'Unused profiles')", page)

    def test_sideloaded_apps_fold_away_by_default(self):
        # Ann: the sideloaded apps list folds like Unused profiles --
        # the head "All sideloaded apps on this iPhone" carries the
        # count and chevron, rows only show once unfolded.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("appsOpen: false", page)
        self.assertIn("entryHead('apps', 'All sideloaded apps on this iPhone', String(apps.length), ui.appsOpen,", page)
        self.assertIn("ui.appsOpen && (apps.length ? h('div', {class: 'rows'}, apps.map(row))", page)
        # Both folds must be in the tools body signature, or toggling
        # them re-renders to the same signature and nothing moves.
        self.assertIn("ui.search, ui.appsOpen, ui.unusedOpen,", page)

    def test_sideloaded_apps_count_down_past_sixty_days(self):
        # Ann: a TestFlight app's subtitle counts down like siboot V's
        # own ("67 days 5 hours ... · TestFlight"), never "Until <date>", even
        # past 60 days; unused profiles keep the date.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("expiry(a.expires, 'countdown')", page)
        self.assertIn("mode !== 'countdown' && days > 60", page)
        self.assertIn("expiry(p.expires, 'date')", page)

    def test_the_connection_state_row_opens_its_explanation(self):
        # Ann: three of the four status rows are tappable whole, each
        # with the same muted chevron -- Paired jumps to Tools ›
        # Pairing, Connection opens what the state means (one
        # explanation per state, closed with Got it; the ? is gone),
        # Backup connection opens Loopback's steps and its button
        # below is gone. Developer Mode isn't tappable but keeps the
        # empty chevron column, so the values share one right edge.
        # The folded entry keeps just the short state.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("pairedRow(d),", page)
        self.assertIn("onclick: () => go('tools/pairing')", page)
        self.assertIn("reachRow(d),", page)
        # Ann: the iPhone entry's state is pinned right and never jumps
        # while loading -- no spinner slot, no ellipsis cap; a change
        # crossfades in place (fade-value plus its fading ghost).
        self.assertIn("entryHead('phone', 'iPhone',", page)
        self.assertIn("'iphone-head')", page)
        self.assertIn(".entry-head.iphone-head .entry-value { flex: none; max-width: none; overflow: visible;", page)
        self.assertIn("class: 'fade-value ' + reachStatus(d)[1]", page)
        self.assertIn(".iphone-head .fade-ghost { position: absolute; right: 0;", page)
        self.assertNotIn("load-slot", page)
        self.assertNotIn("reach-help", page)
        self.assertIn("class: 'row status-check tappable'", page)
        self.assertIn("disabled: ui.checking, 'data-k': 'Connection'", page)
        self.assertIn("chevSlot(!ui.checking)", page)
        self.assertIn("chevSlot(onclick && !ui.checking)", page)
        self.assertIn("d.vpn == null || (d.direct && !d.vpn) ? 'muted'", page)
        self.assertNotIn("secondary(d.direct ? 'Backup connection' : 'Set up Loopback', loopbackLocal)", page)
        self.assertIn(".iphone-more .chev-slot { flex: none; width: 21px;", page)
        self.assertIn("color: var(--muted); }", page)
        # SF questionmark.circle proportions, redrawn: round outline,
        # centred hook into a short stem, solid dot.
        self.assertIn("help: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z"
                      "M9.4 9.3a2.6 2.5 0 1 1 2.6 2.5v1.9M12 16.6v.01'", page)
        self.assertIn("primary('Got it', closeLocal)", page)
        self.assertEqual(page.count("seconds idle"), 1)
        # Ann: every settings value sits at 15px, labels black at 17.
        self.assertIn(".settings-card .row .v, .settings-card .row > .meta { font-size: 15px; }", page)
        self.assertIn(".settings-card .row .k { color: var(--text); }", page)
        self.assertNotIn("reach-row", page)

    def test_the_log_actions_are_icon_only(self):
        # Ann: refresh/copy/delete in the log head lose the button frame,
        # icon only like the fold chevron beside them; tap area, the
        # spinning refresh and the delete confirm stay.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn(".log-actions .btn.small { width: 44px; min-height: 44px; padding: 0; border: 0; background: none;",
                      page)
        self.assertIn(".log-actions .btn.small.danger { color: var(--negative); }", page)
        self.assertIn("cls: ui.logLoading ? 'spinning' : ''", page)
        self.assertIn("localPopup({title: 'Delete the log?'", page)

    def test_settings_one_set_of_measures(self):
        # Ann: the settings page's 28 mismatches, style only -- one
        # card padding/gap, black 17 labels, 15 values, 13/1.45 notes,
        # 44 buttons, one chevron size, grey checking and grey
        # loopback-off while direct works.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn(".card.settings-card { padding: 16px; }", page)
        self.assertIn("for (const el of cards) el.classList.add('settings-card');", page)
        self.assertIn(".settings-card .row .v, .settings-card .row > .meta { font-size: 15px; }", page)
        self.assertIn(".meta { color: var(--secondary); font-size: 13px; line-height: 1.45; }", page)
        self.assertIn(".subhead { font-size: 15px; font-weight: 600; color: var(--text);", page)
        self.assertIn("h('span', {class: 'muted'}, 'Checking…')", page)
        self.assertIn("min-height: 44px; padding: 6px 4px", page)   # notify pills
        self.assertIn(".btn.notify-test { width: 100%; min-height: 44px;", page)
        self.assertIn("class: 'check-slot'", page)
        self.assertIn(".entry-head.nav .chev { color: var(--accent); }", page)
        self.assertNotIn("ui.dlOpen && !all.length && meta('No downloads yet.')", page)

    def test_my_apps_shows_each_apps_own_icon(self):
        # Ann: My apps shows the app's own icon, not the default download
        # one. The icon siboot read (customized, else from the kept IPA)
        # first, a built-in's art next, then its source's icon; a custom
        # app must not stop at ART's default before the source is tried.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("if (a.icon) return h('img', {class: 'appicon', src: a.icon", page)
        self.assertIn("if (a.build && a.build !== 'custom' && ART[a.build])", page)
        self.assertIn("return remoteIcon(c && c.icon);", page)

    def test_the_version_card_is_always_open(self):
        # Ann: the version group does not fold; its three buttons show
        # straight away, no chevron, and collapse-all leaves it alone.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("card(sectionTitle('power', raw('siboot V ' + S.version)", page)
        self.assertNotIn("aboutOpen", page)
        self.assertIn("secondary('Check for updates', () => act('update'), {disabled: busy()}),\n"
                      "        secondary('Desktop start', desktopStartPopup),", page)
        self.assertIn("secondary('Quit siboot V', quitPopup", page)

    def test_version_choice_shows_the_current_channel_version(self):
        # Ann, option C: folded, Version choice says only the current
        # channel and its version on the right -- the newest by default,
        # read while folded; unreadable shows nothing, and a version
        # picked by hand is shown as it is without reading.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("const label = channelLabel(S.choice.channel);", page)
        self.assertIn("said && h('span', {class: 'meta said version'}, said)", page)
        # Against the chevron, not centred by space-between (Ann's shot).
        self.assertIn(".section-toggle .said.version { margin-left: auto;", page)
        # Ann: the update mark's distance to the version name equals
        # its distance to the fold chevron (one 6px gap, no margin).
        self.assertIn(".section-toggle:has(> .said.version) { gap: 6px; }", page)
        self.assertIn("margin-left: auto; margin-right: 0;", page)
        self.assertIn("act('load_latest', null, true)", page)
        # Ann: no Latest row over a list -- the first row is the
        # newest, checked by default, and picking it holds no
        # version, so a newer one still takes its place.
        self.assertIn("picked ? picked.url === rel.url : i === 0", page)
        self.assertIn("() => i === 0 ? pick(null, null) : pick(i, rel)", page)
        self.assertNotIn("row('latest', 'Latest', '', !picked", page)
        app = self.app
        try:
            app.choose_build(catalog.SIDESTORE, catalog.STABLE)
            with unittest.mock.patch.object(
                    catalog, "latest",
                    return_value=catalog.Release("3.8.16", "https://example.test/x.ipa", "v3.8.16")) as latest:
                app.load_latest()
                for _ in range(100):
                    if app.snapshot()["latest"]:
                        break
                    time.sleep(0.01)
                self.assertEqual(app.snapshot()["latest"],
                                 {"key": "sidestore|stable", "version": "3.8.16"})
                app.load_latest()       # already read: not asked again
                self.assertEqual(latest.call_count, 1)
            app.choose_build(catalog.SIDESTORE, catalog.NIGHTLY)
            self.assertIsNone(app.snapshot()["latest"])
            with unittest.mock.patch.object(catalog, "latest",
                                            side_effect=catalog.CatalogError("no")):
                app.load_latest()
                for _ in range(100):
                    if app.snapshot()["latest"]:
                        break
                    time.sleep(0.01)
                self.assertEqual(app.snapshot()["latest"],
                                 {"key": "sidestore|nightly", "version": None})
            with app.lock:
                app.i["choice"]["version"] = catalog.Release("3.8.15", "https://example.test/y.ipa", "v3.8.15")
                app.i["latest"] = None
            with unittest.mock.patch.object(catalog, "latest") as latest:
                app.load_latest()
                latest.assert_not_called()
            # Ann: the Nightly row shows its version and date; a
            # nightly release naming no version has it read out of
            # the IPA a piece at a time.
            app.choose_build(catalog.LIVECONTAINER, catalog.STABLE)
            app.choose_build(catalog.LIVECONTAINER, catalog.NIGHTLY)
            nightly = catalog.Release("", "https://example.test/n.ipa", "nightly",
                                      date="2027-01-01")
            with unittest.mock.patch.object(catalog, "versions", return_value=[nightly]), \
                    unittest.mock.patch.object(app_mod.http, "RangeFile") as remote, \
                    unittest.mock.patch.object(app_mod.customize, "ipa_icon_and_version",
                                               return_value=(None, "3.8.16.460")):
                remote.return_value.__enter__.return_value = object()
                app.load_versions()
                for _ in range(100):
                    if app.snapshot()["versions"]:
                        break
                    time.sleep(0.01)
                self.assertEqual(app.snapshot()["versions"]["list"][0]["version"], "3.8.16.460")
                self.assertEqual(app.snapshot()["versions"]["list"][0]["date"], "2027-01-01")
        finally:
            app.choose_build(catalog.SIDEINSTALLER, catalog.STABLE)

    def test_anisette_servers_are_probed_on_unfolding(self):
        # Ann: unfolding Settings › Anisette server asks each server
        # whether it answers, in parallel, on its own row; unfolding
        # again within five minutes doesn't ask again, "Check again"
        # does, and generated-on-this-iPhone asks nothing.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("act('anisette_probe', null, true)", page)
        self.assertIn("Date.now() - ui.aniProbeAsked.at >= 300000", page)
        self.assertIn("act('anisette_probe', {force: true}, true)", page)
        self.assertIn("ms >= 1000 ? 'slow' : 'ok'", page)
        app = self.app
        answers = {anisette.SERVERS[0]: 320, anisette.SERVERS[1]: None}
        try:
            with unittest.mock.patch.object(anisette, "local_enabled", return_value=False), \
                    unittest.mock.patch.object(anisette, "chosen", return_value=None), \
                    unittest.mock.patch.object(anisette, "probe",
                                               side_effect=lambda u: answers.get(u, 900)) as probe:
                app.probe_anisette()
                for _ in range(200):
                    shown = app.snapshot()["anisette_probe"]
                    if shown and not shown["checking"]:
                        break
                    time.sleep(0.01)
                self.assertEqual(len(shown["results"]), len(anisette.SERVERS))
                self.assertEqual(shown["results"][anisette.SERVERS[0]], 320)
                self.assertIsNone(shown["results"][anisette.SERVERS[1]])
                app.probe_anisette()    # unfolded again: five minutes not up
                self.assertEqual(probe.call_count, len(anisette.SERVERS))
                app.probe_anisette(force=True)
                for _ in range(200):
                    if not app.snapshot()["anisette_probe"]["checking"]:
                        break
                    time.sleep(0.01)
                self.assertEqual(probe.call_count, 2 * len(anisette.SERVERS))
            with unittest.mock.patch.object(anisette, "local_enabled", return_value=True), \
                    unittest.mock.patch.object(anisette, "probe") as probe:
                app.probe_anisette(force=True)
                probe.assert_not_called()
        finally:
            with app.lock:
                app.i["anisette_probe"] = None

    def test_requirement_card_buttons_are_centred(self):
        # Ann: the requirement cards centre their buttons across the
        # whole card, not in the text column beside the icon (which
        # left them right of centre). With a direct pairing file the
        # no-network card is “Direct needs hotspot”: a primary button
        # running the Control Hotspot shortcut by hand (not opening
        # offers its download), “I understand” closing the card for
        # this state on the reminder card's own dismissal record, and
        # the automatic switch linked to Settings. A Loopback pairing
        # keeps Join Wi-Fi, with Set up direct connection and
        # “I understand” instead of Check again, and no hotspot controls.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("class: 'req note'", page)
        self.assertIn(".req.note { flex-direction: column; }", page)
        self.assertIn(".req.note .btns { align-self: stretch; justify-content: center; }", page)
        self.assertIn(".req.note .btns .btn { max-width: 100%; }", page)
        self.assertIn("secondary('Check again', () => act('check', {backup: true}, true)", page)
        # Ann: the hotspot tip's icon is the chain (link) the Loopback
        # popup uses; the two side-by-side rings read as ugly.
        self.assertNotIn("hotspot: 'M7 8h3a4", page)
        self.assertNotIn("icon: 'hotspot'", page)
        self.assertIn("note('link', 'warning', 'Direct needs hotspot'", page)
        self.assertIn("'Direct needs hotspot': ['link', 'warning']", page)
        self.assertIn("popup({icon: 'link', tone: 'warning', title: 'Turn off this reminder'", page)
        self.assertIn("Turn this off and the tip will no longer show. To bring it back, turn on", page)
        self.assertNotIn("Close this and the tip will never show again", page)
        self.assertIn("popup({icon: 'link', tone: 'warning', title: HOTSPOT_MISSING[0]", page)
        self.assertIn("q.stage === 'hotspot' ? 'link'", page)
        self.assertIn("primary('Turn on Personal Hotspot', turnOnHotspot, {small: true, icon: 'wifi', disabled: ui.hotspotTurning})", page)
        # Ann: the button cried missing while the hotspot was on -- it
        # trusted openurl's page-switched report. It now goes through
        # the backend, which waits for the bridge address as the
        # automatic path does; the shortcut URL lives there.
        self.assertIn("act('hotspot_on', null, true)", page)
        self.assertNotIn("act('open_url', {url: 'shortcuts://", page)
        # Ann: check for the bridge every half second (both paths
        # share _hotspot_shortcut). Automatically the total waits
        # stay 30 seconds opened, 5 not opened; the card's button
        # checks six times over three seconds, then the page says
        # the shortcut is missing.
        with open(os.path.join(helpers.ROOT, "siboot", "app.py"), encoding="utf-8") as f:
            app = f.read()
        self.assertIn("for _ in range(tries if tries is not None else 60 if opened else 10):", app)
        self.assertIn("ways = self._hotspot_shortcut(tries=6)", app)
        self.assertIn("time.sleep(0.5)", app)
        # No bridge in time says the shortcut is missing, how to add
        # it in three steps, and offers the download link; automatic
        # failure merges the same words into the waiting popup (the
        # bridge wait carries on), with the same Add button.
        self.assertIn("const HOTSPOT_MISSING = ['No “Control Hotspot” shortcut'", page)
        self.assertIn("primary('Add shortcut', () => { closeLocal(); openLink(HOTSPOT_SHORTCUT); })", page)
        self.assertIn("q.shortcut_missing", page)
        self.assertIn("primary('Add shortcut', () => openLink(HOTSPOT_SHORTCUT))", page)
        self.assertNotIn("Get the Control Hotspot shortcut", page)
        self.assertIn("knobSwitch('Turn Personal Hotspot on automatically', !!(S.settings || {}).auto_hotspot,", page)
        # Ann (A): the hotspot card's buttons share the row evenly at
        # 44 tall, a hairline above the automatic switch row; other
        # note cards keep their centred buttons.
        self.assertIn("'req note' + (extra ? ' hotspot-note' : '')", page)
        self.assertIn(".req.note.hotspot-note .btns { flex-wrap: nowrap; }", page)
        self.assertIn(".req.note.hotspot-note .btns .btn { flex: 1 1 0; min-width: 0; min-height: 44px;", page)
        self.assertIn("border-top: 1px solid var(--hairline); padding-top: 12px; }", page)
        # Ann: the old flow restored -- no countdown wait or its
        # setting, and no hotspot step in the install steps either;
        # the shortcut runs at once at Open the device link, or the
        # manual popup asks. No ? and no Cancel of its own anywhere.
        self.assertNotIn("hotspot_delay", page)
        self.assertNotIn("Wait before turning it on", page)
        self.assertNotIn("hotspotStep", page)
        self.assertNotIn("'Turning on Personal Hotspot'", page)
        self.assertNotIn("hotspot_steps", page)
        self.assertNotIn("step-help", page)
        self.assertNotIn("'Needed with no VPN'", page)
        self.assertNotIn("act('hotspot_cancel')", page)
        self.assertNotIn("step-cancel", page)
        # One shared step list draws this iPhone's install and theirs.
        self.assertIn("function installSteps(steps) {", page)
        self.assertEqual(page.count("installSteps(r.steps)"), 2)
        self.assertIn("(S.settings || {}).auto_hotspot, (S.settings || {}).hotspot_tip]), requirement)", page)
        # “I understand” on the hotspot card writes the same dismissal
        # the reminder card uses, the card stays away while it holds,
        # and the req slot rebuilds when it changes; Join Wi-Fi
        # writes the same record under its reminder title.
        self.assertIn("secondary('I understand', () => { ui.noteDismissed = 'Direct needs hotspot'; render(); }", page)
        self.assertIn("ui.importing, ui.noteDismissed, (S.settings || {}).auto_hotspot, (S.settings || {}).hotspot_tip]), requirement)", page)
        # Ann: with the automatic switch on, the hotspot card's top-right
        # × offers never-show behind a confirmation saying where to bring
        # it back; saved as the Turn on hotspot tip setting (default on, the
        # switch right below the automatic one in Settings › iPhone), so
        # the card stays gone across restarts and state changes, and the
        # reminder card honours it too. Off, no ×.
        self.assertIn("(S.settings || {}).auto_hotspot ? neverHotspotTip : null", page)
        self.assertIn("class: 'x req-close'", page)
        self.assertIn("primary('Never show again', () => { closeLocal(); saveSetting({hotspot_tip: false}); })", page)
        self.assertIn("if (hotspotTipOff() || ui.noteDismissed === 'Direct needs hotspot') return null;", page)
        self.assertIn("title === 'Direct needs hotspot' && hotspotTipOff() ? null : NOTE_LOOK[title]", page)
        self.assertIn("switchNoteRow('Turn on hotspot tip', null, 'hotspot_tip')", page)
        # Ann: Device IP is the switches box's last row, not a box of
        # its own below it.
        self.assertIn("d.backup && pageRow('Device IP', S.settings.device_ip || LOOPBACK_IP, deviceIp))),", page)
        self.assertNotIn("d.backup && h('div', {class: 'rows'},\n        pageRow('Device IP'", page)
        self.assertIn("(S.settings || {}).hotspot_tip]), statusNote)", page)
        self.assertIn("(S.settings || {}).hotspot_tip]), requirement)", page)
        with open(os.path.join(helpers.ROOT, "siboot", "state.py"), encoding="utf-8") as f:
            self.assertIn('"hotspot_tip": True', f.read())
        self.assertIn("note('wifi', 'warning', 'Join Wi-Fi',", page)
        self.assertIn("'On cellular only, siboot V cannot connect to this iPhone: there is no direct-connection record, '", page)
        self.assertNotIn("siboot V connects to this iPhone over Wi-Fi. Join a network, then try again.", page)
        self.assertNotIn("To connect without Loopback, set up a direct connection first.", page)
        self.assertIn("ui.noteDismissed = 'Loopback not connected'; render();", page)
        self.assertIn("if (ui.noteDismissed === 'Loopback not connected') return null;", page)

    def test_turn_on_loopback_offers_set_up_direct_connection(self):
        # Ann: no Lockdown record, the Turn on Loopback card's second
        # button is Set up direct connection (bolt), opening a popup
        # that says where a Lockdown pairing file comes from (iLoader
        # on a computer, no sign-in, export, import here) instead of
        # Check again. Join Wi-Fi offers the same direct setup;
        # Couldn't connect keeps Check again.
        # The popup's Import pairing file jumps to Tools › Pairing;
        # I understand just closes it.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        req = page.split("function requirement()")[1].split("function surface()")[0]
        self.assertIn("[secondary('Set up Loopback', loopbackLocal, {small: true, icon: 'link'}),\n"
                      "       secondary('Set up direct connection', directLocal, {small: true, icon: 'bolt'})]", req)
        self.assertIn("popup({icon: 'bolt', title: 'Set up direct connection'", page)
        for words in ("Direct connection without Loopback needs a pairing file with a Lockdown record.",
                      "On a computer, open iLoader and connect this iPhone.",
                      "No sign-in needed. Open Manage Pairing File.",
                      "Export the pairing file and save it to this iPhone.",
                      "Come back to siboot V and import it.",
                      "Once imported, join Wi-Fi or turn on Personal Hotspot to connect directly without Loopback."):
            self.assertIn(words, page)
        self.assertIn("actions: [primary('Import pairing file', () => { closeLocal(); go('tools/pairing'); }, {icon: 'file'}),\n"
                      "              closing('I understand', closeLocal)]})});", page)

    def test_the_seal_icon_is_lucides_round_badge_check(self):
        # Ann: the hand-drawn seal read as a sharp-cornered ellipse.
        # It is Lucide's badge-check now — a round, arc-scalloped
        # outline with its check — in the outline icon and in a
        # pairing record's filled badge alike, with the ISC notice
        # kept in THIRD_PARTY_NOTICES.md.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("const SEAL = 'M3.85 8.62a4 4 0 0 1 4.78-4.77", page)
        self.assertIn("seal: SEAL + 'M9 12l2 2 4-4'", page)
        self.assertIn("present && verdict !== 'refused' ? 'M9 12l2 2 4-4'", page)
        self.assertNotIn("M12 3l2.2 1.6", page)
        with open(os.path.join(helpers.ROOT, "THIRD_PARTY_NOTICES.md"), encoding="utf-8") as f:
            notices = f.read()
        self.assertIn("## Lucide", notices)
        self.assertIn("badge-check", notices)
        self.assertIn("ISC License", notices)

    def test_anisette_auto_is_called_auto_rotate(self):
        # Ann: the Anisette server choice is “Auto rotate” (自动轮换),
        # not plain “Auto” — that word stays for the language picker.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("entryHead('lock', 'Anisette server', S.settings.anisette_local ? 'Generated on this iPhone'", page)
        self.assertIn("switchNoteRow('Generate anisette on this iPhone'", page)
        self.assertIn("'Auto rotate tries each server in turn.'", page)
        self.assertIn("radio('Auto rotate', !S.anisette", page)
        self.assertIn("h('option', {value: ''}, 'Auto')", page)

    def test_the_log_entry_is_the_running_log(self):
        # Ann: the Settings log row reads 运行日志 with 查看运行记录
        # on the right while folded; unfolded, the refresh/copy/
        # delete icons take that side instead.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("h('span', {class: 'entry-title'}, 'Running log')", page)
        self.assertIn("h('span', {class: 'entry-value'}, 'View run history')", page)
        self.assertIn("'aria-label': 'Running log'", page)
        self.assertNotIn("h('span', {class: 'entry-title'}, 'Log')", page)

    def test_downloaded_ipas_say_how_many_files(self):
        # Ann: the Downloaded IPAs row's right side read as a bare
        # number and felt empty; it says “N 个文件” instead (one
        # file its own wording, like “1 app” / “%@ apps”).
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("all.length ? (all.length === 1 ? '1 file' : all.length + ' files')", page)
        self.assertNotIn("raw(String(all.length))", page)
        with open(os.path.join(helpers.ROOT, "siboot", "assets", "lang", "zh-Hans.json"),
                  encoding="utf-8") as f:
            zh = json.load(f)
        self.assertEqual(zh["1 file"], "1 个文件")
        self.assertEqual(zh["%@ files"], "%@ 个文件")

    def test_iphone_status_names_are_anns_short_ones(self):
        # Ann: the iPhone summary reads 开热点免回环 / 蜂窝回环 /
        # 配对文件非本机, not the longer old names.
        with open(os.path.join(helpers.ROOT, "siboot", "assets", "lang", "zh-Hans.json"),
                  encoding="utf-8") as f:
            zh = json.load(f)
        self.assertEqual(zh["Direct needs hotspot"], "开热点免回环")
        self.assertEqual(zh["Loopback needs Airplane Mode"], "蜂窝回环")
        self.assertEqual(zh["Pairing file is not for this iPhone"], "配对文件非本机")
        for old in ("免回环需开热点", "回环需飞行模式", "配对文件不是这台的"):
            self.assertNotIn(old, zh.values())

    def test_pairing_guides_name_pair_with_siboot_v(self):
        # Ann: Settings lists “Pair with siboot V” (Side by Side:
        # “Pair with siboot V (Side by Side)”), so every guide —
        # Picture in Picture included — says that, never the old
        # name without the V. The record rows read short (Ann):
        # 免回环可用 / 免回环不可用 / 回环可用 / 记录待验证 / 不是本机记录
        # (Ann: a standalone 直连 label is unclear; 免回环直连 stays
        # in explanatory sentences, and the button is 设置免回环),
        # labels keep 记录, badge stays on the same line.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("L('Tap Pair with siboot V', 34)", page)
        self.assertIn("Tap “Pair with siboot V (Side by Side)”", page)
        self.assertIn("If “Pair with siboot V (Side by Side)” isn’t there", page)
        self.assertNotIn("Pair with siboot (Side by Side)", page)
        self.assertNotIn("Pair with siboot again", page)
        self.assertNotIn("Pair with siboot at", page)
        self.assertIn("'Direct connection available', 'Direct connection not supported',", page)
        self.assertIn("'Record still to verify', directLocal)", page)
        self.assertIn("'Loopback available', 'No VPN connection',", page)
        # Ann: RemotePairing pending says 需开回环验证 (turn on
        # Loopback to verify); Lockdown pending stays 记录待验证.
        self.assertIn("'Turn on Loopback to verify', () => loopbackLocal(true),", page)
        # Ann: Loopback's popup reads by entry -- a connection card
        # just turning it on (打开回环, no record, no direct pitch),
        # the RemotePairing record row explaining the record first
        # (本机回环, with Import pairing file). The old iOS-only and
        # have-a-computer texts are gone.
        self.assertIn("title: record ? 'Backup connection' : 'Turn on Loopback'", page)
        self.assertIn("record && importPairingButton({})", page)
        self.assertIn("'Turn on Loopback to connect to this iPhone. Loopback is turned on", page)
        self.assertNotIn("iOS only lets siboot V connect", page)
        self.assertNotIn("Have a computer? With a pairing file made there", page)
        self.assertNotIn("WHY_LOOPBACK", page)
        # Ann: with Lockdown verified, RemotePairing pending is no
        # orange warning -- grey badge.
        self.assertIn("verdictOf(d, 'lockdown') === 'verified')];", page)
        self.assertIn(".record-mark.quiet { color: var(--muted); }", page)
        self.assertIn('"Not this iPhone\'s record"', page)
        # Ann: each record row carries the blue question mark after
        # its name and the whole row opens that record's setup popup
        # (Lockdown direct, RemotePairing Loopback), pressed like
        # Settings' tappable rows; no chevron, badge unchanged.
        self.assertIn("h('span', {class: 'k'}, name, icon('help', 'record-help'))", page)
        self.assertIn(".row.record-row .k { display: inline-flex; align-items: center; gap: 4px; flex: none; white-space: nowrap; }", page)
        self.assertIn(".row.record-row:active { background: var(--control); }", page)
        self.assertIn(".row.record-row .record-help { width: 17px; height: 17px; color: #0a84ff; }", page)
        self.assertIn(".row.record-row .record-mark { flex: none; margin-left: 0; }", page)
        self.assertNotIn("No direct connection", page)
        with open(os.path.join(helpers.ROOT, "siboot", "assets", "lang", "zh-Hans.json"),
                  encoding="utf-8") as f:
            zh = f.read()
        self.assertIn('"Direct connection available": "免回环可用"', zh)
        self.assertIn('"Direct connection not supported": "免回环不可用"', zh)
        self.assertIn('"Set up direct connection": "设置免回环"', zh)
        self.assertNotIn("设置直连", zh)
        self.assertNotIn("直连可用", zh)
        self.assertIn('"Loopback available": "回环可用"', zh)
        self.assertIn('"Record still to verify": "记录待验证"', zh)
        self.assertIn('"Turn on Loopback to verify": "需开回环验证"', zh)
        self.assertIn('打开回环就能连接这台 iPhone。回环在免费的 WireGuard App 里打开，'
                      '只在这台 iPhone 上运行，只传输 siboot V 的连接，不会经过你的上网流量。', zh)
        self.assertIn('回环在免费的 WireGuard App 里打开，只在这台 iPhone 上运行，'
                      '只传输 siboot V 的连接，不会经过你的上网流量。', zh)
        self.assertIn("\"Not this iPhone's record\": \"不是本机记录\"", zh)
        self.assertIn('"Lockdown record": "Lockdown 记录"', zh)
        self.assertIn('"RemotePairing record": "RemotePairing 记录"', zh)
        self.assertNotIn("不能免回环直连", zh)
        self.assertNotIn("Pair with siboot”", zh)
        self.assertNotIn("Pair with siboot (Side by Side)", zh)

    def test_pairing_guides_include_the_passcode_step(self):
        # Ann, on her iPhone: after tapping “Pair with siboot V” in
        # Settings, iOS asks for the iPhone passcode before the
        # pairing code. The Picture in Picture waiting face and the
        # wrong-code retries (this iPhone and Side by Side) skipped
        # that step; the first-time steps already had it.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        # Picture in Picture: waiting face and wrong-code face both
        # say the passcode comes after the tap.
        self.assertIn("L('Tap Pair with siboot V', 34), L('Then enter your iPhone passcode', 28", page)
        self.assertIn("L('Tap Pair with siboot V again for a new one.', 26, pipText(), 500),\n"
                      "              L('Then enter your iPhone passcode', 26", page)
        # Pairing popup, wrong code: tap again, passcode, new code.
        self.assertIn("'In Settings, tap Pair with siboot V again.', 'Enter your iPhone passcode.'", page)
        # Side by Side, wrong code: same step on their iPhone.
        self.assertIn("again and enter their passcode: siboot V shows a new code.", page)
        # First-time steps already had the passcode; not duplicated.
        self.assertIn("'Enter your passcode, then the code shown here.'", page)
        self.assertIn("'Enter their iPhone’s passcode if it asks for it.'", page)
        with open(os.path.join(helpers.ROOT, "siboot", "assets", "lang", "zh-Hans.json"),
                  encoding="utf-8") as f:
            zh = json.load(f)
        self.assertEqual(zh["Then enter your iPhone passcode"], "然后输入手机锁屏密码")
        self.assertEqual(zh["Enter your iPhone passcode."], "输入手机锁屏密码。")
        self.assertIn("输入对方的锁屏密码", zh["Tap “Pair with siboot V (Side by Side)” on their iPhone "
                                                 "again and enter their passcode: siboot V shows a new code."])

    def test_stopping_picture_in_picture_closes_it_not_restores_it(self):
        # Ann: the window closes the moment the pairing code is in,
        # while she is still in Settings; closing on return is only
        # a fallback. inline is the restore button: asked for behind
        # Settings with the stream still playing, it brought the
        # full-screen player back on return. Emptying and removing
        # alone only turned the window black and left it hanging.
        # So stopping pauses and empties first, then closes
        # (exitPictureInPicture, then inline with nothing left to
        # restore), wherever the user is; the return re-checks once.
        # No pile of return guards or repeated rechecks.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("function closePipWindow() {", page)
        self.assertIn("document.exitPictureInPicture().catch(() => {});", page)
        self.assertIn("pipVid.srcObject = null;", page)
        self.assertIn("pipVid.removeAttribute('src');", page)
        self.assertIn("pipVid.load();", page)
        self.assertIn("else if (pipClose) closePipWindow();", page)
        self.assertNotIn("pipVid.remove();", page)
        self.assertNotIn("function leavePip() {", page)
        self.assertNotIn("for (const delay of [400, 1000, 2000, 4000])", page)
        self.assertNotIn("window.addEventListener('focus', pipFollow);", page)
        self.assertNotIn("window.addEventListener('pageshow', pipFollow);", page)

    def test_picture_in_picture_close_sequence_in_node(self):
        # The real order, run in Node against the page's own Picture
        # in Picture code: stopped behind Settings the moment the
        # wait ends, the video is paused and emptied, then the
        # window is closed there and then (exitPictureInPicture,
        # then inline with nothing to restore); the return to the
        # front only re-checks once. Starting again rebuilds the
        # stream. The start's own flash goes back into Picture in
        # Picture, wait untouched.
        node = shutil.which("node")
        if not node:
            self.skipTest("no node")
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        chunk = page[page.index("function toPip() {"):page.index("/** Its button")]
        script = """
        let pipWanted = '', pipSince = 0, pipWentHidden = false, pipShown = false, pipSeen = false, pipClose = false;
        let S = {pairing: {code: '123456'}, question: null};
        const busy = () => false, render = () => {}, pipDraw = () => {};
        const setTimeout = () => 0, setInterval = () => 0;
        const listeners = {};
        const on = (kind, fn) => (listeners[kind] = listeners[kind] || []).push(fn);
        const fire = kind => (listeners[kind] || []).forEach(fn => fn());
        const pipWrap = {appendChild(el) { el.parentNode = pipWrap; }};
        let exits = 0;
        const document = {hidden: false, pictureInPictureElement: null,
                          exitPictureInPicture() { exits++; return Promise.resolve(); },
                          addEventListener: on, getElementById: () => pipWrap};
        const pipCv = {captureStream: () => ({stream: true})};
        const modes = [];
        const pipVid = {
          webkitPresentationMode: 'inline', paused: true, parentNode: pipWrap,
          srcObject: {stream: true},
          webkitSupportsPresentationMode: () => true,
          webkitSetPresentationMode(mode) { modes.push(mode); this.webkitPresentationMode = mode; },
          addEventListener: on,
          play() { this.paused = false; return Promise.resolve(); },
          pause() { this.paused = true; },
          removeAttribute() {}, load() { this.loaded = true; },
          remove() { this.parentNode = null; },
        };
        const assert = require('assert');
        """ + chunk + """
        // Behind Settings, pairing still waiting: kept alive.
        startPip('pair');
        assert.strictEqual(pipVid.webkitPresentationMode, 'picture-in-picture');
        document.hidden = true; fire('visibilitychange');
        pipFollow();
        assert.strictEqual(pipWanted, 'pair');
        // Pairing done behind Settings: the window closes there and
        // then — paused, emptied, exit asked, inline dismisses it.
        modes.length = 0; exits = 0;
        stopPip();
        assert.strictEqual(pipWanted, '');
        assert.strictEqual(exits, 1);
        assert.deepStrictEqual(modes, ['inline']);
        assert.strictEqual(pipVid.webkitPresentationMode, 'inline');
        assert.strictEqual(pipVid.paused, true);
        assert.strictEqual(pipVid.srcObject, null);
        // Back in front with the window already gone: no second close.
        document.hidden = false; modes.length = 0; exits = 0;
        fire('visibilitychange');
        assert.deepStrictEqual(modes, []);
        assert.strictEqual(exits, 0);
        // Fallback: stopped behind Settings but the window somehow
        // still up on return — dismissed then, once.
        startPip('pair');
        document.hidden = true; fire('visibilitychange');
        stopPip();
        pipVid.webkitPresentationMode = 'picture-in-picture';
        document.hidden = false; modes.length = 0;
        fire('visibilitychange');
        assert.deepStrictEqual(modes, ['inline']);
        assert.strictEqual(pipVid.webkitPresentationMode, 'inline');
        // Starting again rebuilds the stream in the wrap.

        startPip('pair');
        assert.strictEqual(pipVid.parentNode, pipWrap);
        assert.deepStrictEqual(pipVid.srcObject, {stream: true});
        assert.strictEqual(pipVid.webkitPresentationMode, 'picture-in-picture');
        // Back from Settings into full screen: emptied, then inline
        // dismisses the player; nothing left to restore.
        document.hidden = true; fire('visibilitychange');
        modes.length = 0;
        pipVid.webkitPresentationMode = 'fullscreen'; pipVid.paused = false;
        fire('webkitpresentationmodechanged');
        assert.strictEqual(pipWanted, '');
        assert.deepStrictEqual(modes, ['inline']);
        assert.strictEqual(pipVid.srcObject, null);
        assert.strictEqual(pipVid.paused, true);
        // Cancel tapped in front, window up: closed straight away.
        document.hidden = false;
        startPip('pair');
        modes.length = 0; exits = 0;
        stopPip();
        assert.strictEqual(exits, 1);
        assert.deepStrictEqual(modes, ['inline']);
        assert.strictEqual(pipVid.webkitPresentationMode, 'inline');
        // The start's own full-screen flash, a-Shell still in front:
        // back into Picture in Picture, wait untouched.
        startPip('pair');
        pipVid.webkitPresentationMode = 'fullscreen';
        fire('webkitpresentationmodechanged');
        assert.strictEqual(pipWanted, 'pair');
        assert.strictEqual(pipVid.webkitPresentationMode, 'picture-in-picture');
        assert.strictEqual(pipVid.parentNode, pipWrap);
        // Certificates done behind SideStore: closed there and then.
        startPip('certs');
        document.hidden = true; fire('visibilitychange');
        modes.length = 0; exits = 0;
        stopPip();
        assert.strictEqual(pipWanted, '');
        assert.strictEqual(exits, 1);
        assert.deepStrictEqual(modes, ['inline']);
        console.log('pip close ok');
        """
        done = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("pip close ok", done.stdout)

    def test_connection_notes_and_expiry_only_on_install(self):
        # Ann: a reminder card like the install page's requirement
        # cards. The six connection states that need something done
        # and apps expiring soon show on the Install page only —
        # Ann: the expiry card squeezed the Tools grid, so no other
        # page shows it (My apps' list already says it). One
        # at a time, gone when the state is good. “I understand”
        # closes it for that state only — another state shows again, a
        # restart shows it again, and there is no never-show. It stays
        # away where a requirement card already says the state.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        for title in ("Pair first", "Direct needs hotspot", "Loopback needs Airplane Mode",
                      "Loopback is off", "Loopback not connected", "Check pairing file"):
            self.assertIn("'%s': [" % title, page)
        self.assertNotIn("'Wi-Fi direct': [", page)
        self.assertNotIn("'Wi-Fi Loopback': [", page)
        self.assertIn("noteDismissed: null", page)
        self.assertIn("ui.noteDismissed = title; render();", page)
        self.assertIn("secondary('I understand'", page)
        self.assertIn("if (!S || S.run.running || ui.route === 'myapps') return null;", page)
        self.assertIn("if (ui.route !== 'install') return null;", page)
        self.assertNotIn("return expiryNote();\n  const look", page)
        self.assertIn("if (requirement()) return null;", page)
        # Ann: unpaired, pairing is the only prompt — requirement()
        # returns before its Join Wi-Fi / Turn on Loopback / Couldn't
        # connect cards (self-pairing leaves it to the “Pair first”
        # reminder), so a Loopback card can't cover the pairing one
        # when the backend state already reads loopback.
        self.assertIn("if (!d.paired) {\n", page)
        self.assertIn("if (S.self_pair) return null;", page)
        self.assertNotIn("if (!S.self_pair && !d.paired)", page)
        req = page.split("function requirement()")[1].split("function surface()")[0]
        self.assertLess(req.index("if (!d.paired)"), req.index("d.reach === 'network'"))
        self.assertLess(req.index("if (!d.paired)"), req.index("d.reach === 'loopback'"))
        # Jump buttons where the state can be fixed in siboot V; the
        # hotspot / Wi-Fi states have none (Airplane Mode's button
        # is picked in statusNote: hotspot or direct setup).
        self.assertIn("'Pair first': ['Go pair', () => go('tools/pairing')]", page)
        self.assertIn("'Loopback is off': ['Set up Loopback', () => loopbackLocal()]", page)
        self.assertIn("'Check pairing file': ['Go pair', () => go('tools/pairing')]", page)
        self.assertNotIn("'Direct needs hotspot': ['", page.split("const NOTE_JUMP")[1].split("};")[0])
        # The seventh card: apps expiring within two days (or expired)
        # in the local install records, behind a bad connection, with
        # “Refresh now” to My apps and the same dismissal timing.
        self.assertIn("a.expires && a.expires <= Date.now() / 1000 + 2 * 86400", page)
        self.assertIn("'Apps expiring soon'", page)
        self.assertIn("secondary('Refresh now', () => go('myapps')", page)
        self.assertIn("ui.expiryDismissed = soon; render();", page)
        self.assertIn("expiringApps(), ui.expiryDismissed", page)
        # Ann: every page's skeleton carries the note slot under its
        # header/title — filled on Install alone — except My apps, whose
        # skeleton has no note slot at all. Install keeps the
        # requirement card in the same place, right after it. The
        # slot is filled once, generically, wherever it exists.
        # Ann: the automatic update card shows on Install alone,
        # above the notes there; Settings carries no update slot,
        # only its Check for updates button at the bottom.
        self.assertIn("['top', 'header', 'update', 'note', 'req', 'app'", page)
        self.assertIn("['top', 'title', 'note', 'grid']", page)
        self.assertIn("['top', 'header', 'note', 'body', 'footer']", page)
        self.assertNotIn("['top', 'header', 'update', 'note', 'body', 'footer']", page)
        self.assertIn("else if (r === 'myapps') skeleton(['top', 'header', 'body'], dir);", page)
        self.assertIn("else skeleton(['top', 'header', 'note', 'body'], dir);", page)
        self.assertNotIn("'top', 'note'", page)
        self.assertIn("if (slots.note) fill('note', J([S.device.paired, S.device.reach", page)
        # Ann: My apps' automatic-refresh shortcut link is her current
        # one (non-Wi-Fi opens Personal Hotspot first); the Control
        # Hotspot shortcut link is a different one and stays.
        self.assertIn("https://www.icloud.com/shortcuts/47d65a28218c49b68eaa25b7608d1531", page)
        self.assertNotIn("c5b13623ff974713be8de1ac61e1d1bd", page)
        self.assertIn("https://www.icloud.com/shortcuts/cac6c05dab5d404c9f403784f61b96bb", page)

    def test_cellular_cards_offer_the_direct_way_out(self):
        # Ann: on cellular without a Lockdown record, both cards say
        # how to get direct — Airplane Mode (Loopback on) and Join
        # Wi-Fi (Loopback off) each gain one short sentence and a
        # Set up direct connection button beside “I understand”
        # (Join Wi-Fi drops Check again). With a Lockdown record the
        # Airplane Mode card turns the hotspot on instead, words
        # unchanged. Join Wi-Fi writes the reminder dismissal, so
        # neither card repeats it and the expiry card can show.
        node = shutil.which("node")
        if not node:
            self.skipTest("no node")
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        chunks = (page[page.index("const reachStatus"):page.index("const reachText")]
                  + page[page.index("const NOTE_LOOK"):page.index("const busy =")]
                  + page[page.index("function requirement()"):page.index("function surface()")])
        script = """
        let S, ui;
        const render = () => {}, go = () => {}, act = () => {};
        const directLocal = () => 'direct', turnOnHotspot = () => 'hotspot', checkConnection = () => {};
        const loopbackLocal = () => {}, hotspotTipOff = () => false;
        const importPairingButton = o => ({label: (o || {}).label || 'Import pairing file'}), knobSwitch = () => ({}), h = () => ({});
        const neverHotspotTip = () => {}, PAIRING_FILE = '', TRY_OTHER = 'try';
        const primary = (label, onclick, o) => ({label, onclick, o});
        const secondary = (label, onclick, o) => ({label, onclick, o});
        const noteCard = (ic, tone, title, text, buttons, extra, close) =>
          ({ic, tone, title, text, buttons: (buttons || []).filter(Boolean), extra});
        const assert = require('assert');
        const setup = device => {
          S = {device, run: {running: false}, settings: {}, self_pair: true,
               this_ios: '27.0', to_27: false,
               installed: [{expires: Date.now() / 1000}]};
          ui = {route: 'install', noteDismissed: null, expiryDismissed: 0, hotspotTurning: false};
        };
        const labels = card => card.buttons.map(b => b.label);
        """ + chunks + """
        // Cellular, Loopback on, no Lockdown record.
        setup({paired: true, reach: 'backup', mobile: true, direct: false});
        let card = statusNote();
        assert.strictEqual(card.title, 'Loopback needs Airplane Mode');
        assert.ok(card.text.endsWith(
          'Set up a direct connection, and Personal Hotspot connects without Airplane Mode.'));
        assert.deepStrictEqual(labels(card), ['Set up direct connection', 'I understand']);
        assert.strictEqual(card.buttons[0].o.icon, 'bolt');
        assert.strictEqual(requirement(), null);
        // Cellular, Loopback on, Lockdown record: hotspot button, no
        // added sentence, disabled while it is turning on.
        setup({paired: true, reach: 'backup', mobile: true, direct: true});
        card = statusNote();
        assert.deepStrictEqual(labels(card), ['Turn on Personal Hotspot', 'I understand']);
        assert.ok(!card.text.includes('Set up a direct connection'));
        ui.hotspotTurning = true;
        assert.strictEqual(statusNote().buttons[0].o.disabled, true);
        // Cellular, Loopback off, no Lockdown record: Join Wi-Fi
        // with direct setup, no Check again; the reminder card and
        // the expiry card both wait behind it.
        setup({paired: true, reach: 'network', mobile: true, direct: false});
        card = requirement();
        assert.strictEqual(card.title, 'Join Wi-Fi');
        assert.strictEqual(card.text,
          'On cellular only, siboot V cannot connect to this iPhone: there is no direct-connection record, ' +
          'and Loopback is off. Join Wi-Fi and turn on Loopback, or tap “Set up direct connection” to import ' +
          'a record, then turn on Personal Hotspot to connect.');
        assert.deepStrictEqual(labels(card), ['Set up direct connection', 'I understand']);
        assert.strictEqual(statusNote(), null);
        // Understood: neither card repeats the state, expiry shows.
        card.buttons[1].onclick();
        assert.strictEqual(ui.noteDismissed, 'Loopback not connected');
        assert.strictEqual(requirement(), null);
        assert.strictEqual(statusNote().title, 'Apps expiring soon');
        // A new state brings its card back.
        S.device = {paired: true, reach: 'backup', mobile: true, direct: false};
        assert.strictEqual(statusNote().title, 'Loopback needs Airplane Mode');
        // Other states unchanged.
        setup({paired: true, reach: 'network', mobile: true, direct: true});
        assert.strictEqual(requirement().title, 'Direct needs hotspot');
        setup({paired: true, reach: 'loopback', mobile: false, direct: false});
        card = requirement();
        assert.strictEqual(card.text,
          'You’re on Wi-Fi, but Loopback is off and there’s no direct-connection record. ' +
          'Turn on Loopback to connect; import a direct-connection record and you won’t need Loopback after that.');
        assert.deepStrictEqual(labels(card),
                               ['Set up Loopback', 'Set up direct connection']);
        setup({paired: true, reach: 'failed', mobile: false, direct: false, backup: true});
        card = requirement();
        assert.strictEqual(card.title, 'Couldn’t connect to this iPhone');
        assert.ok(labels(card).includes('Check again'));
        // Ann: a Lockdown record still to verify never reads as Wi-Fi
        // direct; proved another iPhone's, the card says so and offers
        // importing this iPhone's file, never Pair again.
        setup({paired: true, reach: 'verify', mobile: false, direct: true,
               verification: {lockdown: 'pending', remote: 'pending'}});
        card = requirement();
        assert.strictEqual(card.title, 'Direct connection to verify');
        assert.deepStrictEqual(labels(card), ['Check connection', 'I understand']);
        setup({paired: true, reach: 'failed', mobile: false, direct: false, backup: false,
               verification: {lockdown: 'refused', remote: null}});
        card = requirement();
        assert.strictEqual(card.title, 'Pairing file is not for this iPhone');
        assert.deepStrictEqual(labels(card), ['Import this iPhone’s pairing file', 'I understand']);
        // Ann: cellular with the hotspot on said "Wi-Fi direct".
        setup({paired: true, reach: 'direct', direct: true, direct_via: 'hotspot'});
        assert.strictEqual(reachStatus(S.device)[0], 'Hotspot direct');
        assert.ok(reachStatus(S.device)[2].startsWith('Personal Hotspot is on'));
        setup({paired: true, reach: 'direct', direct: true, direct_via: 'wifi'});
        assert.strictEqual(reachStatus(S.device)[0], 'Wi-Fi direct');
        console.log('cellular cards ok');
        """
        done = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("cellular cards ok", done.stdout)

    def test_about_and_the_portal_are_full_screen_pages(self):
        # Ann: About and the developer portal are full-screen pages like
        # any other, not sheets over the tab: ordinary routes with the
        # top bar, the page title and the tab bar, no sheet layer left.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertNotIn('id="sheet"', page)
        self.assertNotIn("drawSheet", page)
        self.assertNotIn(".sheet-bar", page)
        self.assertIn("ui.route = r;", page)                       # #about is its own route
        self.assertIn("if (page === 'portal') return portalPage();", page)
        self.assertIn("{title: 'Developer portal', back: 'Settings'", page)
        self.assertIn("topBar(tabName(ui.aboutFrom), ui.aboutFrom, true)", page)
        self.assertIn("bottom: calc(var(--tabbar) + env(safe-area-inset-bottom) + 12px)", page)

    def test_install_header_says_the_app_id_quota_left(self):
        # Ann: under the phone's line on Install, one line for what
        # installs sign with. The Apple ID says the App ID quota left
        # ("App ID 剩余名额 6 个"), tapping it goes straight to the App
        # IDs page, in the link colour with no chevron; an imported
        # certificate (personal or enterprise)
        # says its time left ("当前证书剩余有效期 87 天") and opens
        # Tools › Certificates. The quota is the one record kept per
        # Apple ID and team: the remembered number shows at once,
        # Apple is asked again quietly behind Install (opening it, or
        # coming back in front on it), and with none read (a paid
        # team, or never read) that line isn't drawn -- no "reading"
        # line stands in. When the number changes, only the number
        # crossfades in place. The certificate's end comes with the
        # state (owncert's earlier of certificate and profile).
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        head = page[page.index("function installHeader()"):page.index("function updateBanner()")]
        self.assertIn("const cert = signedWith(), left = S.quota && S.quota.left;", head)
        self.assertIn("if (cert) {", head)
        self.assertIn("onclick: () => go('tools/certs')", head)
        self.assertIn("mix('Current certificate valid for %@ more days', raw(String(days)))", head)
        self.assertIn("'Current certificate has expired'", head)
        self.assertIn("'Current certificate valid for less than a day'", head)
        self.assertIn("} else if (left != null) {", head)
        self.assertIn("onclick: () => openSettings('portal/app_ids')", head)
        # Only the number crossfades: it alone is the fade-value, in
        # its own box the ghost lies over; the words stand still.
        self.assertIn("h('span', {class: 'quota-number'}, h('span', {class: 'fade-value'}, String(left)))", head)
        self.assertIn(".brand .quota-number { position: relative; display: inline-block;", page)
        self.assertIn(".brand .quota-number .fade-ghost { position: absolute; inset: 0;", page)
        # First read, the line is simply there; gone, it goes -- no
        # rising, folding or placeholder jump.
        self.assertIn("class: 'device sign-line'", head)
        self.assertIn("n.classList.contains('sign-line')) return;", page)
        self.assertIn("n.classList.contains('sign-line')) { n.remove(); return; }", page)
        # Opening Install, and coming back in front on it, ask quietly.
        self.assertIn("if (entering && r === 'install') act('quota_check', null, true);", page)
        self.assertIn("if (S && ui.route === 'install') act('quota_check', null, true);", page)
        self.assertIn("[dotLine(text, tone), known, quota]", head)   # under the phone's line
        self.assertIn(".brand button.device { background: none; border: 0;", page)
        # Ann: no chevron on that line; the link colour alone says it
        # taps, on both the quota and the certificate wording.
        self.assertNotIn("icon('chevron'", head)
        self.assertIn("display: inline-flex; align-items: center; color: var(--accent); }", page)
        # The header redraws when the number lands or changes, when
        # the signing certificate is switched, and as its days tick.
        self.assertIn("S.account && S.account.team, S.quota, signedWith(),", page)

    def test_app_id_rows_badge_installed_or_not(self):
        # Ann: on the App IDs page each name carries a badge after it --
        # installed in green, not installed in grey. Judged from the
        # apps read off the iPhone (read when the page opens, after
        # the portal list, never both tasks at once) and siboot's own
        # install records until that read lands; a team-signed
        # identifier and a wildcard both match what's on the phone.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("const appIdInstalled = identifier => {", page)
        self.assertIn("[...(S.apps || []), ...(S.installed || [])]", page)
        self.assertIn("identifier.endsWith('*')", page)
        self.assertIn("/^[0-9A-Z]{10}$/", page)
        self.assertIn("h('span', {class: 'appid-name strong'}, raw(a.name))", page)
        self.assertIn("'badge ' + (on ? 'installed' : 'not-installed')", page)
        self.assertIn("on ? 'Installed' : 'Not installed'", page)
        self.assertIn(".badge.installed { color: var(--positive);", page)
        self.assertIn(".badge.not-installed { color: var(--muted);", page)
        self.assertIn("if (r === 'settings/portal/app_ids') load('apps', !!a.email && S.apps == null && near && !!S.app_ids, null, 'portal-apps');", page)
        self.assertIn("S.app_ids, S.certs, S.apps, S.installed,", page)   # redraws when the read lands
        # Ann's beautified page: the name stays on one line (a long
        # one ellipsises, the badge never drops to the next line),
        # the bundle ID on one line with the expiry aligned right,
        # and the quota head -- left of ten, ten dots, used filled --
        # once the room left is read; no number is made up before.
        self.assertIn(".appid-title { display: flex; align-items: center; flex-wrap: nowrap;", page)
        self.assertIn(".appid-name { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }", page)
        self.assertIn("h('span', {class: 'appid-bundle'}, raw(a.identifier))", page)
        self.assertIn("h('span', {class: 'appid-expiry ' + e.tone}, e.text)", page)
        self.assertIn("part === 'app_ids' && S.quota ? appIdQuota() : meta(p.about())", page)
        self.assertIn("const left = S.quota.left, used = Math.max(0, Math.min(10, 10 - left));", page)
        self.assertIn("mix('%@ of 10 left', raw(String(left)))", page)
        self.assertIn("Array.from({length: 10}", page)
        self.assertIn("mix('%@ used', raw(String(used)))", page)
        self.assertNotIn("' left now.'", page)

    def test_every_picked_package_card_says_package(self):
        # The built-in package row and the custom picked card (source
        # downloads and updates, a chosen IPA, kept downloads, a pasted
        # link all land there) both badge the name as a package.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertEqual(page.count("h('span', {class: 'badge'}, 'Package')"), 2)
        self.assertIn("'data-k': 'package'", page)
        self.assertIn("'data-k': 'picked'", page)

    def test_picked_package_hides_the_pick_entries(self):
        # Ann: once a package is picked the two pick buttons and the link
        # row hide, leaving the package card and Cancel selection; with
        # nothing picked the two buttons sit side by side at half width.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("if (c && !up) return [picked, cancelSelection()];", page)
        self.assertIn("class: 'pickrow'", page)
        # Ann: the pick buttons' icon and label sit centered as one group.
        self.assertIn(".pickrow > .field { flex: 1 1 0; min-width: 0; padding: 10px 12px; gap: 8px; justify-content: center; }", page)
        self.assertIn(".pickrow .grow { flex: 0 1 auto;", page)
        self.assertIn("'Local IPA'", page)
        self.assertIn("'Downloaded'", page)
        # Ann: only the combined build's big button says LC+SS二合一.
        self.assertIn("b.key === 'livecontainer' ? 'Install LC+SS combined'", page)
        self.assertNotIn("'Choose from downloads'", page)
        self.assertIn("kids.push(packageRow(b), cancelSelection())", page)
        self.assertIn("act('custom_clear')", page)
        # Ann's video: picking a local IPA with the Downloaded list open
        # collapsed in a jump -- the list was hidden by the upload state,
        # its button vanished (Local IPA widened), and the fold (300ms)
        # fought the slide below it (440ms) under the dismissing picker.
        # Now picking closes it explicitly, the fold is the one animation
        # below it, and it starts only once the picker sheet is gone.
        # Ann: while sending, the two buttons merge into one full-width
        # row (Sending + name + % was cramped at half width); tapping it
        # is blocked without a disabled look.
        # Ann then moved the fold earlier: tapping Local IPA with the
        # list open folds it (300ms) before the file picker opens, so
        # returning from the picker -- picked or cancelled -- has
        # nothing left to collapse; no dismissal wait in upload().
        self.assertIn("if (!ui.keptOpen) return;", page)
        self.assertIn("ui.keptOpen = false;\n                    ui.uploadPending = true;", page)
        self.assertIn("reduced ? 0 : 320);", page)
        self.assertIn("ui.keptOpen && keptList()", page)
        self.assertNotIn("(ui.keptOpen || ui.uploadPending) && keptList()", page)
        self.assertIn("!up && keptButton()", page)
        self.assertIn("if (up || ui.uploadPending) return e.preventDefault();", page)
        self.assertIn("'data-k': 'kept-list'", page)
        self.assertIn("'.update-card, .note-card, .rows[data-k=\"kept-list\"]'", page)

    def test_the_update_card_unfolds_in_place(self):
        # Ann: the update card looked like it flew in from the top. It now
        # unfolds from no height where it stands (350ms, fading in), what
        # is below slides down with it instead of gliding on top of that,
        # and reduced motion only fades. The page-wide entrance and the
        # generic new-element rise are untouched.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("el.classList.add('update-card')", page)
        self.assertIn("function expandUpdate(n)", page)
        self.assertIn("{height: '0px', opacity: 0", page)
        self.assertIn("], {duration: 350, easing: EASE});", page)
        self.assertIn("if (!n.classList.contains('note-card'))\n      n.animate([{opacity: 0}, {opacity: 1}]", page)
        self.assertIn("el.contains(banner)", page)
        self.assertIn("transform: 'translateY(10px)'", page)   # generic enter() as it was
        self.assertIn("n.animate(frames, {duration: 380, easing: EASE});", page)
        # Ann: while the check/update runs and once it has finished, the
        # What's new / Update buttons hide instead of sitting greyed; a
        # failure (t.error) brings them back for another try. The banner
        # is filled on the Install tab alone; Settings and About keep
        # their Check for updates buttons.
        self.assertIn("const hideBtns = t && (t.running || (!t.error && t.result));", page)
        self.assertIn("!hideBtns && h('div', {class: 'btns right'}", page)
        self.assertEqual(page.count("updateBanner)"), 1)
        self.assertEqual(page.count("secondary('Check for updates'"), 2)
        # Refresh reminders (Ann, option A): its own folded group above
        # Appearance and language, the test button inside it alone; the
        # temporary one under Check for updates is gone.
        self.assertNotIn("Test native notification", page)
        self.assertEqual(page.count("act('notify_test')"), 1)
        self.assertLess(page.index("notifyCard(),"), page.index("lookCard(),"))
        self.assertIn("notifyOpen: false", page)
        # Ann, option A: no orange badge behind the bell -- the same
        # theme-coloured line icon as the other Settings groups.
        self.assertNotIn("icon-badge", page)
        self.assertIn("entryHead('bell', 'Refresh reminders', summary, ui.notifyOpen,", page)
        # Ann: the next reminder is one row -- the label on the left,
        # the time and count on the right, ellipsised on narrow
        # screens instead of squeezing the label.
        self.assertIn("h('div', {class: 'notify-next-label'}, 'Next reminder')", page)
        self.assertIn("h('span', {class: 'meta notify-next-value'}", page)
        self.assertIn(".notify-next-label { flex: none; white-space: nowrap; }", page)
        self.assertIn("text-overflow: ellipsis; white-space: nowrap; text-align: right; }", page)

    def test_coming_back_to_install_checks_the_connection_at_once(self):
        # Ann: coming back to Install checks the connection at once
        # instead of waiting for the 30-second poll. No download
        # progress bar for now: it would make the task box taller.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertNotIn("progress-row", page)
        self.assertNotIn("progress-pct", page)
        self.assertIn("if (entering && r === 'install' && !fromWaiting && !busy()) act('check', null, true);", page)

    def test_a_running_tasks_spinner_and_cancel_sit_in_the_middle(self):
        # Ann: in the update task box the spinner and the Cancel
        # button hugged the title line while the status sat below
        # them. A running task's line centres them against both
        # text lines; a finished task keeps its icon up top, where
        # a long result or error reads from.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn(".task .line { display: flex; gap: 10px; align-items: flex-start; }", page)
        self.assertIn(".task.running .line { align-items: center; }", page)
        self.assertIn("class: 'task running stuck'", page)
        self.assertIn("h('div', {class: 'line'}, spinner(hot === 'active'), h('div', {class: 'grow text'},", page)
        self.assertIn("stoppable && secondary('Cancel', () => act('cancel_task'), {small: true})", page)

    def test_the_top_note_card_fades_in_and_out_in_place(self):
        # Ann: the reminder/requirement card at the top came in
        # disjointedly -- it rose 10px while everything below glided
        # down on its own 440ms FLIP. It now unfolds where it stands
        # (height + fade, 350ms, like the update card), folds away
        # fading over the same 350ms, and FLIP leaves it and what is
        # below alone while it moves. On a page coming in its slot
        # only fades (no rise/slide cascade); reduced motion shows
        # and hides it at once. The generic rise stays for other things.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("el.classList.add('note-card')", page)
        self.assertIn("n.classList.contains('update-card') ||\n      n.classList.contains('note-card')", page)
        self.assertIn(".card.update-card, .card.note-card { overflow: hidden; }", page)
        self.assertIn("duration: n.classList.contains('note-card') ? 350 : 300", page)
        self.assertIn("document.querySelectorAll('.update-card, .note-card')", page)
        self.assertIn(".find(el => el._expanding || el._leaving)", page)
        self.assertIn("#view.enter > .slot.note-slot { animation-name: fade; }", page)
        self.assertIn("n === 'note' || n === 'req' ? ' note-slot' : ''", page)
        self.assertIn("#view.enter > .slot.note-slot { animation: none !important; }", page)
        # Reduced motion: leave() removes at once before any animation,
        # and expandUpdate returns without animating a note card.
        self.assertIn("if (reduced || n.nodeType !== 1 || !p || !n.offsetHeight", page)

    def test_a_route_code_never_shows_on_the_page(self):
        # Ann: tapping Pair again with Loopback off showed the raw
        # code "no_vpn" on the page. check_route (pair again, tools,
        # install connect) and loopback_first (install step 1) now
        # raise route_message's ready sentence, not the code.
        a = app_mod.App()
        with unittest.mock.patch.object(app_mod.session_mod, "route",
                                        lambda: app_mod.session_mod.NO_VPN):
            with self.assertRaises(app_mod.session_mod.NoRoute) as cm:
                a.check_route()
        self.assertIn("Loopback isn't on", str(cm.exception))
        self.assertNotIn("no_vpn", str(cm.exception))
        with unittest.mock.patch.object(
                app_mod.session_mod, "route",
                lambda: app_mod.session_mod.MOBILE_DATA_WIREGUARD):
            with self.assertRaises(app_mod.Failure) as cm:
                a.loopback_first("livecontainer", {})
        self.assertIn("mobile data", str(cm.exception))
        self.assertNotIn("mobile_data_wireguard", str(cm.exception))
        # Ann again: the Loopback popup's Check again toasted raw
        # "no_vpn" -- check_loopback returned the code itself as the
        # toast's message, the one path the first fix missed. Every
        # route code now comes back as a sentence, and the waiting
        # popup's line goes through route_message too.
        for code, said in ((app_mod.session_mod.NO_VPN, "Loopback isn't on yet."),
                           (app_mod.session_mod.WIREGUARD_TAKEN, "another app answers it")):
            with unittest.mock.patch.object(app_mod.session_mod, "override_endpoint", lambda: False), \
                    unittest.mock.patch.object(app_mod.session_mod, "vpn_up", lambda **kw: False), \
                    unittest.mock.patch.object(app_mod.session_mod, "not_up_why", lambda: code):
                message = a.check_loopback()
            self.assertIn(said, message)
            self.assertNotIn(code, message)
        with open(os.path.join(os.path.dirname(app_mod.__file__), "app.py"), encoding="utf-8") as f:
            self.assertIn("else session_mod.route_message(why)", f.read())

    def test_the_apple_id_email_is_masked_where_shown(self):
        # Ann: after signing in, the email on the Settings Apple ID card is
        # masked (`ab****@gmail.com`, one star per character hidden), and
        # so is every other place that
        # shows it: the switch list, the portal head, sign-out, the own
        # certificate row, Side by Side, the sign-in popup's fixed account.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("const maskedEmail = email => {", page)
        self.assertIn("'*'.repeat(Math.max(local.length - 2, 0))", page)
        for shown in ("kv('Apple ID', emailValue(a.email))",
                      "h('div', {class: 'strong ellipsis'}, emailValue(x.email))",
                      "h('div', {class: 'email'}, a.email ? emailValue(a.email) : 'Not signed in')",
                      "mix('Sign out of %@?', emailValue(a.email))",
                      "emailValue(S.account.email)",
                      "signer('mine', 'My Apple ID', emailValue(mine), own)",
                      "emailValue(x.signed_in)",
                      "h('div', {class: 'strong break'}, emailValue(q.email))"):
            self.assertIn(shown, page)
        with open(os.path.join(helpers.ROOT, "siboot", "app.py"), encoding="utf-8") as f:
            self.assertIn('masked_email(pair[1].email)', f.read())

    def test_the_team_id_is_masked_where_shown(self):
        # Ann: the team ID's middle four are starred (`ABC****XYZ`)
        # everywhere it is shown: the Settings Apple ID card, the
        # switch list, the portal head, a profile's team row, the
        # customize identifier note, the own-certificate row, the
        # change-team pick, and the refresh refusal that names it.
        from siboot.redact import masked_team
        self.assertEqual(masked_team("ABCDEFGHIJ"), "ABC****HIJ")
        self.assertEqual(masked_team(""), "")
        # Ann: the card's rows read 团队标识 / 账号类型 in Chinese.
        import json as _json
        with open(os.path.join(helpers.ROOT, "siboot", "assets", "lang", "zh-Hans.json"),
                  encoding="utf-8") as f:
            zh = _json.load(f)
        self.assertEqual(zh["Team ID"], "团队标识")
        self.assertEqual(zh["Account type"], "账号类型")
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("const maskedTeam = team => {", page)
        for shown in ("kv('Team ID', teamValue(a.team))",
                      "kv('Account type', a.free == null",
                      "teamValue(x.team)];",
                      # Ann: the portal head reads 免费 · 团队号 --
                      # no team name, no parentheses round the ID.
                      "a.free == null ? null : raw(' · '), teamValue(a.team)];",
                      "teamValue(p.team_id)",
                      "teamValue(S.account.team)",
                      "teamValue(c.team_id)"):
            self.assertIn(shown, page)
        for name in ("app.py", "owncert.py"):
            with open(os.path.join(helpers.ROOT, "siboot", name), encoding="utf-8") as f:
                self.assertIn("masked_team(", f.read())

    def test_the_original_blue_theme_comes_first_and_mist_stays_default(self):
        # Ann: only Native and Mist pink stay built in, Native first;
        # mist is still the default when none is saved.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("const THEMES = {original: 'Native', mist: 'Mist pink'};", page)
        self.assertNotIn("data-theme=\"warm\"", page)
        self.assertNotIn("data-theme=\"cocoa\"", page)
        # Upstream's :root colours, as they are there.
        for colour in ('html[data-theme="original"][data-scheme="dark"] {',
                       "--fill-c: 38 105 237;", "--accent-c: 96 167 253;", "--wash-c: 9 50 143;",
                       "--card-c: 13 21 36;", "--raised-c: 20 30 49;", "--ice-c: 185 211 249;",
                       "--muted-c: 127 141 165;", "--page: #050b18;", "--text: #f3f6fb;",
                       "dark: {page: [5, 11, 24], card: [13, 21, 36], raised: [20, 30, 49], muted: [127, 141, 165],",
                       "main_color: {original: {light: '2669ED', dark: '2669ED'}",
                       "secondary_color: {original: {light: 'EEF4FF', dark: '050B18'}",
                       "class: 'theme-dot'"):
            self.assertIn(colour, page)
        self.assertEqual(state.DEFAULTS["theme"], "mist")
        with open(os.path.join(helpers.ROOT, "siboot", "state.py"), encoding="utf-8") as f:
            self.assertIn('s["theme"] not in ("original", "mist")', f.read())
        with open(os.path.join(helpers.ROOT, "siboot", "web.py"), encoding="utf-8") as f:
            self.assertIn('"original": {"light": "#eef4ff", "dark": "#050b18"}', f.read())
        with open(os.path.join(helpers.ROOT, "siboot", "bridge.py"), encoding="utf-8") as f:
            self.assertIn('"original": {"light": (238, 244, 255), "dark": (5, 11, 24)}', f.read())

    def test_appearance_migration_keeps_old_installs_as_they_looked(self):
        # Ann: proper light/dark. An old settings file (no appearance)
        # lands on the fixed scheme its theme always was; no file at all
        # is a fresh install following the system; a saved mode is kept.
        target = state.path("settings.json")
        before = None
        if os.path.exists(target):
            with open(target, "rb") as f:
                before = f.read()
        def restore():
            if before is None:
                if os.path.exists(target):
                    os.remove(target)
            else:
                with open(target, "wb") as f:
                    f.write(before)
        self.addCleanup(restore)
        if os.path.exists(target):
            os.remove(target)
        fresh = state.settings()
        self.assertEqual((fresh["theme"], fresh["appearance"]), ("mist", "system"))
        for theme, appearance in (("mist", "light"), ("original", "dark")):
            with open(target, "w", encoding="utf-8") as f:
                json.dump({"theme": theme}, f)
            got = state.settings()
            self.assertEqual((got["theme"], got["appearance"]), (theme, appearance), theme)
            self.assertEqual(got["saved_themes"], [], theme)
        # Ann: whoever is on Warm grey pink / Milk-tea pink keeps the
        # picture -- it becomes a saved theme, selected, over mist.
        for theme, ident in (("warm", "warm-grey-pink"), ("cocoa", "milk-tea-pink")):
            with open(target, "w", encoding="utf-8") as f:
                json.dump({"theme": theme, "language": "zh-Hans"}, f)
            got = state.settings()
            self.assertEqual((got["theme"], got["appearance"]), ("mist", "dark"), theme)
            self.assertEqual(got["saved_theme"], ident, theme)
            self.assertEqual([t["id"] for t in got["saved_themes"]], [ident], theme)
            self.assertEqual(got["main_color"], got["saved_themes"][0]["main_color"], theme)
        with open(target, "w", encoding="utf-8") as f:
            json.dump({"theme": "mist", "appearance": "dark"}, f)
        self.assertEqual(state.settings()["appearance"], "dark")
        with open(target, "w", encoding="utf-8") as f:
            json.dump({"theme": "warm", "appearance": "system"}, f)
        got = state.settings()
        self.assertEqual((got["theme"], got["appearance"], got["saved_theme"]),
                         ("mist", "system", "warm-grey-pink"))
        self.assertEqual(state.DEFAULTS["appearance"], "system")

    def test_appearance_modes_and_palettes_in_node(self):
        # The page's own theme code in Node: following the system tracks
        # it and tells siboot, fixed light/dark ignore it, both
        # themes have both palettes reading at 4.5+,
        # and picked colours stay readable in either scheme.
        node = shutil.which("node")
        if not node:
            self.skipTest("no node")
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        for shown in ("dataset.appearance", "prefers-color-scheme: dark", "appearanceRow()",
                      "segment('Appearance', Object.entries(APPEARANCES), appearanceNow, pickAppearance, false)",
                      "APPEARANCES[appearanceNow]", "THEME_RGB[name][schemeNow].page",
                      # The dots/rings are inline colours in the scheme in
                      # effect, so Settings' redraw signature carries it:
                      # the system turning redraws them at once, no tap.
                      "of: [schemeNow, S.account,",
                      ".appearance-seg button", "act('scheme', {scheme: schemeNow}, true)",
                      "appearanceNow === 'system' ? 'light dark' : schemeNow",
                      'html[data-appearance="system"] { color-scheme: light dark; }',
                      'html[data-scheme="dark"] { color-scheme: dark; }',
                      "ping(); pollSoon(); repaint(true); recheckScheme();",
                      "window.addEventListener('pageshow', () => { repaint(true); recheckScheme(); });",
                      "window.addEventListener('focus', () => repaint(true));",
                      "repaintTimers = [90, 300, 700].map(ms => setTimeout(nudge, ms));",
                      "if (repaintOnState && S && !document.hidden) { repaintOnState = false; repaint(); }",
                      "act('scheme_ask', null, true)"):
            self.assertIn(shown, page)
        chunk = page[page.index("const THEMES ="):page.index("/** siboot's own pictures")]
        script = """
        let listeners = [];
        const systemDarkObj = {matches: false, addEventListener: (k, f) => listeners.push(f)};
        const matchMedia = () => systemDarkObj;
        const meta = {content: ''}, themeMeta = {content: ''};
        const document = {documentElement: {dataset: {theme: 'original', appearance: 'system', scheme: 'light'}},
                          querySelector: sel => sel.includes('theme-color') ? themeMeta : meta};
        let renders = 0, backendAnswer = null; const acts = [];
        const window = {};
        const render = () => renders++;
        const act = (a, args) => { acts.push([a, args]);
          return a === 'scheme_ask' ? {ok: true, scheme: backendAnswer} : {ok: true}; };
        const assert = require('assert');
        """ + chunk + """
        const comp = (fg, a, bg) => fg.map((v, i) => Math.round(v * a + bg[i] * (1 - a)));
        assert.deepStrictEqual(Object.keys(THEME_RGB).sort(), ['mist', 'original']);
        for (const schemes of Object.values(THEME_RGB))
          assert.deepStrictEqual(Object.keys(schemes).sort(), ['dark', 'light']);
        // The palettes that already existed, unchanged.
        assert.deepStrictEqual(THEME_RGB.original.dark.page, [5, 11, 24]);
        assert.deepStrictEqual(THEME_RGB.mist.light.page, [247, 238, 241]);
        // The palettes appearance mode added: text, secondary, muted,
        // links and the button's white read at 4.5 or better on the card.
        for (const [theme, scheme] of [['original', 'light'], ['mist', 'dark']]) {
          const p = THEME_RGB[theme][scheme];
          for (const [what, ratio] of [['text', contrast(p.text, p.card)],
              ['secondary', contrast(comp(p.sec, p.secAlpha, p.card), p.card)],
              ['muted', contrast(p.muted, p.card)], ['accent', contrast(p.accent, p.card)],
              ['onFill', contrast(p.onFill, p.fill)]])
            assert.ok(ratio >= 4.5, `${theme} ${scheme} ${what} ${ratio}`);
        }
        assert.deepStrictEqual(THEME_RGB.original.light.fill, [38, 105, 237]);
        // Picked colours, every preset pair in every palette.
        for (const theme of Object.keys(THEMES)) for (const scheme of ['light', 'dark']) {
          themeNow = theme; schemeNow = scheme;
          for (const [, main] of PRESETS) for (const [, secondary] of PRESETS) {
            const sh = shadesOf(main, secondary);
            assert.ok(contrast(sh.accent, sh.card) >= 4.5, `${theme} ${scheme} accent`);
            assert.ok(contrast(sh.onFill, sh.fill) >= 4.5, `${theme} ${scheme} onFill`);
            assert.ok(contrast(sh.text, sh.card) >= 4.5, `${theme} ${scheme} text`);
            assert.ok(contrast(sh.muted, sh.card) >= 4.5, `${theme} ${scheme} muted`);
            assert.ok(contrast(comp(sh.sec, sh.secAlpha, sh.card), sh.card) >= 4.5,
                      `${theme} ${scheme} secondary`);
          }
        }
        // Following the system: light, then the system turns dark. The
        // declaration names both schemes while following, one while fixed.
        applyTheme('original', 'system');
        assert.strictEqual(schemeNow, 'light');
        assert.strictEqual(meta.content, 'light dark');
        systemDarkObj.matches = true; listeners.forEach(f => f());
        assert.strictEqual(schemeNow, 'dark');
        assert.strictEqual(renders, 1);
        assert.deepStrictEqual(acts, [['scheme', {scheme: 'dark'}]]);
        // Fixed light and fixed dark ignore the system turning.
        applyTheme('mist', 'light');
        assert.strictEqual(meta.content, 'light');
        systemDarkObj.matches = false; listeners.forEach(f => f());
        assert.strictEqual(schemeNow, 'light');
        applyTheme('mist', 'dark');
        assert.strictEqual(meta.content, 'dark');
        listeners.forEach(f => f());
        assert.strictEqual(schemeNow, 'dark');
        assert.strictEqual(acts.length, 1);
        (async () => {
          // Back in front with the change event never delivered and the
          // page's own reading pinned light: the window's answer wins.
          systemDarkObj.matches = false;
          applyTheme('original', 'system');
          assert.strictEqual(schemeNow, 'light');
          backendAnswer = 'dark';
          await recheckScheme();
          assert.strictEqual(schemeNow, 'dark');
          assert.strictEqual(meta.content, 'light dark');
          // Fixed mode never asks and never moves.
          applyTheme('mist', 'light');
          const asked = acts.filter(([a]) => a === 'scheme_ask').length;
          await recheckScheme();
          assert.strictEqual(schemeNow, 'light');
          assert.strictEqual(acts.filter(([a]) => a === 'scheme_ask').length, asked);
          console.log('appearance ok');
        })().catch(e => { console.error(e); process.exit(1); });
        """
        done = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("appearance ok", done.stdout)

    def test_appearance_first_paint_and_bridge_notice(self):
        # web.py puts theme and appearance on the page (a fixed scheme
        # known at once), and a settings/scheme action restyles the view.
        before = state.settings()
        self.addCleanup(state.save_settings, before)
        state.save_settings({"theme": "original", "appearance": "light"})
        page = web.page()
        self.assertIn(b'data-theme="original" data-appearance="light" data-scheme="light"', page)
        self.assertIn(b'<meta name="color-scheme" content="light">', page)
        self.assertIn(b'<meta name="theme-color" content="#eef4ff">', page)
        state.save_settings({"appearance": "system"})
        self.assertIn(b'<meta name="color-scheme" content="light dark">', web.page(),
                      "following the system declares both, never one pinned value")
        seen = []
        class FakeBridge:
            def restyle(self, scheme=None):
                seen.append(scheme)
            def scheme(self):
                return "dark"
        fake_web = type("W", (), {"bridge": FakeBridge()})()
        self.assertTrue(web.action(None, {"action": "settings",
                                          "settings": {"appearance": "dark"}}, fake_web)["ok"])
        self.assertEqual(state.settings()["appearance"], "dark")
        self.assertTrue(web.action(None, {"action": "settings",
                                          "settings": {"secondary_color": "0B8589"}}, fake_web)["ok"])
        self.assertTrue(web.action(None, {"action": "scheme", "scheme": "light"}, fake_web)["ok"])
        self.assertEqual(seen, [None, None, "light"],
                         "picked colours restyle the ground too, not only theme/appearance")
        self.assertEqual(web.action(None, {"action": "scheme_ask"}, fake_web),
                         {"ok": True, "scheme": "dark"})

    def test_saved_themes_and_legacy_migration(self):
        # Ann: picked colours save as a theme in a sideways row; a saved
        # theme selected shows visible Rename/Delete buttons
        # alone); Warm/Milk-tea users keep their picture as a saved theme.
        target = state.path("settings.json")
        before = None
        if os.path.exists(target):
            with open(target, "rb") as f:
                before = f.read()
        def restore():
            if before is None:
                if os.path.exists(target):
                    os.remove(target)
            else:
                with open(target, "wb") as f:
                    f.write(before)
        self.addCleanup(restore)
        def put(saved):
            with open(target, "w", encoding="utf-8") as f:
                json.dump(saved, f)
            return state.settings()
        # On warm with picked colours: the colours are kept as-is, saved
        # under a plain name and selected; appearance mode untouched.
        got = put({"theme": "warm", "appearance": "light", "language": "zh-Hans",
                   "main_color": "118a41", "secondary_color": "e8f5ec"})
        self.assertEqual((got["theme"], got["appearance"]), ("mist", "light"))
        self.assertEqual(got["saved_themes"][0]["name"], "我的主题")
        self.assertEqual((got["main_color"], got["secondary_color"]), ("118A41", "E8F5EC"))
        self.assertEqual(got["saved_theme"], got["saved_themes"][0]["id"])
        # A saved theme already selected is the picture: nothing added.
        mine = {"id": "mine", "name": "Mine", "main_color": "2669ED",
                "secondary_color": "EEF4FF", "base": "warm"}
        got = put({"theme": "cocoa", "appearance": "dark", "saved_themes": [mine],
                   "saved_theme": "mine", "main_color": "2669ED", "secondary_color": "EEF4FF"})
        self.assertEqual([t["id"] for t in got["saved_themes"]], ["mine"])
        self.assertEqual(got["saved_themes"][0]["base"], "mist")
        self.assertEqual(got["saved_theme"], "mine")
        # Ann: at most eight saved themes (ten with the two built in).
        # A legacy theme with eight already saved adds nothing and lands
        # on Mist; a longer list from the old limit is kept whole and
        # its selection still shows, only new saves stop.
        eight = [{"id": "t%d" % i, "name": "T%d" % i, "main_color": "2669ED",
                  "secondary_color": "EEF4FF", "base": "mist"} for i in range(8)]
        got = put({"theme": "warm", "appearance": "dark", "saved_themes": eight,
                   "saved_theme": ""})
        self.assertEqual((got["theme"], got["saved_theme"]), ("mist", ""))
        self.assertEqual([t["id"] for t in got["saved_themes"]],
                         ["t%d" % i for i in range(8)])
        nine = eight + [{"id": "t8", "name": "T8", "main_color": "2669ED",
                         "secondary_color": "EEF4FF", "base": "mist"}]
        got = put({"theme": "mist", "saved_themes": nine, "saved_theme": "t8"})
        self.assertEqual(len(got["saved_themes"]), 9)
        self.assertEqual(got["saved_theme"], "t8")
        # Bad data is cleaned, capped at the old 50, never a crash.
        bad = [{"id": "t%d" % i, "name": "T%d" % i, "main_color": "2669ED",
                "secondary_color": "EEF4FF", "base": "mist"} for i in range(60)]
        bad += [{"id": "t0", "name": "dup", "main_color": "2669ED", "secondary_color": "EEF4FF"},
                {"id": "bad id!", "name": "x", "main_color": "2669ED", "secondary_color": "EEF4FF"},
                {"id": "ok", "name": "", "main_color": "2669ED", "secondary_color": "EEF4FF"},
                "junk", 42]
        got = put({"theme": "mist", "saved_themes": bad, "saved_theme": "nope"})
        self.assertEqual(len(got["saved_themes"]), 50)
        self.assertEqual(got["saved_theme"], "")
        got = put({"theme": "mist", "saved_themes": "junk", "saved_theme": 7})
        self.assertEqual((got["saved_themes"], got["saved_theme"]), ([], ""))
        # The page: sideways row with no + ring and no long-press menu;
        # Save as theme while no saved theme is in use, Rename/Delete
        # instead while one is -- the two sharing the row evenly at the
        # Restore button's height, not small; the selected one scrolled
        # into view,
        # dots and rings drawn in the scheme in effect.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        for shown in (".theme-scroll { display: flex;", "overflow-x: auto",
                      "primary('Save as theme', saveThemePopup)",
                      "if (savedThemes().length >= 8) { toast('You can save up to 8 themes.', true); return; }",
                      ".btns.halves .btn { flex: 1 1 0; min-width: 0; }",
                      "h('div', {class: 'btns halves'},",
                      "secondary('Rename', () => renameSavedTheme(saved))",
                      "secondary('Delete', () => deleteSavedTheme(saved), {danger: true})",
                      "on.scrollIntoView({block: 'nearest', inline: 'center'})",
                      "shadesOf(t.main_color, t.secondary_color, t.base || 'mist', schemeNow)",
                      "THEME_RGB[name][schemeNow].page",
                      "const shown = hex => {",
                      "saved_theme: ''});",
                      "applyTheme('mist');"):
            self.assertIn(shown, page)
        for gone in ("theme-dot add", "savedThemeMenu", "item('save-theme'",
                     "onpointerdown: hold", "oncontextmenu: hold",
                     "secondary('Rename', () => renameSavedTheme(saved), {small: true})",
                     "secondary('Delete', () => deleteSavedTheme(saved), {small: true, danger: true})"):
            self.assertNotIn(gone, page)
        # The legacy colours read in both schemes over mist.
        node = shutil.which("node")
        if node:
            chunk = page[page.index("const THEMES ="):page.index("/** siboot's own pictures")]
            script = """
            const systemDarkObj = {matches: false, addEventListener: () => {}};
            const matchMedia = () => systemDarkObj;
            const document = {documentElement: {dataset: {theme: 'mist', appearance: 'system', scheme: 'light'}},
                              querySelector: () => ({content: ''})};
            const render = () => {}; const act = () => {}; const window = {};
            const assert = require('assert');
            """ + chunk + """
            for (const [main, secondary] of [['C46A84', 'D98AA0'], ['D18A5F', 'E0A878']])
              for (const scheme of ['light', 'dark']) {
                const sh = shadesOf(main, secondary, 'mist', scheme);
                assert.ok(contrast(sh.accent, sh.card) >= 4.5, scheme + ' accent');
                assert.ok(contrast(sh.onFill, sh.fill) >= 4.5, scheme + ' onFill');
                assert.ok(contrast(sh.text, sh.card) >= 4.5, scheme + ' text');
                assert.ok(contrast(sh.muted, sh.card) >= 4.5, scheme + ' muted');
              }
            // A ring's colour turns with the scheme.
            const light = shadesOf('F5BF0D', 'F7EEF1', 'mist', 'light').fill;
            const dark = shadesOf('F5BF0D', 'F7EEF1', 'mist', 'dark').fill;
            assert.notDeepStrictEqual(light, dark);
            console.log('saved themes ok');
            """
            done = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=30)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertIn("saved themes ok", done.stdout)

    def test_a_masked_value_taps_shown_and_long_press_selects(self):
        # Ann: a masked team ID (and the email likewise) -- a tap shows
        # it whole, another tap masks it again. No long-press copy: a
        # long press selects the text the usual way, so selection stays
        # on and its release must not count as a tap. The tap must not
        # reach the row under it (tapping the email in the switch list
        # must not switch accounts), and the pointer handlers must
        # survive a redraw (EVENTS).
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("function maskedValue(full, masked) {", page)
        self.assertIn("el.textContent = shown ? full : masked;", page)
        self.assertIn("timer = setTimeout(() => { held = true; }, 500);", page)
        self.assertNotIn("copyText(full)", page)
        self.assertIn("-webkit-user-select: text; user-select: text;", page)
        self.assertIn("if (held) { held = false; return; }", page)
        self.assertIn("onclick: e => { e.stopPropagation(); e.preventDefault();", page)
        self.assertIn("'pointerdown', 'pointerup', 'pointercancel', 'pointerleave', 'contextmenu']", page)
        self.assertIn("const emailValue = email => maskedValue(String(email || ''), maskedEmail(email));", page)
        self.assertIn("const teamValue = team => maskedValue(String(team || '').trim(), maskedTeam(team));", page)
        # No masked value is drawn as plain text any more: the only
        # maskedEmail/maskedTeam calls left are the two wrappers.
        self.assertEqual(page.count("maskedEmail("), 1)   # emailValue alone (the definition is an arrow)
        self.assertEqual(page.count("maskedTeam("), 1)    # teamValue alone
        with open(os.path.join(helpers.ROOT, "siboot", "owncert.py"), encoding="utf-8") as f:
            self.assertIn('"team_name": pair.team_name, "team_id": pair.team,', f.read())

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

    def test_whether_the_page_is_in_front(self):
        """`siboot refresh` goes by it (main.task_taker): a siboot behind
        another app is stopped by iOS, and a task it took with it."""
        def front():
            ping = json.loads(self.request("GET", "/%s/api/ping" % self.key)[2])
            self.assertEqual(ping["pid"], os.getpid())
            return ping["front"]

        def get(path):
            self.assertEqual(self.request("GET", "/%s/%s" % (self.key, path))[0], 200)
        self.web.asked_at = self.web.shown_at = 0.0
        self.assertFalse(front())
        get("api/state?command")            # a command that follows a task isn't the page
        self.assertEqual((front(), self.web.asked_at), (False, 0.0))
        get("")                             # the page starts to load
        get("api/state?hidden")             # it's there, behind another app
        self.assertFalse(front())
        self.assertGreater(self.web.asked_at, 0)
        get("api/state")
        self.assertTrue(front())
        self.assertEqual(self.request("POST", "/%s/api/hidden" % self.key, b"")[0], 204)
        self.assertFalse(front())
        get("api/state")
        self.assertTrue(front())

    def test_the_state_never_carries_a_password(self):
        s = json.loads(self.request("GET", "/%s/api/state" % self.key)[2])
        for k in ("device", "account", "choice", "builds", "run", "installed", "downloads", "anisette_servers"):
            self.assertIn(k, s)
        self.assertEqual([b["key"] for b in s["builds"]], list(catalog.ALL))
        self.assertEqual(len(s["run"]["steps"]), 8)

    def test_actions(self):
        self.assertEqual(self.action(action="nope")["ok"], False)
        self.assertEqual(self.action(action="open_url", url="file:///etc/passwd"),
                         {"ok": False, "message": "siboot V doesn't open that link."})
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
        # A zip that holds no app: the last import stays.
        no_app = os.path.join(scratch("zip"), "z.zip")
        make_ipa(no_app, [("readme.txt", b"x", 0o644)])
        with open(no_app, "rb") as f:
            r = json.loads(self.request("POST", url, f.read(), o)[2])
        self.assertEqual(r, {"ok": False, "message": "This IPA has no app in Payload/."})
        kept = self.app.snapshot()["custom"]
        self.assertEqual((kept["bundle_id"], bundle.peek(kept["path"]).id), ("com.SideStore.SideStore",) * 2)
        self.assertFalse(os.path.exists(os.path.join(catalog.downloads_dir(), "Custom.part")))

    def test_the_saved_icon_is_the_tinted_one_the_page_sent(self):
        original = web.icon_png("")
        self.assertEqual(web.icon_png(base64.b64encode(original).decode()), original)
        with self.assertRaises(app_mod.Failure):
            web.icon_png(base64.b64encode(b"not a png").decode())
        with self.assertRaises(app_mod.Failure):
            web.icon_png("not base64!")

    def test_sidestores_certificate_link_answers_with_a_page(self):
        status, _, page = self.request("GET", "/%s/certificate?data=nothing" % self.key)
        self.assertEqual(status, 200)
        self.assertIn(b"Go back to a-Shell", page)
        for _ in range(50):
            if self.app.snapshot()["task"]:
                break
            time.sleep(0.05)
        self.assertEqual(self.app.snapshot()["task"]["error"], "SideStore's answer carried no certificate siboot V can read.")
        link = web.sidestore_certificate_link(self.web)
        self.assertTrue(link.startswith("sidestore://certificate?callback_template=http%3A%2F%2F127.0.0.1%3A"))
        self.assertIn("%24%28BASE64_CERT%29", link)

    def test_dragging_a_package_row_follows_the_finger(self):
        # Ann: a long press on the edit-packages list only highlighted
        # the text and the row wouldn't move. The row now follows the
        # finger (translateY), selection and the callout are refused,
        # the listeners sit on the window so moving the row in the DOM
        # can't drop the drag, holding the row lifts it too, and the
        # list isn't redrawn under the finger.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn(".row.pkg { -webkit-user-select: none; user-select: none; -webkit-touch-callout: none;\n"
                      "           transition: background-color .3s, color .3s, opacity .3s, border-color .3s, filter .22s; }",
                      page)
        self.assertIn("row.style.transform = `translateY(${dy}px)`;", page)
        self.assertIn("window.addEventListener('pointermove', move);", page)
        self.assertNotIn("setPointerCapture(e.pointerId);\n        row.classList.add('dragging');", page)
        self.assertIn("onpointerdown: hold, oncontextmenu: e => e.preventDefault()", page)
        self.assertIn("if (!ui.pkgDragging) fill('body'", page)
        self.assertIn("act('package_order', {builds: after, hidden: afterHidden});", page)
        self.assertIn("row.classList.toggle('pkg-hidden', hiddenKeys().includes(row.dataset.pkg));", page)
        # Ann's video: the displaced rows jumped in one frame and read
        # as a ghost over the dragged row, and the swap was judged by
        # painted positions, so a glide still running moved the
        # centres and the rows flashed back and forth. Slots now come
        # from the DOM order and heights, neighbours glide to their
        # new slots, a patch glide never touches the list mid-drag,
        # and letting go settles instead of snapping. The dragged row
        # still jittered after that: the global .row transform
        # transition lagged it behind the finger and slid the swap's
        # jump, so package rows carry no transform transition (the
        # exact rule asserted above).
        self.assertIn("const heights = new Map(items().map(x => [x, x.offsetHeight]));", page)
        self.assertIn("x._pkgGlide = x.animate(", page)
        self.assertIn("if (ui.pkgDragging && el.hasAttribute && el.hasAttribute('data-pkg')) continue;", page)
        self.assertIn("row.animate([{transform: `translateY(${dy}px)`}, {transform: 'none'}],", page)

    def test_certificate_rows_are_three_lines(self):
        # Ann's refined flat list: no Export/Revoke button row under
        # each certificate (it made the card tall and empty), and no
        # leading badge icon (Ann: the placeholder column looked
        # bad). A row is the name with "In use" after it, the serial
        # shortened to its line with the last six characters always
        # showing, the expiry with its dot, and a "more" mark; the
        # whole row taps open a bottom option
        # sheet (Export / Revoke / Cancel, a lone Revoke with Cancel
        # only) running the same actions as the old buttons. Refresh
        # keeps its full-width row under the card title (Ann: the
        # capsule at the title's right was too small).
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("return h('button', {class: 'row cert' + (c.current ? ' current' : ''), type: 'button',", page)
        self.assertNotIn("cert-seal", page)
        self.assertIn(".row.cert { align-items: center; gap: 12px; min-height: 0; padding: 14px;", page)
        self.assertIn(".cert-more { flex: none; align-self: center; display: grid; place-items: center;", page)
        self.assertIn("h('span', {class: 'strong cert-name'}, raw(c.name)),\n"
                      "          c.current && h('span', {class: 'badge'}, 'In use')),", page)
        self.assertIn(".cert-name { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }", page)
        self.assertIn("raw(serial.length > 6 ? serial.slice(0, -6) : serial)", page)
        self.assertIn("serial.length > 6 && h('span', {class: 'serial-tail'}, raw(serial.slice(-6)))", page)
        self.assertIn("h('span', {class: 'dot ' + e.tone, 'aria-hidden': 'true'}),", page)
        self.assertIn("h('span', {class: 'cert-more', 'aria-hidden': 'true'}, icon('more')));", page)
        self.assertIn(".cert-list { display: flex; flex-direction: column; border: 1px solid var(--hairline);", page)
        self.assertIn(".row.cert.current { background: rgb(var(--tint) / .09); background-clip: padding-box; }", page)
        # The old button row and the current bar are gone whole.
        self.assertNotIn("cert-actions", page)
        self.assertNotIn(".row.cert.current::before", page)
        self.assertNotIn("h('div', {class: 'meta break'}, raw(c.serial))", page)
        # The bottom option sheet: name and state centred, Export
        # only on the certificate in use, Revoke red, Cancel its own
        # row; tapping outside closes it.
        self.assertIn("localPopup({outsideClose: true, build: () => popup({cls: 'sheet', title: raw(c.name),", page)
        self.assertIn("c.current && secondary('Export', () => { closeLocal(); exportCert(); }, {disabled: busy()}),", page)
        self.assertIn("secondary('Revoke', () => localPopup({title: 'Revoke this certificate?', ok: 'Revoke', danger: true,", page)
        self.assertIn("button('Cancel', closeLocal, {cls: 'sheet-cancel'})]})});", page)
        self.assertIn(".popup.sheet { align-self: end; justify-self: center; padding: 20px 16px 16px; gap: 10px; }", page)
        self.assertIn(".popup.sheet .actions .btn.danger { color: var(--negative); }", page)
        self.assertIn("refreshButton(t, reading, () => act('certs'),\n"
                      "                    !certs && S.account.email && !reading ? 'Reading the certificates' : null),", page)
        # Ann: before the first silent read lands, the dots sat in a
        # row of their own under the button, at the first
        # certificate's place, and tapping refresh then showed two
        # sets. The button itself says it is reading now -- no
        # cancel, there is no task -- and the row below is gone.
        self.assertNotIn("!certs && S.account.email && h('div', {class: 'portal-empty'}, loadDots())", page)
        self.assertIn("const refreshButton = (t, reading, onclick, quiet) => {", page)
        self.assertIn("reading && h('button', {class: 'x signin-cancel', type: 'button', 'aria-label': 'Cancel',", page)
        # The portal pages share the button without the quiet stage:
        # their reading state and cancel are as they were.
        self.assertIn("refreshButton(t, portalBusy(t), () => act('portal', {part})))", page)
        self.assertIn("refreshButton(t, portalBusy(t), () => act('portal')),", page)
        self.assertNotIn("cert-refresh", page)
        # Ann's video: tapping Refresh, the reading stage overlapped
        # "Refresh data" and the certificate below ghosted and jumped.
        # At rest it was a <button>, reading a <div>, and the patcher
        # matches by tag -- in the card's column the old folded away
        # while the new rose in, both on screen at once. A div in both
        # states (as the package rows on Edit/Done) is updated in
        # place; the label keeps the stage span's kind, so only its
        # words change and the height never moves.
        self.assertIn("return h('div', {class: 'btn secondary' + (stage ? ' signin-btn' : ''),", page)
        self.assertNotIn("secondary('Refresh data'", page)
        self.assertIn("h('span', {class: 'signin-stage'}, 'Refresh data')", page)
        self.assertIn("role: reading ? 'status' : 'button',", page)
        self.assertIn("'aria-disabled': !reading && off ? 'true' : null,", page)
        self.assertIn(".btn:disabled, .btn[aria-disabled=\"true\"] { opacity: .4; cursor: default; }", page)
        self.assertIn(".row.cert .serial-head { min-width: 0; overflow: hidden; "
                      "text-overflow: ellipsis; white-space: nowrap; }", page)
        self.assertIn(".row.cert .serial-tail { flex: none; white-space: nowrap; }", page)
        self.assertNotIn(".row.cert .cert-serial .badge", page)

    def test_edit_packages_is_the_native_navigation_layout(self):
        # Ann, option A: Edit/Done top right as in iOS's own lists; at
        # rest no minus, drag handle, pencil or address subtitle crowds
        # the name, and one's own row opens its form whole-row.
        with open(os.path.join(helpers.ROOT, "siboot", "web.html"), encoding="utf-8") as f:
            page = f.read()
        self.assertIn("ui.pkgEditing ? 'Done' : 'Edit'", page)
        self.assertIn("class: 'page-title pkg-title'}, 'Install packages'", page)
        self.assertIn("if (ui.pkgEditing)", page)
        self.assertIn("onclick: () => { if (!off) openForm(b); }", page)
        # One's own row is a div at rest and in Edit alike: as a button
        # at rest the patcher saw it leave and a new row arrive, and
        # the two overlapped on every Edit/Done (Ann's video).
        self.assertIn("class: 'row pkg tappable' + (b.hidden ? ' pkg-hidden' : ''), role: 'button'", page)
        self.assertNotIn("h('button', {class: 'row pkg'", page)
        self.assertIn("secondary('Add',", page)
        self.assertNotIn("pkg-edit", page)
        # Editing hides the Custom badge and the minus/handle tap
        # areas eat the row's padding and gap, so names keep room.
        self.assertIn("!b.builtin && !ui.pkgEditing && h('span', {class: 'badge'}, 'Custom')", page)
        self.assertIn(".pkg-minus { flex: none; width: 44px; height: 44px; margin: -8px -12px;", page)
        self.assertIn(".pkg-drag { flex: none; width: 44px; height: 44px; margin: -8px -12px;", page)
        self.assertNotIn("Built-in packages can be hidden and restored later.", page)
        self.assertNotIn("source(b) && h('div', {class: 'meta ellipsis'}", page)
        # Custom .ipa has no locked row here (Ann); it stays in the picker.
        self.assertIn("const shown = S.builds.filter(b => b.key !== 'custom');", page)
        self.assertNotIn("row pkg locked", page)
        # Ann: editing one's own package, then Edit and deleting it,
        # left its form behind and Save said it wasn't one she added.
        # Entering Edit closes the form, deleting the package being
        # edited closes it too, and Save on a gone package just says so.
        self.assertIn("if (ui.pkgEditing) ui.pkg = {open: false, editing: null", page)
        self.assertIn("if (ui.pkg.editing === b.key)", page)
        self.assertIn("toast('That package is gone.', true)", page)


# ---------------------------------------------------------------- the install run

class Session:
    udid, properties, direct = "00008140-TEST", {}, False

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
        patch(app_mod.App, "apple", lambda a, account=None: (None, gsa.Account()))
        patch(app_mod.App, "team", lambda a, apple: portal.Team("TEAM123456", "Test", "", True))
        patch(app_mod.App, "sign_in_handoff", lambda a, apple, team, cert: None)
        patch(catalog, "latest", lambda build, channel, ios: catalog.Release("0.6.2", "https://x", "v0.6.2"))
        patch(catalog, "download", lambda build, channel, release, dest, progress: self.ipa)
        cert = portal.DevCert(b"der", None, "SERIAL", "MID")
        patch(install, "shared", lambda ctx: install.Shared(cert, []))
        self.signed = []
        patch(install, "sign", lambda ctx, sh, ipa, build, rec, kept=None, own=None, reuse="": self.signed.append((ipa, build)) or install.Prepared(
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
        self.patch(install, "sign", lambda ctx, sh, ipa, build, rec, kept=None, own=None, reuse="": install.Prepared(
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

    def test_a_custom_ipa_with_a_place_left_can_reuse_an_uninstalled_app_id(self):
        # Ann: the question with a place left folds the uninstalled
        # ones under it too; picking one signs under its identifier
        # and takes no new place. The installed one isn't offered.
        siboot = app_mod.App()
        d = catalog.downloads_dir()
        os.makedirs(d, exist_ok=True)
        custom = os.path.join(d, "Custom.ipa")
        with open(custom, "wb") as f:
            f.write(ipa_bytes("com.example.mine"))
        siboot.set_custom(custom)
        cert = portal.DevCert(b"der", None, "SERIAL", "MID")
        ids = [portal.AppId("1", "cn.oily.gnoix.TEAM123456", "Gnoix", {}, 1900000000),
               portal.AppId("2", "com.installed.TEAM123456", "Installed", {}, 1900000000)]
        self.patch(install, "shared", lambda ctx: install.Shared(cert, list(ids)))
        self.patch(services, "installed_apps",
                   lambda s: [{"CFBundleIdentifier": "com.installed.TEAM123456"}])
        signed = []
        self.patch(install, "sign", lambda ctx, sh, ipa, build, rec, kept=None, own=None, reuse="":
                   signed.append(reuse) or install.Prepared(
                       ipa=ipa, source=ipa, bundle_id=reuse, original_id="com.example.mine", name="A",
                       version="1.0", build=None, expires=0, cert_serial="SERIAL", info={}, executable="",
                       sidestore_executable=None, reused=bool(reuse)))
        siboot.start_install()
        self.wait(siboot, lambda s: s["question"], "the App ID question")
        q = siboot.snapshot()["question"]
        self.assertEqual((q["kind"], q["title"], q["button"], q["full"]),
                         ("app_id", "Use an App ID?", "Install", False))
        self.assertIn("uses 1 of your 8 App IDs left this week", q["message"])
        self.assertEqual([a["name"] for a in q["reuse"]], ["Gnoix"])
        siboot.answer(q["id"], "cn.oily.gnoix.TEAM123456")
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        self.assertEqual(siboot.snapshot()["run"]["error"], "")
        self.assertEqual(signed, ["cn.oily.gnoix.TEAM123456"])
        self.assertTrue(install.installed()[0].reused)

    def custom(self, **extra):
        """An IPA of the user's, picked."""
        d = catalog.downloads_dir()
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, "Custom.part")
        make_ipa(path, [("Payload/A.app/Info.plist", info("com.example.mine", "A", extra), 0o644),
                        ("Payload/A.app/A", macho(0x8000), 0o755)])
        siboot = app_mod.App()
        siboot.set_custom(path)
        return siboot

    def test_an_app_made_for_a_newer_ios_stops_first(self):
        """iOS refused it only once it was signed and sent."""
        os.environ["SIBOOT_IOS"] = "26.3"
        self.addCleanup(os.environ.pop, "SIBOOT_IOS", None)
        asked = []
        self.patch(app_mod.App, "device", lambda a: asked.append("device") or Session())
        self.patch(app_mod.App, "apple", lambda a, account=None: asked.append("apple") or (None, gsa.Account()))
        siboot = self.custom(MinimumOSVersion="27.0")
        siboot.start_install()
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        run = siboot.snapshot()["run"]
        self.assertEqual(run["error"], "A needs iOS 27.0 or later. This iPhone runs iOS 26.")
        self.assertEqual(({s["state"] for s in run["steps"]}, asked), ({"pending"}, []))
        # The kernel is sure of the first number only: the iPhone itself says the rest once it's connected.
        siboot = self.custom(MinimumOSVersion="26.4")
        siboot.i["device"]["ios"] = "26.3.1"
        siboot.start_install()
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        run = siboot.snapshot()["run"]
        self.assertEqual(run["error"], "A needs iOS 26.4 or later. This iPhone runs iOS 26.3.1.")
        self.assertEqual(({s["key"]: s["state"] for s in run["steps"]}["connect"], asked), ("failed", ["device"]))
        # Madeira needs iOS 26; what an app doesn't say stops nothing.
        self.assertIsNone(catalog.ios_problem("Madeira", "26.3", "26"))
        self.assertIsNone(catalog.ios_problem("A", "17.4"))
        self.assertIsNone(catalog.ios_problem("A", "", "18.0"))
        self.assertIsNone(catalog.ios_problem("A", "18.6", "18.7", major=True))
        os.environ["SIBOOT_IOS"] = "18.6"
        siboot = app_mod.App()
        siboot.choose_build(catalog.MADEIRA, catalog.NIGHTLY)
        siboot.start_install()
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        self.assertEqual(siboot.snapshot()["run"]["error"],
                         "Madeira needs iOS 26 or later. This iPhone runs iOS 18.")

    def test_a_fourth_app_and_the_signed_copy(self):
        """iOS refuses a fourth app: what to do about it. However the install
        stops, its signed copy (as big as the app) goes."""
        real = self.saved[(install, "install")]
        signed = install.sign

        def sign(*a):
            with open(install.signed_path(), "wb") as f:
                f.write(b"signed")
            return signed(*a)

        def refuse(message):
            def service(session, path, status):
                raise services.ServiceError(message)
            self.patch(services, "install", service)

        self.patch(install, "sign", sign)
        self.patch(install, "install", real)
        for message, title in (("ApplicationVerificationFailed: This device has reached the maximum number of "
                                "installed apps using a free developer profile", "Three sideloaded apps already"),
                               ("PackageInspectionFailed", None)):
            refuse(message)
            siboot = app_mod.App()
            siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
            siboot.start_install()
            self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
            run = siboot.snapshot()["run"]
            self.assertEqual((run["guide"] or {}).get("title"), title)
            if title:
                self.assertEqual((run["error"], run["guide"]["action"]), (
                    "iOS allows three apps signed with a free Apple ID on an iPhone at a time, and it refused a "
                    "fourth.", ["Show sideloaded apps", "#tools/apps"]))
            with open(self.ipa, "wb") as f:         # install.install removed it: here it's the stand-in's signed IPA
                f.write(ipa_bytes("com.SideStore.SideStore"))
            self.assertFalse(os.path.exists(install.signed_path()))
        # The iPhone went away before the install.
        self.patch(app_mod.App, "device", lambda a, n=iter((1, 0)): Session() if next(n) else (_ for _ in ()).throw(
            app_mod.session_mod.OpenError("no answer")))
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        self.assertIn("was lost before installing", siboot.snapshot()["run"]["error"])
        self.assertFalse(os.path.exists(install.signed_path()))

    def pausing(self, direct=False, on=True):
        """An install with Pause to switch VPNs, over the loopback (`on` when
        it starts) or with no VPN: what it does, in order."""
        state.save_settings({"pause_for_vpn": True})
        self.addCleanup(state.save_settings, {"pause_for_vpn": False})
        self.patch(netinfo, "run_ifconfig", lambda: ("lo0: flags=8049<UP,LOOPBACK>\n\tinet 127.0.0.1\n"
                                                     "en0: flags=8863<UP>\n\tinet 192.168.1.20\n\tstatus: active\n",
                                                     "test"))
        self.did, self.loopback = [], {"on": on}
        self.patch(app_mod.session_mod, "vpn_up", lambda tries=2, quiet=False: self.loopback["on"])
        self.patch(app_mod.session_mod, "route", lambda: None if self.loopback["on"] else app_mod.session_mod.NO_VPN)

        def did(owner, name, what):
            was = getattr(owner, name)
            self.patch(owner, name, lambda *a, **k: self.did.append(what) or was(*a, **k))

        session = Session()
        session.direct = direct

        def device(a):
            if not direct:
                a.ensure_loopback()
            self.did.append("device")
            return session

        self.patch(app_mod.App, "device", device)
        did(app_mod.App, "apple", "sign in")
        did(catalog, "download", "download")
        did(install, "sign", "sign")
        did(install, "install", "install")
        siboot = app_mod.App()
        siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        siboot.start_install()
        return siboot

    def test_pause_to_switch_vpns(self):
        """For where Apple is only reached through another VPN, and iOS runs
        one at a time (SideInstaller #211)."""
        siboot = self.pausing(on=False)
        # Loopback first, without an early download: the user's own VPN comes later.
        self.wait(siboot, lambda s: s["question"] and s["question"]["kind"] == "loopback", "Turn on Loopback")
        self.assertEqual(self.did, [])
        self.loopback["on"] = True
        self.wait(siboot, lambda s: s["question"] and s["question"]["kind"] == "guide", "Switch to your VPN")
        s = siboot.snapshot()
        q = s["question"]
        self.assertEqual((q["title"], q["button"]), ("Switch to your VPN", "Continue"))
        self.assertEqual(q["steps"][1], "Come back to a-Shell and tap Continue. siboot V asks for Loopback again when "
                                        "it's time to install.")
        self.assertEqual({x["key"]: x["state"] for x in s["run"]["steps"]}["signin"], "waiting")
        self.assertEqual(self.did, ["device"])
        # iOS turns Loopback off as the other VPN comes on: Apple's part goes over that one.
        self.loopback["on"] = False
        siboot.answer(q["id"], True)
        self.wait(siboot, lambda s: s["question"] and s["question"]["kind"] == "loopback", "Turn on Loopback again")
        self.assertEqual(self.did, ["device", "sign in", "download", "sign"])
        self.assertEqual({x["key"]: x["state"] for x in siboot.snapshot()["run"]["steps"]}["install"], "waiting")
        self.loopback["on"] = True
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        self.assertEqual((siboot.snapshot()["run"]["error"], self.did[4:]), ("", ["device", "install"]))

    def test_no_pause_where_no_vpn_is_needed(self):
        siboot = self.pausing(direct=True)
        self.wait(siboot, lambda s: s["question"] or not s["run"]["running"], "the run's end")
        self.assertEqual((siboot.snapshot()["question"], siboot.snapshot()["run"]["error"]), (None, ""))
        self.assertEqual(self.did, ["device", "sign in", "download", "sign", "device", "install"])

    def test_the_pause_cancelled(self):
        siboot = self.pausing()
        self.wait(siboot, lambda s: s["question"], "Switch to your VPN")
        siboot.answer(siboot.snapshot()["question"]["id"], None)
        self.wait(siboot, lambda s: not s["run"]["running"], "the run's end")
        run = siboot.snapshot()["run"]
        self.assertEqual((run["error"], self.did), ("Install cancelled.", ["device"]))
        self.assertEqual({x["key"]: x["state"] for x in run["steps"]}["signin"], "pending")
        # Off, it's never asked.
        state.save_settings({"pause_for_vpn": False})
        self.assertFalse(siboot.pauses_for_vpn())

    def test_cancel_while_a_popup_waits(self):
        self.patch(app_mod.App, "apple", lambda a, account=None: a.ask("signin", "Sign in") or (_ for _ in ()).throw(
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
        patch(app_mod.App, "apple", lambda a, account=None: (None, gsa.Account()))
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
        self.signs = "slow"
        patch(install, "sign", lambda ctx, sh, ipa, build, rec, kept=None, own=None, reuse="": self.signed.append(ipa) or install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.example.%s.TEAM123456" % self.signs, original_id="com.example.slow", name="Slow",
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
            snap = siboot.snapshot()
            t = snap["task"]
            if t and not t["running"]:
                return t
            if t is None and snap["error_popup"]:
                return {"error": snap["error_popup"]["error"], "result": ""}
            time.sleep(0.05)
        self.fail("the task didn't end")

    def test_refresh_all(self):
        siboot = app_mod.App()
        t = self.task(siboot, "apps", lambda a: a.refresh())
        self.assertEqual((t["error"], t["result"]), ("", "Full refresh done."))
        self.assertEqual(len(self.profiles), 1, "the quick refresh: a new profile, nothing signed")
        self.assertEqual(len(self.signed), 1, "the other one signed again from its IPA")
        kept = {e.bundle_id: e for e in install.installed()}
        self.assertNotIn("com.example.gone.TEAM123456", kept, "an app gone from the iPhone is forgotten")
        self.assertEqual(kept["com.example.quick.TEAM123456"].expires, 1893553445)
        self.assertEqual(kept["com.example.slow.TEAM123456"].cert_serial, "SERIAL")
        apps = {a["bundle_id"]: a for a in siboot.snapshot()["apps"]}
        self.assertEqual(sorted(apps), ["com.example.quick.TEAM123456", "com.example.slow.TEAM123456"])
        self.assertEqual({a["name"]: len(a["profiles"]) for a in apps.values()}, {"Quick": 1, "Slow": 0})
        self.assertEqual(apps["com.example.quick.TEAM123456"]["expires"], 1893553445)
        self.assertTrue(apps["com.example.quick.TEAM123456"]["by_siboot"])

    def test_a_refresh_that_loses_apple_says_it_once(self):
        """The apps left need Apple too: they aren't tried one after another."""
        tried = []
        self.patch(services, "profiles", lambda s: [])

        def profile(team, app):
            tried.append(app.identifier)
            raise portal.Lost("connection reset")

        self.fake.profile = profile
        self.fake.app_ids = lambda team: [portal.AppId("A", "com.example.%s.TEAM123456" % n, n, {}, 0)
                                          for n in ("quick", "slow")]
        entries = install.installed()
        for e in entries:
            e.cert_serial = "SERIAL"
        install.save(entries)
        t = self.task(app_mod.App(), "apps", lambda a: a.refresh())
        self.assertEqual(tried, ["com.example.quick.TEAM123456"])
        self.assertTrue(t["error"].startswith("Refreshed 0 of 2. siboot V lost the connection to Apple while refreshing "
                                              "Quick."), t["error"])
        self.assertEqual(t["error"].count("lost the connection"), 1)

    def test_what_a_new_profile_must_be(self):
        """The quick refresh installs only one the app keeps running with
        (SideInstaller 2.7.0's ProfileRefresh); any other app is signed again."""
        app, at = "com.example.quick.TEAM123456", 1800000000
        when = lambda days: datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=at, days=days)
        rights = {"application-identifier": "TEAM123456." + app, "get-task-allow": True,
                  "com.apple.security.application-groups": ["group.a"]}

        def made(days=7, devices=("00008140-TEST",), **extra):
            return dict({"ExpirationDate": when(days), "ProvisionedDevices": list(devices),
                         "Entitlements": dict(rights)}, **extra)

        problem = lambda old, new: install.replacement_problem(old, new, app, "00008140-test", at)
        self.assertIsNone(problem(made(2), made()))
        self.assertIsNone(problem(None, made()), "the one it runs under isn't known")
        self.assertIsNone(problem(made(9), made()), "signing again would get the same one")
        more = dict(rights, **{"com.apple.security.application-groups": ["group.a", "group.b"], "new": True})
        self.assertIsNone(problem(made(2), made(Entitlements=more)))
        self.assertEqual(problem(made(2), made(-1)), "the new profile has run out already")
        self.assertEqual(problem(made(2), made(devices=["OTHER"])), "the new profile doesn't list this iPhone")
        self.assertIsNone(problem(made(2), made(devices=[], ProvisionsAllDevices=True)))
        self.assertEqual(problem(made(2), made(Entitlements=dict(rights, **{
            "application-identifier": "TEAM123456.com.example.other"}))), "the new profile is for another App ID")
        self.assertEqual(problem(made(2, Entitlements=more), made()),
                         "the new profile doesn't grant com.apple.security.application-groups as the current one does")
        self.assertEqual(problem(made(2, Entitlements=dict(rights, **{"com.apple.developer.kernel.increased-memory-"
                                                                      "limit": True})), made()),
                         "the new profile doesn't grant com.apple.developer.kernel.increased-memory-limit as the "
                         "current one does")

    def test_an_app_whose_rights_changed_is_signed_again(self):
        """Its App ID lost Increased Memory Limit since: the profile alone
        would leave an app iOS stops opening."""
        now = self.fake.profile
        had = plistlib.loads(now("TEAM123456", self.fake.app_ids("TEAM123456")[0])[8:-8])
        had["Entitlements"]["com.apple.developer.kernel.increased-memory-limit"] = True
        self.patch(services, "profiles", lambda s: [b"<junk", b"x" + plistlib.dumps(had) + b"y"])
        siboot = app_mod.App()
        t = self.task(siboot, "apps", lambda a: a.refresh("com.example.quick.TEAM123456"))
        self.assertEqual((self.profiles, self.signed), ([], []))
        self.assertIn("its IPA is gone", t["error"])
        entries = install.installed()
        entries[0].ipa, self.signs = entries[1].ipa, "quick"
        install.save(entries)
        t = self.task(siboot, "apps", lambda a: a.refresh("com.example.quick.TEAM123456"))
        self.assertEqual((t["error"], len(self.profiles), len(self.signed)), ("", 0, 1))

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
        self.assertEqual(self.command("refresh"), (0, "Full refresh done.\n"))
        self.assertEqual(self.command("refresh", "com.example.quick.TEAM123456"), (0, "Quick refresh done.\n"))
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
        self.assertEqual(self.command("refresh"), (1, "Can't refresh: Which team signs? needs an answer on siboot V's "
                                                      "page. Type sibootv, then refresh from My apps.\n"))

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
            self.assertEqual(self.command("refresh", "com.example.quick.TEAM123456"), (0, "Quick refresh done.\n"))
            self.assertEqual(siboot.snapshot()["task"]["result"], "Quick refresh done.")
            # Typed in siboot's own window: the same refresh, answered there too.
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertTrue(main.typed(main.Running(port, key), "siboot refresh"))
            self.assertEqual(out.getvalue(), "Full refresh done.\n")
        finally:
            server.stop()
            os.remove(state.path("running"))

    def test_one_app_without_its_ipa(self):
        os.remove(install.installed()[1].ipa)
        siboot = app_mod.App()
        t = self.task(siboot, "apps", lambda a: a.refresh("com.example.slow.TEAM123456"))
        self.assertEqual(t["error"], "Refreshed 0 of 1. Slow: Slow: its IPA is gone; install it again from the Install tab")
        t = self.task(siboot, "apps", lambda a: a.refresh("com.not.mine"))
        self.assertIn("siboot V didn't install this app", t["error"])

    def test_sidestores_certificate(self):
        password = "pw"
        data = p12.pkcs12(self.cert.der, self.cert.key, password, "SideStore")
        self.fake.certificate_list = lambda team, key=None: [portal.CertSummary("SERIALX", "SideStore", 0, True)]
        self.fake.certificate_with_key = lambda team, key: portal.Portal.certificate_with_key(self.fake, team, key)
        self.patch(portal, "signs_with", lambda key, home: False)
        used = []
        self.patch(portal, "use_key", lambda key, home: used.append(key))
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
        self.assertEqual(siboot.snapshot()["task"]["result"], "siboot V now signs with “SideStore”.")
        self.assertEqual(len(used), 1)
        with self.assertRaises(app_mod.Failure) as e:
            siboot.use_certificate(data, "wrong")
        self.assertIn("didn't open", str(e.exception))

    def sidestore_answer(self, data, password):
        """use_certificate as the /certificate link runs it: the popup's
        message, then the task's result once it's said yes to."""
        self.fake.certificate_list = lambda team, key=None: [portal.CertSummary("SERIALX", "SideStore", 0, True)]
        self.fake.certificate_with_key = lambda team, key: portal.Portal.certificate_with_key(self.fake, team, key)
        self.patch(portal, "signs_with", lambda key, home: False)
        self.patch(portal, "use_key", lambda key, home: None)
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
        self.assertEqual(self.sidestore_answer(data, "3A1F2C4B-MACHINE"), "siboot V now signs with “SideStore”.")
        self.assertNotIn("certificates", [c[0] for c in self.fake.calls])

    def test_sidestores_certificate_with_another_certificates_id(self):
        """An archive whose password is the machine identifier (or serial)
        of one of the team's certificates, not the one SideStore sent."""
        for field, value in (("machineId", "OTHER-MACHINE-ID"), ("serialNumber", "5A3C9F01D2E4B6A8")):
            self.fake.listed = [{"machineId": "SENT-ID", "serialNumber": "1111"}, {field: value}]
            data = p12.pkcs12(self.cert.der, self.cert.key, value, "SideStore")
            self.assertEqual(self.sidestore_answer(data, "SENT-ID"), "siboot V now signs with “SideStore”.")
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
        self.assertEqual((t["result"], written), ("Written to Feather. Reopen it to use it.",
                                                  [("Feather", "com.example.feather")]))
        asked = []
        self.patch(services, "developer_mode", lambda s: False)
        self.patch(services, "developer_mode_request", lambda s, action: asked.append(action))
        t = self.task(siboot, "settings", lambda a: a.developer_mode(False))
        self.assertEqual((t["result"], asked), ("Developer Mode is now in Settings › Privacy & Security.",
                                                [services.SHOW_DEVELOPER_MODE]))
        t = self.task(siboot, "settings", lambda a: a.developer_mode(True))
        self.assertEqual((t["result"], asked[-1]), ("", services.TURN_ON_DEVELOPER_MODE))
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
        self.assertEqual(t["error"], "Couldn't write into Ksign: the app's Documents can't be reached. The pairing "
                         "file went into Feather (com.a.feather), Feather (com.b.feather).")
        self.assertEqual(written, ["com.a.feather", "com.b.feather"])
        # One copy alone, named by its bundle ID; and one app that can't take it.
        t = self.task(siboot, "pairing", lambda a: a.write_pairing("com.b.feather"))
        self.assertEqual(t["result"], "Written to Feather (com.b.feather). Reopen it to use it.")
        t = self.task(siboot, "pairing", lambda a: a.write_pairing("com.ksign"))
        self.assertEqual(t["error"], "Couldn't write into Ksign: the app's Documents can't be reached.")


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
        self.patch(app_mod.App, "apple", lambda a, account=None: (None, gsa.Account()))
        self.patch(app_mod.App, "team", lambda a, apple: portal.Team("TEAM123456", "Test", "", True))
        self.patch(app_mod.App, "sign_in_handoff", lambda a, apple, team, cert: None)
        self.patch(catalog, "latest", lambda build, channel, ios: catalog.Release("0.6.2", "https://x", "v0.6.2"))
        self.patch(catalog, "download", lambda build, channel, release, dest, progress: self.ipa)
        self.patch(install, "shared", lambda ctx: install.Shared(portal.DevCert(b"der", None, "SERIAL", "MID"), []))
        self.patch(install, "sign", lambda ctx, sh, ipa, build, rec, kept=None, own=None, reuse="": install.Prepared(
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
        siboot, lines = app_mod.App(), []
        self.patch(app_mod, "log", lines.append)
        self.assertTrue(siboot.spawn_task("apps", "Reading the iPhone", lambda a: a.device(), quiet=True))
        for _ in range(200):
            if not siboot.busy():
                break
            time.sleep(0.05)
        self.assertIsNone(siboot.snapshot()["task"])
        self.assertTrue(any("Loopback isn't on" in line for line in lines), lines)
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
        self.assertEqual(self.seen[-1][2], "The connection siboot V kept has closed, so it needs a new one.")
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
        for cmd in ("sibootv refresh", "sibootv openjit APP", "sibootv openjit lc APP"):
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
        reply = {"api/action": {"ok": True}, "api/state?command": {"task": {"running": False, "result": "Emu runs with JIT."}}}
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
        self.assertEqual(siboot.snapshot()["settings"], dict(state.DEFAULTS, jit_scripts={"com.example.app": "geode"}))

    def test_the_launch_carries_the_arguments(self):
        sent = {}
        apps = jit.AppService.__new__(jit.AppService)
        apps.invoke = lambda feature, body, what: sent.update(body=body) or {"processToken": {"processIdentifier": 7}}
        self.assertEqual(apps.launch("com.kdt.livecontainer", True, ["-selected", "Emu.app"]), 7)
        self.assertEqual(sent["body"]["options"]["arguments"], ["-selected", "Emu.app"])
        apps.launch("com.example.app", False)
        self.assertEqual(sent["body"]["options"]["arguments"], [])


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

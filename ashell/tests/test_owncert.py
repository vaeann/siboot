"""Tools › Certificates: a certificate and profile of the user's own, read,
refused where iOS would refuse what they sign, kept, and signed with instead
of the Apple ID. The certificates are made here; no Apple ID, no device."""

import base64
import datetime
import io
import os
import plistlib
import sys
import time
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from helpers import blob_at, macho, make_ipa, scratch  # noqa: E402
from test_tools import Case  # noqa: E402

from siboot import app as app_mod, catalog, crypto, install, owncert  # noqa: E402
from siboot.device import services  # noqa: E402

UDID = "00008140-0011223344556677"
DAY = datetime.timedelta(days=1)
NOW = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0, tzinfo=None)
GROUPS = "com.apple.security.application-groups"


def name(common, unit="", organization=""):
    parts = [(NameOID.COMMON_NAME, common), (NameOID.ORGANIZATIONAL_UNIT_NAME, unit),
             (NameOID.ORGANIZATION_NAME, organization)]
    return x509.Name([x509.NameAttribute(oid, v) for oid, v in parts if v])


ISSUER_KEY, KEY = crypto.rsa_generate(2048), crypto.rsa_generate(2048)
ISSUER = name("Test Worldwide Developer Relations", "G9")


def certificate(subject, key, days=300, serial=0x0ABC, issuer=ISSUER):
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
            .serial_number(serial).not_valid_before(NOW - 400 * DAY).not_valid_after(NOW + days * DAY)
            .sign(ISSUER_KEY, hashes.SHA256(), crypto.BACKEND))


ISSUED_BY = certificate(ISSUER, ISSUER_KEY, 3000)
LEAF = certificate(name("Apple Distribution: Ann (CERTTEAM12)", "CERTTEAM12", "Ann Ltd"), KEY)
der = lambda cert: cert.public_bytes(serialization.Encoding.DER)


def archive(password="secret", cert=LEAF, issuers=(ISSUED_BY,)):
    lock = serialization.BestAvailableEncryption(password.encode()) if password else serialization.NoEncryption()
    return pkcs12.serialize_key_and_certificates(b"me", KEY, cert, list(issuers) or None, lock)


def profile(app_id="PREFIX1234.*", days=200, devices=(UDID,), entitlements=None, without=(), **more):
    rights = {"application-identifier": app_id, "com.apple.developer.team-identifier": "TEAM123456",
              "keychain-access-groups": ["PREFIX1234.*"]}
    p = {"Name": "Ann's profile", "TeamName": "Ann", "TeamIdentifier": ["TEAM123456"], "Platform": ["iOS"],
         "ApplicationIdentifierPrefix": ["PREFIX1234"], "CreationDate": NOW - DAY, "ExpirationDate": NOW + days * DAY,
         "ProvisionedDevices": list(devices), "DeveloperCertificates": [der(LEAF)],
         "Entitlements": dict(rights, **(entitlements or {}))}
    p.update(more)
    return b"0\x82cms" + plistlib.dumps({k: v for k, v in p.items() if k not in without}) + b"signature"


def pair(**kw):
    return owncert.inspect(archive(), ["secret"], profile(**kw))


def zipped(**files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for path, data in files.items():
            z.writestr(path.replace("__", "/").replace("_", "."), data)
    return out.getvalue()


class Pairs(unittest.TestCase):
    def test_what_a_pair_says(self):
        p = pair()
        self.assertEqual((p.name, p.cert_team, p.developer(), p.serial, p.profile_name, p.team),
                         ("Apple Distribution: Ann (CERTTEAM12)", "CERTTEAM12", "Ann Ltd", "ABC", "Ann's profile",
                          "TEAM123456"))
        day = lambda d: int((NOW + d * DAY).replace(tzinfo=datetime.timezone.utc).timestamp())
        self.assertEqual(p.expires, day(200))
        self.assertEqual(pair(days=500).expires, day(300), "whichever runs out first")
        self.assertTrue(p.covers(UDID.lower()) and not p.covers("OTHER"))
        self.assertEqual(p.chain(), [der(ISSUED_BY)])

    def test_the_kind_follows_the_devices_and_debugging(self):
        debug = {"get-task-allow": True}
        self.assertEqual(pair().kind, owncert.ADHOC)
        self.assertEqual(pair(entitlements=debug).kind, owncert.DEVELOPMENT)
        everyone = pair(without=["ProvisionedDevices"], ProvisionsAllDevices=True)
        self.assertEqual((everyone.kind, everyone.covers("ANY")), (owncert.ENTERPRISE, True))
        self.assertTrue(everyone.needs_trust())
        self.assertFalse(pair().needs_trust() or pair(entitlements=debug).needs_trust())
        self.assertTrue(pair(entitlements=debug, days=6).needs_trust(), "a free Apple ID's")

    def test_refuses_what_ios_wouldnt_install(self):
        def why(archived=None, **kw):
            with self.assertRaises(owncert.CertificateError) as e:
                owncert.inspect(archived or archive(), ["secret"], profile(**kw))
            return str(e.exception)

        self.assertIn("wasn't made for this certificate", why(DeveloperCertificates=[b"another"]))
        self.assertIn("App Store profile", why(without=["ProvisionedDevices"]))
        self.assertIn("isn't for iOS", why(Platform=["OSX"]))
        self.assertIn("profile has expired", why(days=-1))
        old = certificate(name("Old"), KEY, days=-2)
        self.assertEqual("This certificate has expired.", why(archive(cert=old), DeveloperCertificates=[der(old)]))
        self.assertIn("can't tell who issued", why(archive(issuers=())))
        self.assertIn("names no team or App ID", why(entitlements={"application-identifier": "x"}))
        with self.assertRaises(owncert.CertificateError) as e:
            owncert.inspect(archive(), ["secret"], b"nothing")
        self.assertIn("isn't a provisioning profile", str(e.exception))
        with self.assertRaises(owncert.CertificateError) as e:
            owncert.inspect(b"nothing", ["secret"], profile())
        self.assertEqual(str(e.exception), "That isn't a .p12 certificate.")

    def test_a_wrong_password_is_told_apart(self):
        with self.assertRaises(owncert.WrongPassword):
            owncert.inspect(archive(), ["no", ""], profile())
        self.assertEqual(owncert.inspect(archive(), ["no", "", "secret"], profile()).serial, "ABC")
        self.assertEqual(owncert.inspect(archive(""), [""], profile()).serial, "ABC")

    def test_the_identifier_an_app_gets(self):
        self.assertEqual(pair().identifier("com.a.app"), "com.a.app")
        under = pair(app_id="PREFIX1234.com.ann.*")
        self.assertEqual([under.identifier(i) for i in ("com.a.app", "com.ann.app", "com.ann.")],
                         ["com.ann.com.a.app", "com.ann.app", "com.ann.com.ann."])
        self.assertEqual(pair(app_id="PREFIX1234.com.ann.one").identifier("com.a.app"), "com.a.app")

    def test_sidestore_needs_a_group_it_knows(self):
        granted = lambda v: pair(entitlements={GROUPS: v}).signs_sidestore()
        self.assertFalse(pair().signs_sidestore() or granted([]) or granted(["group.com.ann"]))
        self.assertTrue(granted(["group.com.SideStore.SideStore.TEAM123456"]) and granted(["TEAM123456.*"]) and granted("*"))


class Files(unittest.TestCase):
    def test_what_was_picked(self):
        p12, prov = archive(), profile()
        self.assertEqual(owncert.sort_files([("a.p12", p12)]), (p12, None, []))
        self.assertEqual(owncert.sort_files([("a.mobileprovision", prov), ("b.pfx", p12)]), (p12, prov, []))
        self.assertEqual(owncert.sort_files([("download", prov), ("download-1", p12)]), (p12, prov, []))

    def test_a_sellers_zip(self):
        p12, prov = archive(), profile()
        z = zipped(**{"__MACOSX__._cert_p12": b"x", "Ann__cert_p12": p12, "Ann__cert_mobileprovision": prov,
                      "Ann__readme_txt": "Thanks!\r\nP12 Password is: “secret”\r\n".encode()})
        self.assertEqual(owncert.sort_files([("Ann.zip", z)]), (p12, prov, ["secret"]))
        for data in (zipped(cert_p12=p12), b"PK\x03\x04broken"):
            with self.assertRaises(owncert.CertificateError) as e:
                owncert.sort_files([("a.zip", data)])
            self.assertEqual(str(e.exception), owncert.NOT_A_PAIR)

    def test_the_password_a_readme_names(self):
        for text, said in (("Password: abc", "abc"), ("password = `a b`", "a b"), ("  Certificate password is x\n", "x"),
                           ("The password is on the box", None), ("Passwords: x", None), ("", None)):
            self.assertEqual(owncert.password_in(text), said, text)


    def sign(self, own, files):
        src = os.path.join(scratch("in"), "in.ipa")
        make_ipa(src, files)
        ctx = install.Context(None, None, UDID, "Test", None, lambda t: None, lambda t, p: None)
        prepared = install.sign(ctx, None, src, None, None, None, own)
        with zipfile.ZipFile(prepared.ipa) as z:
            return prepared, {n.split("/", 2)[-1]: z.read(n) for n in z.namelist()}

    def app(self, identifier, executable="A", inside=()):
        info = lambda i, x: plistlib.dumps({"CFBundleIdentifier": i, "CFBundleExecutable": x, "CFBundleName": x,
                                            "CFBundleShortVersionString": "1.0"})
        files = [("Payload/A.app/Info.plist", info(identifier, executable), 0o644),
                 ("Payload/A.app/" + executable, macho(0x8000), 0o755)]
        for path, i in inside:
            files += [("Payload/A.app/%s/Info.plist" % path, info(i, "X"), 0o644),
                      ("Payload/A.app/%s/X" % path, macho(0x8000), 0o755)]
        return files

    rights = staticmethod(lambda signed: plistlib.loads(blob_at(signed, 5)[8:]))

    def test_a_wildcard_names_each_bundle(self):
        own = pair()
        done, out = self.sign(own, self.app("com.a", inside=[("PlugIns/W.appex", "com.a.widget")]))
        self.assertEqual((done.bundle_id, done.expires, done.cert_serial), ("com.a", own.expires, "ABC"))
        self.assertEqual(plistlib.loads(out["PlugIns/W.appex/Info.plist"])["CFBundleIdentifier"], "com.a.widget")
        self.assertEqual(self.rights(out["A"])["application-identifier"], "PREFIX1234.com.a")
        self.assertEqual(self.rights(out["PlugIns/W.appex/X"])["application-identifier"], "PREFIX1234.com.a.widget")
        self.assertEqual(out["embedded.mobileprovision"], own.der)
        self.assertEqual(out["PlugIns/W.appex/embedded.mobileprovision"], own.der)
        code = blob_at(out["A"], 0)
        self.assertIn(b"CERTTEAM12\0", code, "the team is the certificate's")
        self.assertIn(der(ISSUED_BY), blob_at(out["A"], 0x10000), "its issuer goes with it")

    def test_one_app_id_signs_any_app(self):
        own = pair(app_id="PREFIX1234.com.ann.one")
        done, out = self.sign(own, self.app("com.a", inside=[("PlugIns/W.appex", "com.a.widget")]))
        self.assertEqual(done.bundle_id, "com.a")
        self.assertEqual({self.rights(out[x])["application-identifier"] for x in ("A", "PlugIns/W.appex/X")},
                         {"PREFIX1234.com.ann.one"})

    def test_a_store_gets_the_profiles_groups_but_no_certificate(self):
        granted = ["group.com.SideStore.SideStore.X", "group.b"]
        done, out = self.sign(pair(entitlements={GROUPS: granted}), self.app("com.rileytestut.AltStore"))
        said = plistlib.loads(out["Info.plist"])
        self.assertEqual((done.build, said["ALTAppGroups"], said["ALTDeviceID"]), (catalog.ALTSTORE, granted, UDID))
        self.assertFalse("ALTCertificateID" in said or "ALTCertificate.p12" in out or "ALTPairingFile.dat" in out)

    def test_livecontainers_keychains(self):
        groups = lambda **kw: self.rights(self.sign(pair(**kw), self.app("com.kdt.livecontainer"))[1]["A"])[
            "keychain-access-groups"]
        self.assertEqual(groups()[:2] + [len(groups())],
                         ["PREFIX1234.com.kdt.livecontainer.shared", "PREFIX1234.com.kdt.livecontainer.shared.1", 128])
        own = ["PREFIX1234.com.ann.one"]
        self.assertEqual(groups(entitlements={"keychain-access-groups": own}), own)


class Page(Case):
    def file(self, name, data):
        return {"name": name, "data": base64.b64encode(data).decode()}

    def imports(self, password="", **files):
        return self.act("signing_import", password=password,
                        files=[self.file(n.replace("_", "."), d) for n, d in files.items()])

    def signing(self):
        s = self.siboot.snapshot()
        return s["settings"]["signing_certificate"], s["signing"]

    def test_importing_one_file_at_a_time(self):
        """Then its password, tried with none first."""
        p12, prov = archive(), profile()
        self.assertEqual(self.imports(a_p12=p12), {"ok": True, "needs": "profile"})
        self.assertEqual(self.imports(a_mobileprovision=prov), {"ok": True, "needs": "certificate"})
        self.assertEqual(self.imports(a_p12=p12, a_mobileprovision=prov), {"ok": True, "password": ""})
        self.assertEqual(self.imports("no", a_p12=p12, a_mobileprovision=prov),
                         {"ok": True, "password": "That password doesn't open the .p12 file."})
        self.assertEqual(self.signing(), ("", []))
        title = lambda: self.siboot.snapshot()["run"]["steps"][3]["title"]
        self.assertEqual(title(), "Sign in to Apple ID")
        self.assertEqual(self.imports("secret", a_p12=p12, a_mobileprovision=prov), {"ok": True})
        chosen, [c] = self.signing()
        self.assertEqual((c["id"], c["name"], c["kind"], c["team"], c["here"]),
                         (chosen, "Ann's profile", "Ad Hoc", "Ann (TEA****456)", None))
        self.assertEqual(title(), "Use your certificate")
        self.siboot.i["device"]["udid"] = "OTHER"
        self.assertIs(self.signing()[1][0]["here"], False)
        with open(owncert._path(chosen), "rb") as f:
            self.assertNotIn(b"secret", f.read(), "the password isn't kept")
        self.assertEqual(os.stat(owncert._path(chosen)).st_mode & 0o777, 0o600)

    def test_a_zip_says_its_password(self):
        z = zipped(a_p12=archive(), a_mobileprovision=profile(), r_txt=b"password: secret")
        self.assertEqual(self.imports(a_zip=z), {"ok": True})
        bad = self.imports(a_p12=archive(), a_mobileprovision=profile(days=-1), password="secret")
        self.assertEqual(bad, {"ok": False, "message": "This provisioning profile has expired."})

    def test_a_renewed_profile_takes_the_old_ones_place(self):
        first = owncert.keep(pair(days=5)) or self.signing()[0]
        owncert.keep(pair(days=250, Name="Renewed"))
        chosen, [c] = self.signing()
        self.assertEqual((chosen, c["name"]), (first, "Renewed"))
        owncert.keep(pair(app_id="PREFIX1234.com.ann.one"))
        self.assertEqual(len(self.signing()[1]), 2)
        self.act("signing_choose", id=first)
        self.assertEqual(self.signing()[0], first)
        self.act("signing_remove", id=first)
        self.assertEqual((self.signing()[0], len(self.signing()[1])), ("", 1))
        self.assertFalse(self.act("signing_choose", id=first)["ok"])


    def test_a_certificate_that_cant_sign_stops_the_install(self):
        def stopped(build=catalog.SIDEINSTALLER):
            self.act("choose", build=build, channel=catalog.STABLE)
            self.act("install")
            self.until(lambda: not self.siboot.busy(), "the install's end")
            run = self.siboot.snapshot()["run"]
            return run["error"], (run["guide"] or {}).get("action")

        self.patch(app_mod.catalog, "ios_problem", lambda *a, **kw: None)
        owncert.keep(pair())
        self.siboot.i["device"]["udid"] = "OTHER"
        error, action = stopped()
        self.assertIn("“Ann's profile” doesn't list this iPhone (OTHER)", error)
        self.assertEqual(action, ["Open Tools › Certificates", "#tools/certs"])
        self.siboot.i["device"]["udid"] = UDID
        self.assertIn("no SideStore app group", stopped(catalog.SIDESTORE)[0])
        self.patch(install, "now", lambda: int(time.time()) + 201 * 86400)
        self.assertIn("“Ann's profile” has run out", stopped()[0])


class Refresh(Case):
    """Apps signed with an imported certificate, refreshed without Apple."""

    def setUp(self):
        super().setUp()
        self.patch(app_mod.App, "apple", lambda a, account=None: self.fail("Apple was asked"))
        self.patch(app_mod.App, "device_for_tool", lambda a: "session")
        self.siboot.i["device"].update(udid=UDID, paired=True)
        self.on_iphone, self.given, self.signed = [], [], []
        self.patch(services, "installed_apps", lambda s: [{"CFBundleIdentifier": "com.a"}])
        self.patch(services, "profiles", lambda s: self.on_iphone)
        self.patch(services, "install_profile", lambda s, p: self.given.append(p))
        self.patch(app_mod.App, "load_apps", lambda a: "")
        self.patch(install, "install", lambda session, prepared, status: None)
        self.ipa = os.path.join(scratch("kept"), "a.ipa")
        make_ipa(self.ipa, [("Payload/A.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "com.a", "CFBundleExecutable": "A", "CFBundleName": "A"}), 0o644),
            ("Payload/A.app/A", macho(0x8000), 0o755)])
        self.own = pair(days=20)
        owncert.keep(self.own)
        install.save([install.Installed(bundle_id="com.a", original_id="com.a", name="A", ipa=self.ipa, team=self.own.team,
                                        cert_serial="ABC", signed_by=self.own.id, expires=self.own.expires)])

    def refresh(self):
        self.act("refresh")
        task = self.ended()
        self.siboot.dismiss("error")        # the popup read
        [entry] = install.installed()
        return task["error"], entry

    def test_a_renewed_profile_is_all_it_takes(self):
        self.on_iphone = [self.own.der]
        renewed = pair(days=250)
        owncert.keep(renewed)
        self.act("signing_choose", id="")       # it's refreshed with what signed it all the same
        error, entry = self.refresh()
        self.assertEqual((error, entry.expires, self.given), ("", renewed.expires, [renewed.der]))

    def test_another_certificate_signs_it_again(self):
        """Once its own has run out: the one chosen in Tools › Certificates, where that
        keeps the app the same one."""
        owncert.remove(self.own.id)
        error, _ = self.refresh()
        self.assertIn("isn't here any more", error)
        other = pair(app_id="PREFIX1234.com.ann.*")
        owncert.keep(other)
        error, entry = self.refresh()
        self.assertIn("as another app (com.ann.com.a)", error)
        self.assertEqual((entry.signed_by, os.path.exists(install.signed_path())), (self.own.id, False))
        new = pair(entitlements={"get-task-allow": True}, app_id="PREFIX1234.com.a")
        owncert.keep(new)
        error, entry = self.refresh()
        self.assertEqual((error, entry.signed_by, entry.expires), ("", new.id, new.expires))


if __name__ == "__main__":
    unittest.main()

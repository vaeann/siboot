"""The tools as SideInstaller 2.7.0 has them: what a page reads by itself asks
for nothing and fails without a word, a .p12 imported on Certificates, a
revoke that stays one when only the list can't be read again, nothing of an
Apple ID left after it's signed out, the sources' versions this iPhone's iOS
runs, and the page's colors.

    python3 -I tests/test_tools.py"""

import base64
import datetime
import os
import plistlib
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from helpers import identity, rmtree, scratch  # noqa: E402
from siboot import app as app_mod, http, install, sources, state, web  # noqa: E402
from siboot.apple import gsa, portal  # noqa: E402
from siboot.device import jit, services  # noqa: E402
from siboot.pairing import netinfo  # noqa: E402
from siboot.sign import p12  # noqa: E402

TEAM = portal.Team("TEAM123456", "Test", "", True)


class Case(unittest.TestCase):
    def setUp(self):
        rmtree(state.home())
        os.makedirs(state.home())
        self.lines = []
        self.patch(app_mod, "log", self.lines.append)
        self.siboot = app_mod.App()

    def patch(self, owner, name, value):
        p = mock.patch.object(owner, name, value)
        p.start()
        self.addCleanup(p.stop)

    def act(self, action, **r):
        return web.action(self.siboot, dict(r, action=action), None)

    def until(self, cond, what="it"):
        for _ in range(500):
            v = cond()
            if v:
                return v
            time.sleep(0.01)
        self.fail("timed out waiting for " + what)

    def ended(self):
        self.until(lambda: not self.siboot.busy(), "the task's end")
        snap = self.siboot.snapshot()
        if snap["task"] is None and snap["error_popup"]:
            # The error popup's own slot, as the ended task's outcome.
            return {"error": snap["error_popup"]["error"], "result": "", "tool": "",
                    "error_popup": True, "error_title": snap["error_popup"]["title"]}
        return snap["task"]

    def said(self, text):
        return any(text in line for line in self.lines)


class Apple(Case):
    """An Apple ID signed in, its portal stood in for."""

    @classmethod
    def setUpClass(cls):
        cls.ident, cls.key_pem, cls.cert_der = identity()

    def setUp(self):
        super().setUp()
        gsa.Account("old@example.com", xcode_token="t", xcode_expiry_ms=(time.time() + 86400) * 1000).save()
        self.siboot = app_mod.App()
        self.listed = [portal.CertSummary("SERIAL1", "SideInstaller", 1900000000, False),
                       portal.CertSummary("SERIAL2", "siboot", 1900000000, True)]
        self.revoked, self.broken = [], None

        class Portal:
            def certificate_list(_, team, key=None):
                if self.broken:
                    raise self.broken
                return [c for c in self.listed if c.serial not in self.revoked]

            certificate_with_key = lambda _, team, key: portal.Portal.certificate_with_key(_, team, key)
            revoke = lambda _, team, serial: self.revoked.append(serial)
            teams = lambda _: [TEAM]
            app_ids_and_room = lambda _, team: ([portal.AppId("A1", "com.example.app.TEAM123456", "App", {}, 0)], 9)

        self.patch(app_mod.App, "portal", lambda a, apple: Portal())
        self.resumes = []

        def resume(keep=None, home="", **_kw):
            self.resumes.append(1)
            return None, gsa.Account.load(home)

        self.patch(gsa, "resume", resume)


class QuietLoads(Apple):
    """What a page reads by itself as it opens: nobody asked for it.
    It runs behind the page, not as a task: no busy lock, no popup."""

    def quiet_done(self):
        self.until(lambda: self.siboot.developer._quota_thread is None, "the quiet reading's end")
        return self.siboot.snapshot()

    def test_one_that_works_fills_the_page(self):
        self.assertEqual(self.act("certs", auto=True), {"ok": True})
        snap = self.quiet_done()
        self.assertIsNone(snap["task"])            # no task was started for it
        self.assertEqual([c["serial"] for c in snap["certs"]], ["SERIAL1", "SERIAL2"])

    def test_one_that_fails_shows_nothing(self):
        self.broken = portal.Lost("connection reset")
        self.act("certs", auto=True)
        snap = self.quiet_done()
        self.assertIsNone(snap["task"])
        self.assertIsNone(snap["error_popup"])     # nobody asked for it: no error shown
        self.assertIsNone(snap["certs"])
        # Tapped, the same load says it.
        self.act("certs")
        self.assertIn("lost the connection to Apple", self.ended()["error"])

    def test_it_never_asks_for_a_password_or_a_team(self):
        def expired(keep=None, home="", **_kw):
            error = gsa.WrongPassword("-20101 the saved sign-in was refused")
            error.code = -20101
            raise error

        self.patch(gsa, "resume", expired)
        self.act("certs", auto=True)
        snap = self.quiet_done()
        self.assertIsNone(snap["question"])
        self.assertTrue(self.said("not asked in its own load: Sign-in has expired"), self.lines)
        self.act("certs")
        q = self.until(lambda: self.siboot.snapshot()["question"], "the sign-in")
        self.assertEqual((q["kind"], q["email"]), ("signin", "old@example.com"))
        self.siboot.cancel_task()
        self.ended()
        self.patch(gsa, "resume", lambda keep=None, home="", **_kw: (None, gsa.Account.load(home)))
        self.patch(app_mod.App, "portal", lambda a, apple: mock.Mock(teams=lambda: [
            TEAM, portal.Team("OTHER", "Work", "", False)]))
        self.act("app_ids", auto=True)
        snap = self.quiet_done()
        self.assertIsNone(snap["question"])
        self.assertTrue(self.said("not asked in its own load: Which team signs?"), self.lines)
        self.assertIsNone(app_mod.saved_team())


class Messages(Apple):
    def test_dismissing_a_tools_message_leaves_the_installs_card(self):
        """Its × is the message's: what the install leaves to do stays."""
        done = dict(self.siboot.i["run"], done={"title": "SideInstaller is installed", "trust": True})
        self.siboot.i["run"] = done
        self.act("certs")
        self.assertEqual(self.ended()["error"], "")
        self.assertEqual(self.act("dismiss"), {"ok": True})
        s = self.siboot.snapshot()
        self.assertEqual((s["task"], s["run"]["done"]), (None, done["done"]))


class SignOut(Apple):
    def test_not_while_something_works_with_it(self):
        go = threading.Event()
        self.addCleanup(go.set)
        self.assertTrue(self.siboot.spawn_task("apps", "Refreshing", lambda a: go.wait(5) and ""))
        for action in ("sign_out", "change_team"):
            self.assertEqual(self.act(action), {"ok": False, "message": app_mod.BUSY})
        self.assertEqual(gsa.Account.load().email, "old@example.com")
        go.set()
        self.ended()
        self.assertEqual(self.act("sign_out"), {"ok": True})
        self.assertIsNone(gsa.Account.load())
        self.assertEqual(self.siboot.snapshot()["account"]["email"], "")

    def test_what_was_loading_for_it_is_dropped(self):
        """The load was cancelled, and Apple answers it after the sign-out."""
        go, began = threading.Event(), threading.Event()
        self.addCleanup(go.set)

        def wait(value):
            began.set()
            go.wait(5)
            return value

        def resume(keep, home="", **_kw):
            account = wait(gsa.Account.load())
            keep(account)               # renewed: saved again
            return None, account

        for load, slow in (("certs", "resume"), ("certs", "list"), ("app_ids", "list")):
            go.clear()
            began.clear()
            gsa.Account("old@example.com", xcode_token="t").save()
            self.siboot = app_mod.App()
            with mock.patch.object(gsa, "resume", resume if slow == "resume" else
                                   lambda keep=None, home="", **_kw: (None, gsa.Account.load(home))), \
                    mock.patch.object(app_mod.App, "portal", lambda a, apple: mock.Mock(
                        teams=lambda: [TEAM], certificate_list=lambda team: wait(self.listed),
                        app_ids_and_room=lambda team: wait(([portal.AppId("A1", "a", "A", {}, 0)], None)))):
                self.assertEqual(self.act(load), {"ok": True})
                self.assertTrue(began.wait(5))
                self.siboot.cancel_task()
                self.assertEqual(self.act("sign_out"), {"ok": True}, (load, slow))
                go.set()
                self.ended()
            s = self.siboot.snapshot()
            self.assertEqual((s["certs"], s["app_ids"], s["account"]["email"], s["account"]["team"]),
                             (None, None, "", ""), (load, slow))
            self.assertIsNone(self.siboot.apple_pair, (load, slow))
            self.assertIsNone(gsa.Account.load(), (load, slow))
            self.assertIsNone(app_mod.saved_team(), (load, slow))

    def test_another_team_has_its_own_lists(self):
        for load in ("certs", "app_ids"):
            self.act(load)
            self.assertEqual(self.ended()["error"], "")
        self.assertEqual(self.siboot.snapshot()["account"]["team"], "TEAM123456")
        other = portal.Team("OTHER12345", "Work", "", False)
        self.patch(app_mod.App, "portal", lambda a, apple: mock.Mock(teams=lambda: [TEAM, other]))
        self.act("change_team")
        q = self.until(lambda: self.siboot.snapshot()["question"], "the team choice")
        self.siboot.answer(q["id"], "Paid · Work (OTHER12345)")
        self.assertEqual(self.ended()["error"], "")
        s = self.siboot.snapshot()
        self.assertEqual((s["certs"], s["app_ids"], s["account"]["team"]), (None, None, "OTHER12345"))


class ChangeTeam(Apple):
    """Change team asks now: the pick signs at once, cancelling or Apple
    not answering keeps the team there was."""

    OTHER = portal.Team("OTHER12345", "Work", "", False)

    def setUp(self):
        super().setUp()
        state.write_private(state.path("team"), "TEAM123456\nTest\nfree")
        self.siboot = app_mod.App()
        self.teams = [TEAM, self.OTHER]

        class Portal:
            account = gsa.Account.load()

            def teams(_):
                if isinstance(self.teams, Exception):
                    raise self.teams
                return self.teams

            certificate_list = lambda _, team: [portal.CertSummary(
                "SERIAL-" + team, "siboot", 1900000000, True)]
            app_ids_and_room = lambda _, team: ([portal.AppId("A-" + team, "a." + team, "A", {}, 0)], None)
            profiles = groups = devices = lambda _, team: []

        self.patch(app_mod.App, "portal", lambda a, apple: Portal())

    def pick(self, reply, **r):
        self.assertEqual(self.act("change_team", **r), {"ok": True})
        q = self.until(lambda: self.siboot.snapshot()["question"], "the team choice")
        self.siboot.answer(q["id"], reply)
        return q

    def test_the_pick_signs_at_once(self):
        q = self.pick("Paid · Work (OTHER12345)")
        # The team there was is marked in the choice.
        self.assertEqual(q["options"], ["Free · Test (TEAM123456) ✓", "Paid · Work (OTHER12345)"])
        self.assertEqual(self.ended()["error"], "")
        s = self.siboot.snapshot()
        self.assertEqual((s["account"]["team"], s["account"]["free"]), ("OTHER12345", False))
        self.assertEqual(app_mod.saved_team(), ("OTHER12345", "Work", False))

    def test_cancelling_keeps_the_team(self):
        self.act("certs")
        self.assertEqual(self.ended()["error"], "")
        self.pick(None)
        self.assertEqual(self.ended()["error"], "")
        s = self.siboot.snapshot()
        self.assertEqual(s["account"]["team"], "TEAM123456")
        self.assertEqual([c["serial"] for c in s["certs"]], ["SERIAL-TEAM123456"])
        self.assertEqual(app_mod.saved_team(), ("TEAM123456", "Test", True))

    def test_apple_not_answering_keeps_the_team(self):
        self.teams = portal.Lost("connection reset")
        self.act("change_team")
        ended = self.ended()
        self.assertIn("lost the connection to Apple", ended["error"])
        # From Settings it's an account task: popped up, not in the
        # iPhone card (Ann). From the portal it stays the portal's.
        self.assertEqual(ended["tool"], "account")
        self.assertEqual(self.siboot.snapshot()["account"]["team"], "TEAM123456")
        self.assertEqual(app_mod.saved_team(), ("TEAM123456", "Test", True))

    def test_from_the_portal_its_lists_are_read_for_the_new_team(self):
        self.pick("Paid · Work (OTHER12345)", portal=True)
        self.assertEqual(self.ended()["error"], "")
        s = self.siboot.snapshot()
        self.assertEqual([c["serial"] for c in s["certs"]], ["SERIAL-OTHER12345"])
        self.assertEqual([a["id"] for a in s["app_ids"]], ["A-OTHER12345"])
        self.assertEqual(s["portal"]["teams"], 2)


class Certificates(Apple):
    def openssl(self, *args, password="pw"):
        """The test identity as a .p12 of OpenSSL's, in base64."""
        cert, out = os.path.join(scratch("p12"), "c.pem"), os.path.join(scratch("p12"), "c.p12")
        subprocess.run(["openssl", "x509", "-inform", "DER", "-in", self.cert_der, "-out", cert], check=True)
        subprocess.run(["openssl", "pkcs12", "-export", "-inkey", self.key_pem, "-in", cert, "-out", out,
                        "-passout", "pass:" + password] + list(args), check=True, capture_output=True)
        with open(out, "rb") as f:
            return base64.b64encode(f.read()).decode()

    def signing_key(self):
        try:
            with open(state.path("signing-key.der"), "rb") as f:
                return f.read()
        except OSError:
            return None

    def test_a_p12_is_signed_with_from_then_on(self):
        self.listed = [portal.CertSummary("SERIAL1", "SideInstaller", 1900000000, True)]
        data = base64.b64encode(p12.pkcs12(self.ident.leaf, self.ident.key, "pw", "SideInstaller")).decode()
        # The password is checked in the popup it's typed in: no task yet.
        self.assertEqual(self.act("import_cert", data=data, password="typo"),
                         {"ok": False, "message": "Wrong password. Nothing was changed."})
        self.assertIsNone(self.siboot.snapshot()["task"])
        own = portal.load_or_create_key()
        self.assertFalse(portal.signs_with(self.ident.key))
        self.assertEqual(self.act("import_cert", data=data, password="pw"), {"ok": True})
        t = self.ended()
        self.assertEqual((t["tool"], t["error"], t["result"]), ("certs", "", "siboot V now signs with “SideInstaller”."))
        self.assertTrue(portal.signs_with(self.ident.key))
        self.assertFalse(portal.signs_with(own))
        self.assertTrue(os.path.isfile(state.path("signing-key.previous.der")), "the key it had is kept")
        self.assertEqual([c["serial"] for c in self.siboot.snapshot()["certs"]], ["SERIAL1"])
        self.act("import_cert", data=data, password="pw")
        self.assertEqual(self.ended()["result"], "siboot V already uses “SideInstaller”.")
        self.assertEqual(self.revoked, [])
        self.assertFalse(any("pw" in line or "typo" in line for line in self.lines), self.lines)

    def test_every_kind_of_p12_opens(self):
        """SideInstaller's export (Triple-DES and SHA-1, which a Mac reads
        too), OpenSSL 3's and an older OpenSSL's."""
        triple = ("-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1")
        public = self.ident.key.public_key().public_numbers()
        for args, password in (((), "pw"), (triple, "pw"), (triple, ""), (("-legacy",), "a “long” one")):
            key = self.siboot.open_certificate(self.openssl(*args, password=password), password)
            self.assertEqual(key.public_key().public_numbers(), public, args)
        # An export without a password, and something typed all the same.
        self.siboot.open_certificate(self.openssl(password=""), "typed")

    def test_another_apple_ids_or_a_revoked_one_changes_nothing(self):
        self.listed = [portal.CertSummary("SERIAL1", "SideInstaller", 1900000000, False)]
        portal.load_or_create_key()
        before = self.signing_key()
        self.act("import_cert", data=self.openssl(), password="pw")
        self.assertEqual(self.ended()["error"], "That certificate isn't one of this Apple ID's: it has been revoked, or "
                                                "it belongs to another Apple ID. Nothing was changed.")
        self.assertEqual(self.signing_key(), before)

    def test_what_isnt_a_p12_is_said_so(self):
        good = base64.b64decode(self.openssl())
        for data in (b"", b"PK\x03\x04 not one", b"\x30", b"\x30\x82\xff\xff", good[:200], good[:-9], os.urandom(3000)):
            with self.assertRaises(app_mod.Failure) as e:
                self.siboot.open_certificate(base64.b64encode(data).decode(), "pw")
            self.assertIn("Nothing was changed.", str(e.exception), data[:12])
        # Damaged anywhere, it's refused in words, never with a traceback.
        for at in range(0, len(good), 23):
            broken = good[:at] + bytes([good[at] ^ 0x55]) + good[at + 1:]
            try:
                self.siboot.open_certificate(base64.b64encode(broken).decode(), "pw")
            except app_mod.Failure:
                pass
        with self.assertRaises(app_mod.Failure):
            self.siboot.open_certificate("not base64!", "pw")
        self.assertIsNone(self.signing_key())

    def test_a_revoke_apple_accepted_is_one(self):
        """Only the list couldn't be read again: it said "failed"."""
        self.act("certs")
        self.ended()
        accept = app_mod.App.portal(self.siboot, None).revoke

        def revoke(team, serial):
            accept(team, serial)
            self.broken = portal.Lost("connection reset")

        now = app_mod.App.portal
        self.patch(app_mod.App, "portal", lambda a, apple: mock.Mock(
            wraps=now(a, apple), revoke=revoke, certificate_list=now(a, apple).certificate_list))
        self.act("revoke", serial="SERIAL1")
        t = self.ended()
        self.assertEqual((t["error"], t["result"], self.revoked), ("", "Revoked.", ["SERIAL1"]))
        self.assertEqual([c["serial"] for c in self.siboot.snapshot()["certs"]], ["SERIAL2"])

    def test_a_revoke_apple_refused_isnt(self):
        self.act("certs")
        self.ended()

        def refuse(team, serial):
            raise portal.PortalError("There is no 'ios' certificate with serial number SERIAL1", 7252)

        self.patch(app_mod.App, "portal", lambda a, apple: mock.Mock(revoke=refuse, teams=lambda: [TEAM]))
        self.act("revoke", serial="SERIAL1")
        self.assertIn("There is no 'ios' certificate", self.ended()["error"])
        self.assertEqual(len(self.siboot.snapshot()["certs"]), 2)


def version(v, low="", high="", **extra):
    return dict({"version": v, "downloadURL": "https://x/%s.ipa" % v, "size": 5}, **dict(
        extra, **{k: t for k, t in (("minOSVersion", low), ("maxOSVersion", high)) if t}))


class Sources(Case):
    """An app's newest version this iPhone's iOS runs."""

    def parse(self, *apps, url="https://s", name="S"):
        return sources.parse_source({"name": name, "apps": list(apps)}, {"url": url, "name": name, "error": ""})[1]

    def on(self, ios):
        """This iPhone, connected to, on `ios`."""
        with self.siboot.lock:
            self.siboot.i["device"]["ios"] = ios

    def test_the_newest_this_ios_runs(self):
        app = {"name": "A", "bundleIdentifier": "a", "versions": [
            version("3.0", "28.0"), version("2.0", "27.2"), version("1.5", "15.0", "26.9"), version("1.0")]}
        apps = self.parse(app)
        self.assertEqual([v["version"] for v in apps[0]["versions"]], ["3.0", "2.0", "1.5", "1.0"])
        for ios, major, offered in (("27.3.1", False, "2.0"), ("27.2", False, "2.0"), ("27.1", False, "1.0"),
                                    ("26.4", False, "1.5"), ("28.0", False, "3.0"), ("14.8", False, "1.0"),
                                    # Only iOS 27 is sure: 27.2 may run.
                                    ("27.0", True, "2.0"), ("26.9", True, "1.5"), ("", True, "3.0")):
            listed = sources.shown(apps, ios, major)[0]
            self.assertEqual(([v["version"] for v in listed["versions"]], listed["more"]), ([offered], 3), ios)
            self.assertEqual(listed["versions"][0]["why"], "", ios)
            rest = [v["version"] for v in sources.history(apps[0], ios, major)["versions"]]
            self.assertEqual(rest, [v for v in ("3.0", "2.0", "1.5", "1.0") if v != offered])

    def test_none_that_runs_says_why(self):
        apps = self.parse({"name": "A", "bundleIdentifier": "a", "versions": [version("2.0", "28.0"),
                                                                             version("1.0", "28.0")]},
                          {"name": "B", "bundleIdentifier": "b", "versions": [version("1.0", "14.0", "17.6")]},
                          {"name": "C", "bundleIdentifier": "c", "versions": [version("1.0", "", "17.6.1")]})
        a, b, c = [x["versions"][0] for x in sources.shown(apps, "27.3", False)]
        self.assertEqual((a["version"], a["why"], a["ios"]),
                         ("2.0", "A needs iOS 28.0 or later. This iPhone runs iOS 27.3.", "iOS 28.0+"))
        self.assertEqual((b["why"], b["ios"]), ("B is for iOS 17.6 and earlier. This iPhone runs iOS 27.3.",
                                                "iOS 14.0–17.6"))
        self.assertEqual(c["ios"], "iOS ≤ 17.6.1")
        self.assertEqual(sources.shown(apps, "27.3", True)[0]["versions"][0]["why"],
                         "A needs iOS 28.0 or later. This iPhone runs iOS 27.", "only the sure number is said")
        # A bound that isn't a version is none.
        odd = self.parse({"name": "D", "bundleIdentifier": "d", "versions": [version("1.0", "any", "latest")]})
        self.assertEqual(sources.shown(odd, "27.3", False)[0]["versions"][0]["why"], "")

    def test_the_older_formats(self):
        flat = self.parse({"name": "A", "bundleIdentifier": "a", "version": "1", "downloadURL": "https://x/a.ipa",
                           "minOSVersion": "28.0", "maxOSVersion": "29.0"})
        self.assertEqual(sources.shown(flat, "27.3", False)[0]["versions"][0]["ios"], "iOS 28.0–29.0")
        # A catalog siboot 2.4.0 kept has no `max_os`.
        kept = [dict(flat[0], versions=[{k: v for k, v in flat[0]["versions"][0].items() if k != "max_os"}])]
        self.assertEqual(sources.shown(kept, "28.1", False)[0]["versions"][0]["why"], "")

    def test_each_track_and_source_has_its_own(self):
        track = lambda name, *versions: {"track": name, "releases": list(versions)}
        apps = self.parse({"name": "S", "bundleIdentifier": "s", "versions": [version("0.6.4"), version("0.6.3")],
                           "releaseChannels": [track("nightly", version("0.8", "28.0"), version("0.7")),
                                               track("stable", version("0.6.4")), track("empty")]})
        listed = sources.shown(apps, "27.3", False)[0]
        self.assertEqual([(v["channel"], v["version"]) for v in listed["versions"]], [("", "0.6.4"), ("nightly", "0.7")])
        self.assertEqual([(v["version"], v["why"] != "") for v in sources.history(apps[0], "27.3", False)["versions"]],
                         [("0.6.3", False), ("0.8", True)])
        self.assertNotIn("notes", listed["versions"][0], "the page's state stays small")

    def test_an_update_counts_only_if_it_runs(self):
        entry = install.Installed(bundle_id="a.TEAM", original_id="a", name="A", ipa="", team="TEAM", cert_serial="S",
                                  version="1.0")
        app = {"name": "A", "bundleIdentifier": "a", "versions": [version("3.0", "28.0"), version("2.0"), version("1.0")]}
        def updates(ios):
            listed = sources.shown(self.parse(app), ios, False)
            return [(u["version"], u["url"]) for u in app_mod.sources_updates(
                listed, app_mod.on_iphone(listed, [entry], None))]
        self.assertEqual(updates("27.3"), [("2.0", "https://x/2.0.ipa")])
        self.assertEqual(updates("28.1"), [("3.0", "https://x/3.0.ipa")])
        app["versions"] = [version("3.0", "28.0")]
        self.assertEqual(updates("27.3"), [])

    def test_any_app_on_the_iphone_counts(self):
        """Not only the ones siboot installed, once the iPhone's apps are read."""
        listed = sources.shown(self.parse(
            {"name": "A", "bundleIdentifier": "com.a", "versions": [version("2.0")]},
            {"name": "B", "bundleIdentifier": "com.b", "versions": [version("2.0")]},
            {"name": "C", "bundleIdentifier": "com.c", "versions": [version("2.0")]},
            {"name": "D", "bundleIdentifier": "com.d", "versions": [version("2.0")]}), "27.3", False)
        entry = install.Installed(bundle_id="com.b.ABCDE12345", original_id="com.b", name="B", ipa="",
                                  team="ABCDE12345", cert_serial="S", version="1.0")
        app = lambda bundle_id, v: {"bundle_id": bundle_id, "version": v, "own_version": v}
        have = app_mod.on_iphone(listed, [entry], None)
        self.assertEqual(have, {"com.b": ("com.b.ABCDE12345", "1.0")})
        have = app_mod.on_iphone(listed, [entry], [
            app("com.a", "1.5"),                                    # from another tool, under its own ID
            app("com.b.ABCDE12345", "1.9"),                         # updated itself since
            app("com.c.helper", "9"), app("com.c.abcde12345", "9")])    # other apps
        self.assertEqual(have, {"com.a": ("com.a", "1.5"), "com.b": ("com.b.ABCDE12345", "1.9")})
        self.assertEqual([(u["key"], u["have"], u["version"]) for u in app_mod.sources_updates(listed, have)],
                         [("com.a", "1.5", "2.0"), ("com.b", "1.9", "2.0")])
        self.assertEqual(app_mod.sources_updates(listed, {"com.a": ("com.a", "2.0")}), [])

    def test_an_ignored_update_leaves_the_card_but_keeps_its_tag(self):
        # Ann: Ignore before Get on the Updates card ignores this version
        # only -- the card goes, the app row keeps its Update tag (the
        # update stays in the snapshot, marked), and a newer version is
        # offered again. Each app is ignored on its own.
        listed = sources.shown(self.parse(
            {"name": "A", "bundleIdentifier": "com.a", "versions": [version("2.0")]},
            {"name": "B", "bundleIdentifier": "com.b", "versions": [version("2.0")]}), "27.3", False)
        have = {"com.a": ("com.a", "1.0"), "com.b": ("com.b", "1.0")}
        self.act("source_ignore", key="com.a", version="2.0")
        got = app_mod.sources_updates(listed, have, state.settings()["ignored_updates"])
        self.assertEqual([(u["key"], u["ignored"]) for u in got],
                         [("com.a", True), ("com.b", False)])
        newer = sources.shown(self.parse(
            {"name": "A", "bundleIdentifier": "com.a", "versions": [version("2.1")]}), "27.3", False)
        got = app_mod.sources_updates(newer, have, state.settings()["ignored_updates"])
        self.assertEqual([(u["version"], u["ignored"]) for u in got], [("2.1", False)],
                         "a newer version is offered again")
        page = web.page().decode()
        self.assertIn("secondary('Ignore'", page)
        self.assertIn("filter(u => !u.ignored)", page)

    def test_whats_new_comes_with_the_history(self):
        self.siboot.i["catalog"] = self.parse({"name": "A", "bundleIdentifier": "a", "versions": [
            version("2.0", localizedDescription=" New things. \n"), version("1.0", localizedDescription=" ")]})
        self.on("27.3")
        got = self.act("source_history", key="a")
        self.assertEqual(([v["version"] for v in got["versions"]], got["notes"]),
                         (["1.0"], {"https://x/2.0.ipa": "New things."}))

    def test_an_app_for_patrons_is_left_out(self):
        apps = self.parse({"name": "A", "bundleIdentifier": "a", "versions": [version("1.0")], "patreon": {}},
                          {"name": "B", "bundleIdentifier": "b", "versions": [version("1.0")], "patreon": None})
        self.assertEqual([a["name"] for a in apps], ["B"])

    def test_the_links_a_source_is_added_by(self):
        for text, link in (("https://x.y/s.json", "https://x.y/s.json"), (" http://x.y/ ", "http://x.y"),
                           ("altstore://source?url=https://x.y/s.json", "https://x.y/s.json"),
                           ("SideStore://source?url=https%3A%2F%2Fx.y%2Fs.json%3Fa%3D1", "https://x.y/s.json?a=1"),
                           ("feather://source?url=https://x.y/s.json", "https://x.y/s.json"),
                           ("altstore://source?url=file:///etc/passwd", None), ("altstore://source", None),
                           ("x.y/s.json", None), ("https://", None), ("file:///x", None), ("http://[", None)):
            self.assertEqual(sources.link_of(text), link, text)

    def test_the_page_gets_what_it_shows(self):
        """The state has what's offered; the history comes when its page asks."""
        self.siboot.i["catalog"] = self.parse({"name": "A", "bundleIdentifier": "a", "versions": [
            version("3.0", "28.0", sha256="AB"), version("2.0", "27.2"), version("1.0")]})
        with mock.patch.dict(os.environ, {"SIBOOT_IOS": "27.0"}):
            first = self.siboot.snapshot()
            self.assertEqual([v["version"] for v in first["catalog"][0]["versions"]], ["2.0"])
            self.assertIs(self.siboot.snapshot()["catalog"], first["catalog"], "made once")
            # Connected: this iPhone's iOS is known whole.
            self.on("27.1")
            now = self.siboot.snapshot()
            self.assertEqual([v["version"] for v in now["catalog"][0]["versions"]], ["1.0"])
            self.assertGreater(now["catalog_at"], first["catalog_at"])
            self.assertEqual([(v["version"], v["ios"]) for v in self.act("source_history", key="a")["versions"]],
                             [("3.0", "iOS 28.0+"), ("2.0", "iOS 27.2+")])
            self.assertFalse(self.act("source_history", key="gone")["ok"])

    def test_the_version_tapped_is_the_one_downloaded(self):
        self.siboot.i["catalog"] = self.parse({"name": "A", "bundleIdentifier": "a", "versions": [
            version("3.0", "28.0"), version("2.0", sha256="AB"), version("1.0")]})
        self.on("27.3")
        got = []
        self.patch(app_mod.App, "_downloaded_custom",
                   lambda a, url, sha256="", origin="custom": got.append((url, sha256, origin)))
        for v, said in (("2.0", "A 2.0 is ready to install."), ("1.0", "A 1.0 is ready to install.")):
            self.act("source_get", key="a", url="https://x/%s.ipa" % v)
            self.assertEqual(self.ended()["result"], said)
        self.assertEqual(got, [("https://x/2.0.ipa", "AB", "source"), ("https://x/1.0.ipa", "", "source")])
        self.act("source_get", key="a", url="https://x/3.0.ipa")
        self.assertEqual(self.ended()["error"], "A 3.0 needs iOS 28.0 or later. This iPhone runs iOS 27.3.")
        self.act("source_get", key="a", url="https://elsewhere/a.ipa")
        self.assertEqual(self.ended()["error"], "That version is no longer listed.")
        self.assertEqual(len(got), 2)

    def test_a_source_that_cant_be_fetched_keeps_its_apps(self):
        """It's marked with why, and the apps it had stay; another source's
        versions of them don't come back with it."""
        app = lambda *versions: {"name": "A", "bundleIdentifier": "a", "versions": list(versions)}
        docs = {sources.BUILT_IN: {"name": "Own", "apps": []},
                "https://one": {"name": "One", "apps": [app(version("2.0"), version("1.0"))]},
                "https://two": {"name": "Two", "apps": [app(version("1.9"), version("1.8"))]}}

        def get(c, url, accept):
            if isinstance(docs[url], str):
                raise http.HttpError(docs[url])
            return mock.Mock(ok=True, json=lambda: docs[url])

        self.patch(sources, "get", get)
        sources.save_sources([{"url": u, "name": u} for u in ("https://one", "https://two")])
        fetched, listed = sources.refresh()
        self.assertEqual([v["version"] for v in fetched[0]["versions"]], ["2.0", "1.0", "1.9", "1.8"])
        docs["https://two"] = "connection refused"
        fetched, listed = sources.refresh()
        self.assertEqual([v["version"] for v in fetched[0]["versions"]], ["2.0", "1.0", "1.9", "1.8"])
        self.assertEqual([(s["name"], bool(s["error"])) for s in listed], [("Own", False), ("One", False), ("Two", True)])
        self.assertIn("connection refused", listed[2]["error"])
        sources.save_sources([{"url": "https://two", "name": "Two"}])
        fetched, _ = sources.refresh()
        self.assertEqual([v["version"] for v in fetched[0]["versions"]], ["1.9", "1.8"])


class Profiles(Case):
    def test_each_apps_profiles_and_the_unused_ones(self):
        """The one an app runs on is the one that lasts longest; a wildcard's
        apps run on it too."""
        def made(app_id, year, uuid, **rights):
            return b"x" + plistlib.dumps({
                "AppIDName": uuid, "TeamName": "Ann", "TeamIdentifier": ["TEAM123456"], "UUID": uuid,
                "CreationDate": datetime.datetime(2026, 1, 1), "ExpirationDate": datetime.datetime(year, 1, 1),
                "Entitlements": dict({"application-identifier": app_id, "get-task-allow": True}, **rights)}) + b"y"

        app = lambda bid, team="TEAM123456": {"CFBundleIdentifier": bid, "CFBundleName": bid, "ProfileValidated": True,
                                              "Entitlements": {"application-identifier": "%s.%s" % (team, bid)}}
        self.patch(app_mod.App, "device_for_tool", lambda a: "session")
        self.patch(services, "installed_apps", lambda s: [app("com.a"), app("com.wild", "OTHER12345"), app("com.none")])
        self.patch(services, "profiles", lambda s: [
            made("TEAM123456.com.a", 2027, "old"), made("TEAM123456.com.a", 2030, "new", **{"com.apple.developer.healthkit": True}),
            made("OTHER12345.*", 2029, "wild"), made("TEAM123456.com.gone", 2028, "gone"), b"unreadable"])
        self.act("apps")
        self.assertEqual(self.ended()["error"], "")
        s = self.siboot.snapshot()
        apps = {a["bundle_id"]: a for a in s["apps"]}
        self.assertEqual({k: [p["uuid"] for p in a["profiles"]] for k, a in apps.items()},
                         {"com.a": ["new", "old"], "com.wild": ["wild"], "com.none": []})
        now = apps["com.a"]["profiles"][0]
        self.assertEqual((now["can"], now["team"], now["team_id"], now["made"] < now["expires"], apps["com.a"]["expires"]),
                         (["com.apple.developer.healthkit"], "Ann", "TEAM123456", True, now["expires"]))
        self.assertEqual([p["app_id"] for p in s["unused"]], ["TEAM123456.com.gone"])

    def test_an_apps_source_is_read_from_its_profile(self):
        def made(bid, days, **extra):
            rights = {"application-identifier": "TEAM123456." + bid}
            rights.update(extra.pop("rights", {}))
            return b"x" + plistlib.dumps(dict({
                "AppIDName": bid, "TeamName": "Ann", "TeamIdentifier": ["TEAM123456"], "UUID": bid,
                "CreationDate": datetime.datetime(2026, 1, 1),
                "ExpirationDate": datetime.datetime(2026, 1, 1) + datetime.timedelta(days=days),
                "Entitlements": rights}, **extra)) + b"y"

        bids = ["com.tf", "com.ent", "com.free", "com.paid", "com.unknown"]
        app = lambda bid: {"CFBundleIdentifier": bid, "CFBundleName": bid, "ProfileValidated": True,
                           "Entitlements": {"application-identifier": "TEAM123456." + bid}}
        self.patch(app_mod.App, "device_for_tool", lambda a: "session")
        self.patch(services, "installed_apps", lambda s: [app(b) for b in bids])
        self.patch(services, "profiles", lambda s: [
            made("com.tf", 90, rights={"beta-reports-active": True}),
            made("com.ent", 365, ProvisionsAllDevices=True),
            made("com.free", 7, ProvisionedDevices=["UDID"]),
            made("com.paid", 365, ProvisionedDevices=["UDID"]),
            made("com.unknown", 90)])
        self.act("apps")
        self.assertEqual(self.ended()["error"], "")
        self.assertEqual({a["bundle_id"]: a["source"] for a in self.siboot.snapshot()["apps"]},
                         {"com.tf": "testflight", "com.ent": "enterprise", "com.free": "free",
                          "com.paid": "paid", "com.unknown": ""})


class DeviceIp(Case):
    def test_set_in_settings(self):
        self.patch(netinfo, "run_ifconfig", lambda: ("en0: flags=8863<UP> mtu 1500\n\tinet 192.168.1.7 netmask "
                                                     "0xffffff00\n", ""))
        for typed, kept, said in (("10.8.0.1/32", "10.8.0.1", None), ("loopback", "10.8.0.1", "That isn't an IP address."),
                                  ("192.168.1.7", "10.8.0.1", "是这台设备自己的地址"), ("10.7.0.1", "", None)):
            got = self.act("settings", settings={"device_ip": typed})
            self.assertEqual((got["ok"], state.settings()["device_ip"]), (said is None, kept))
            if said:
                self.assertIn(said, got["message"])


class JitSession(Case):
    def test_shown_and_quit(self):
        quit = []

        class App:
            bundle_id, name, prepared = "a.b", "Emu", 0x4000

            def quit(self):
                quit.append(1)
                if len(quit) > 1:
                    raise OSError("the tunnel closed")

        self.patch(jit, "sessions", lambda: [App()])
        self.assertEqual(self.siboot.snapshot()["jit_on"], [{"bundle_id": "a.b", "name": "Emu", "prepared": 0x4000}])
        self.assertTrue(self.act("jit_quit", bundle_id="a.b")["ok"])
        got = self.act("jit_quit", bundle_id="a.b")
        self.assertEqual((got["ok"], got["message"]), (False, "siboot V couldn't quit Emu. Close it in the App Switcher."))


class Colors(Case):
    def test_only_a_color_is_kept(self):
        self.assertEqual(state.settings()["main_color"], "")
        self.act("settings", settings={"main_color": "DB2B33", "secondary_color": "118a41"})
        s = state.settings()
        self.assertEqual((s["main_color"], s["secondary_color"]), ("DB2B33", "118A41"))
        for bad in ("12", "red", "GGGGGG", '"><script>', "1234567", "１２３４５６"):
            self.act("settings", settings={"main_color": bad})
            self.assertEqual(state.settings()["main_color"], "", bad)
        self.act("settings", settings={"main_color": 5})
        self.assertEqual(state.settings()["secondary_color"], "118A41")

    def test_the_page_starts_in_them(self):
        self.assertIn(b'data-theme="mist" data-appearance="system" data-scheme="light" '
                      b'data-colors="," data-page="#f7eef1,#2b1c24" '
                      b'data-glow="232 162 180;176 72 108">', web.page())
        self.act("settings", settings={"main_color": "DB2B33", "secondary_color": "0B8589"})
        self.assertIn(b'data-colors="DB2B33,0B8589" data-page="#e7f3f3,#162222" '
                      b'data-glow="235 138 143;224 75 82">', web.page(),
                      "the ground and the top glow drawn from the picked colours, "
                      "not the built-in pink left across the top of the first paint")


if __name__ == "__main__":
    unittest.main()

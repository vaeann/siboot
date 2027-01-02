"""Several Apple IDs (SideInstaller's Settings › Account): each one's sign-in,
team, key and anisette identity kept apart, one in use, and a refresh that
signs in with the one whose team signed the app.

    python3 -I tests/test_accounts.py"""

import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_signin as signin  # noqa: E402
from test_tools import Case  # noqa: E402
from helpers import identity, rmtree  # noqa: E402
from siboot import app as app_mod, install, state
from siboot.redact import masked_team  # noqa: E402
from siboot.apple import accounts, anisette, gsa, portal  # noqa: E402
from siboot.device import services  # noqa: E402

FRESH = (time.time() + 86400) * 1000
ANN, BOB = portal.Team("TEAMANN111", "Ann", "", True), portal.Team("TEAMBOB222", "Bob", "", False)


class Store(Case):
    def test_the_first_ones_files_stay_where_they_were(self):
        """What siboot 2.5.0 left is the first Apple ID, as it is."""
        gsa.Account("ann@example.com", xcode_token="a").save()
        portal.load_or_create_key()
        state.write_private(state.path("anisette-server"), "https://one.example\nadvertised")
        state.write_private(state.path("anisette-one.example-12345678.plist"), b"identity")
        state.write_private(state.path("anisette-choice"), "https://one.example")
        self.assertEqual([(a.email, a.home) for a in accounts.saved()], [("ann@example.com", "")])
        self.assertEqual(accounts.home_for("Ann@example.com"), "")
        # Another starts from the key and identities siboot has.
        home = accounts.home_for("bob@example.com")
        self.assertTrue(home.startswith("accounts" + os.sep))
        self.assertNotIn("bob", home)
        self.assertEqual(sorted(os.listdir(state.path(home))),
                         ["anisette-one.example-12345678.plist", "anisette-server", "signing-key.der"])
        self.assertEqual(gsa.saved_route(home), ("https://one.example", "advertised"))
        gsa.Account("bob@example.com", xcode_token="b", home=home).save()
        self.assertEqual([a.email for a in accounts.saved()], ["ann@example.com", "bob@example.com"])
        self.assertEqual(accounts.in_use().email, "ann@example.com")
        accounts.use("bob@example.com")
        self.assertEqual((accounts.in_use().email, accounts.in_use().home), ("bob@example.com", home))

    def test_a_certificate_taken_over_is_that_ones_alone(self):
        ident, _, _ = identity()
        gsa.Account("ann@example.com").save()
        shared = portal.load_or_create_key()
        home = accounts.home_for("bob@example.com")
        self.assertTrue(portal.signs_with(shared, home))
        portal.use_key(ident.key, home)
        self.assertTrue(portal.signs_with(ident.key, home))
        self.assertTrue(portal.signs_with(shared))
        portal.use_key(ident.key)
        self.assertTrue(portal.signs_with(ident.key))

    def test_signed_out_and_back_in(self):
        gsa.Account("ann@example.com").save()
        portal.load_or_create_key()
        home = accounts.home_for("bob@example.com")
        gsa.Account("bob@example.com", home=home).save()
        accounts.use("bob@example.com")
        accounts.forget(home)
        self.assertEqual([a.email for a in accounts.saved()], ["ann@example.com"])
        self.assertEqual((accounts.in_use().email, state.settings()["apple_id"]), ("ann@example.com", ""))
        self.assertEqual(accounts.home_for("bob@example.com"), home)
        self.assertIsNotNone(portal.load_key(home), "the certificate it has is made from this key")
        # With nobody signed in, siboot's own folder is free again.
        accounts.forget("")
        self.assertEqual(accounts.home_for("cay@example.com"), "")


class SignedIn(Case):
    """Ann, on her free team, and Apple stood in for."""

    def setUp(self):
        super().setUp()
        gsa.Account("ann@example.com", xcode_token="a", xcode_expiry_ms=FRESH).save()
        state.write_private(state.path("team"), "%s\nAnn\nfree" % ANN.id)
        self.siboot = app_mod.App()
        self.logins = []

        def login(email, password, ask, status, client, home, **_kw):
            if password != "right":
                raise gsa.WrongPassword("Apple rejected the email or password")
            self.logins.append((email, home))
            return None, gsa.Account(email, xcode_token="t", xcode_expiry_ms=FRESH, home=home)

        self.patch(gsa, "login", login)
        self.patch(gsa, "resume", lambda keep=None, home="", **_kw: (None, gsa.Account.load(home)))
        self.patch(app_mod.App, "portal", lambda a, apple: mock.Mock(
            teams=lambda: [ANN if apple[1].email.startswith("ann") else BOB]))

    def answer(self, reply):
        q = self.until(lambda: self.siboot.snapshot()["question"], "the question")
        self.siboot.answer(q["id"], reply)
        return q

    def shown(self):
        s = self.siboot.snapshot()
        return s["account"]["email"], [(a["email"], a["team"]) for a in s["accounts"]]

    def add(self, email="Bob@example.com ", password="right"):
        self.assertEqual(self.act("account_add"), {"ok": True})
        q = self.answer({"email": email, "password": password})
        self.assertEqual((q["kind"], q["email"], q["only"]), ("signin", "", False))
        return self.ended()


class Page(SignedIn):
    """Added, switched and signed out from Settings."""

    def test_add_switch_and_sign_out(self):
        self.assertEqual(self.shown(), ("ann@example.com", [("ann@example.com", ANN.id)]))
        added = self.add()
        self.assertEqual(added["result"], "Signed in as bo*@example.com.")
        # An account task, not a settings one: its progress is said in
        # the account card's button, and nothing of it sits in the
        # iPhone card (Ann).
        self.assertEqual(added["tool"], "account")
        both = [("ann@example.com", ANN.id), ("bob@example.com", BOB.id)]
        self.assertEqual(self.shown(), ("bob@example.com", both))
        self.assertEqual(self.siboot.snapshot()["account"]["free"], False)
        self.siboot.i["certs"] = ["Bob's"]
        self.assertEqual(self.act("account_use", email="ann@example.com"), {"ok": True})
        self.assertEqual(self.shown(), ("ann@example.com", both))
        self.assertIsNone(self.siboot.snapshot()["certs"], "that was the other one's list")
        self.assertEqual(self.siboot.apple()[1].email, "ann@example.com")
        self.act("account_use", email="bob@example.com")
        self.assertEqual(self.siboot.apple()[1].email, "bob@example.com")
        # A page opened again shows the same.
        self.siboot = app_mod.App()
        self.assertEqual(self.shown(), ("bob@example.com", both))
        self.act("sign_out", email="bob@example.com")
        self.assertEqual(self.shown(), ("ann@example.com", both[:1]))
        self.assertFalse(self.act("account_use", email="bob@example.com")["ok"])
        self.act("sign_out")
        self.assertEqual(self.shown(), ("", []))

    def test_switching_to_one_without_a_saved_team_reads_it(self):
        """Its row shows the team at once, not after the portal is opened;
        one with a saved team switches without asking Apple."""
        self.add()
        os.remove(accounts.find("bob@example.com").path("team"))
        self.siboot._show_accounts()
        reads = []
        self.patch(app_mod.App, "portal", lambda a, apple: mock.Mock(
            teams=lambda: reads.append(apple[1].email) or [ANN if apple[1].email.startswith("ann") else BOB]))
        self.act("account_use", email="ann@example.com")
        self.assertEqual(reads, [], "ann's team is saved")
        self.assertEqual(self.act("account_use", email="bob@example.com"), {"ok": True})
        read = self.ended()
        self.assertEqual((read["error"], read["tool"]), ("", "account"))
        self.assertEqual(reads, ["bob@example.com"])
        self.assertEqual(self.shown(), ("bob@example.com",
                                        [("ann@example.com", ANN.id), ("bob@example.com", BOB.id)]))
        # Tapping the one in use again re-reads a team forgotten since.
        os.remove(accounts.find("bob@example.com").path("team"))
        self.siboot._show_accounts()
        self.act("account_use", email="bob@example.com")
        self.assertEqual(self.ended()["error"], "")
        self.assertEqual(reads, ["bob@example.com", "bob@example.com"])
        self.assertEqual(self.siboot.snapshot()["account"]["team"], BOB.id)

    def test_a_wrong_password_changes_nothing(self):
        task = self.add(password="wrong")
        self.assertIn("rejected", task["error"])
        # The error is a popup, not the settings card's task box (Ann).
        self.assertTrue(task["error_popup"])
        self.assertEqual(self.shown(), ("ann@example.com", [("ann@example.com", ANN.id)]))

    def test_cancelling_a_sign_in_is_silent(self):
        """Ann: progress in the button, a popup for errors alone -- a
        cancellation leaves nothing behind, no popup and no box."""
        self.assertEqual(self.act("account_add"), {"ok": True})
        self.answer(None)
        self.assertIsNone(self.ended())

    def test_signing_in_is_said_in_the_button_not_a_popup(self):
        """Ann: the stage is the account task's status, which the
        account card's button says (local stages and the server's
        alike); there is no sign-in progress popup in the snapshot."""
        seen = []

        def login(email, password, ask, status, client, home, **kw):
            kw["progress"]("Provisioning on this iPhone")
            snap = self.siboot.snapshot()
            seen.append(("signin_progress" in snap, snap["task"]["status"]))
            kw["progress"]("")
            seen.append(self.siboot.snapshot()["task"]["status"])
            status("Signing in to Apple (attempt 2)")
            seen.append(self.siboot.snapshot()["task"]["status"])
            return None, gsa.Account(email, xcode_token="t", adsid="1")

        self.patch(gsa, "login", login)
        self.add()
        self.assertEqual(seen, [(False, "Provisioning on this iPhone"),
                                "Signing in to Apple",
                                "Signing in to Apple (attempt 2)"])

    def test_an_account_error_is_a_popup(self):
        """Not only a sign-in's: reading the teams after it failing is
        the error popup too, under the task's own title."""
        self.patch(app_mod.App, "portal", lambda a, apple: mock.Mock(teams=lambda: []))
        task = self.add()
        self.assertEqual(task["error"], "This Apple ID has no developer team.")
        self.assertEqual((task["error_popup"], task["error_title"]), (True, "Signing in"))

    def test_another_one_typed_at_a_sign_in_is_added(self):
        """Before, it took over the first one's files, and its team."""
        def expired(keep=None, home="", **_kw):
            error = gsa.WrongPassword("-20101 the saved sign-in was refused")
            error.code = -20101
            raise error

        self.patch(gsa, "resume", expired)
        self.siboot.spawn_task("certs", "Loading", lambda a: a.apple()[1].email)
        self.assertEqual(self.answer({"email": "bob@example.com", "password": "right"})["email"], "ann@example.com")
        self.assertEqual(self.ended()["result"], "bob@example.com")
        self.assertEqual(self.shown(), ("bob@example.com", [("ann@example.com", ANN.id), ("bob@example.com", "")]))
        # A refresh asks for the one that signed the app, whatever is typed.
        self.siboot.spawn_task("certs", "Loading", lambda a: a.apple(accounts.find("ann@example.com"))[1].email)
        self.assertTrue(self.answer({"email": "x@example.com", "password": "right"})["only"])
        self.assertEqual(self.ended()["result"], "ann@example.com")
        self.assertEqual(self.logins[-1], ("ann@example.com", ""))
        self.assertEqual(self.shown()[0], "bob@example.com", "still the one in use")


class Refresh(SignedIn):
    """Each app with the Apple ID whose team signed it."""

    def setUp(self):
        super().setUp()
        self.add()
        self.act("account_use", email="ann@example.com")
        self.done, self.shared = [], []
        self.patch(app_mod.App, "device_for_tool", lambda a: mock.Mock())
        self.patch(app_mod.App, "load_apps", lambda a: "")
        self.patch(services, "installed_apps", lambda s: [])
        self.patch(install, "shared", lambda ctx: self.shared.append(ctx.team.id) or ctx.team.id)
        self.patch(install, "refresh_profile", lambda ctx, s, sh, entry, own=None:
                   self.done.append((entry.name, sh)) or 1900000000)
        self.entries = [install.Installed(bundle_id="com.a.%s" % n, original_id="com.a", name=n, team=team)
                        for n, team in (("One", ANN.id), ("Two", BOB.id), ("Three", ANN.id), ("Old", ""))]
        install.save(self.entries)

    def refresh(self):
        self.siboot.spawn_task("apps", "Refreshing", lambda a: a.refresh())
        return self.ended()

    def test_each_with_its_own(self):
        self.assertEqual(self.refresh()["error"], "")
        self.assertEqual(sorted(self.done), [("Old", ANN.id), ("One", ANN.id), ("Three", ANN.id), ("Two", BOB.id)])
        self.assertEqual(sorted(self.shared), [ANN.id, BOB.id], "one sign-in for each")
        self.assertEqual(self.shown()[0], "ann@example.com")

    def test_one_that_cant_sign_in_doesnt_stop_the_others(self):
        def resume(keep=None, home="", **_kw):
            if home:
                raise gsa.Unreachable("no answer")
            return None, gsa.Account.load(home)

        self.siboot.apple_pair = None
        self.patch(gsa, "resume", resume)
        error = self.refresh()["error"]
        self.assertTrue(error.startswith("Refreshed 3 of 4. Two: "), error)
        self.assertEqual({n for n, _ in self.done}, {"One", "Three", "Old"})

    def test_a_team_nobody_here_signs_for(self):
        """Signed all the same, it'd be another app and take an App ID."""
        self.act("sign_out", email="bob@example.com")
        self.patch(install, "sign", lambda *a, **kw: self.fail("signed for another team"))
        error = self.refresh()["error"]
        self.assertIn("Refreshed 3 of 4. Two: it's signed for team %s. Add that team's Apple ID" % masked_team(BOB.id), error)


class Identities(signin.Case):
    """Over the stand-in for Apple's and the anisette servers."""

    def setUp(self):
        super().setUp()
        rmtree(state.path("accounts"))

    def test_one_refused_for_an_apple_id_stays_the_others(self):
        apple = signin.GrandSlam()
        self.serve(apple)
        _, ann = self.login()
        ann.save()
        before = self.identities()
        apple.refuse = lambda n: n == 1             # a token from it still works, a sign-in doesn't
        home = accounts.home_for("bob@example.com")
        gs, bob = gsa.login("bob@example.com", "right", lambda p: None, self.statuses.append, signin.Store(), home)
        bob.save()
        self.assertEqual((bob.home, self.identities()), (home, before))
        self.assertNotEqual(gs.anisette.keychain_id, before[0])
        self.assertEqual(gsa.resume()[0].anisette.keychain_id, before[0])
        self.assertEqual(gsa.resume(None, home)[0].anisette.keychain_id, gs.anisette.keychain_id)
        self.assertEqual(gsa.saved_route(home), (self.servers[0].url, anisette.CURRENT_MAC))


if __name__ == "__main__":
    unittest.main()

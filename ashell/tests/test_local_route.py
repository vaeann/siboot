"""The three severe fixes: an exported file's contents never reach the
log, and a locally signed-in account keeps its route across restarts
(resumed locally whatever the switch says, a failure asking about a
server instead of switching silently). .profile is test_autostart.py.

    python3 -I tests/test_local_route.py"""

import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401  (a scratch SIBOOT_HOME)
from siboot import app as app_mod, log as log_mod, state  # noqa: E402
from siboot.apple import anisette, gsa  # noqa: E402


class ExportLog(unittest.TestCase):
    def test_exported_file_contents_stay_out_of_the_log(self):
        a = app_mod.App()
        secret = "U0VDUkVULUNFUlRJRklDQVRFLUNPTlRFTlRT"
        job = lambda app: {"file": {"name": "siboot TEAM.p12", "data": secret,
                                    "type": "application/x-pkcs12"}}
        with mock.patch.object(app_mod, "log") as logged:
            self.assertTrue(a.spawn_task("certs", "Export certificate", job))
            for _ in range(100):
                if not a.i["task"]["running"]:
                    break
                time.sleep(0.02)
        lines = [c.args[0] for c in logged.call_args_list]
        self.assertTrue(any("siboot TEAM.p12" in line for line in lines), lines)
        self.assertFalse(any(secret in line for line in lines), lines)
        self.assertEqual(a.i["task"]["file"]["data"], secret)   # the page still gets it


class FakeAccount:
    home = ""
    email = "me@example.com"

    def token_fresh(self):
        return False


class LocalRoute(unittest.TestCase):
    def setUp(self):
        self.cancel = threading.Event()
        self.home = helpers.scratch("route")
        os.makedirs(os.path.join(state.home(), self.home), exist_ok=True)

    def resume(self, route, token_error=None):
        """gsa.resume with GrandSlam and Apple stood in; returns
        (result-or-exception, GrandSlam calls, advertised calls)."""
        calls, advertised = [], []

        class FakeGS:
            def __init__(self, server, adv, claim, home="", progress=None, cancel=None):
                calls.append((server, claim, progress, cancel))
                self.anisette = mock.Mock(stage="Generating sign-in data")

        def app_token(gs, account):
            if token_error:
                raise token_error

        patches = [
            mock.patch.object(gsa, "saved_session", return_value=FakeAccount()),
            mock.patch.object(gsa, "saved_route", return_value=route),
            mock.patch.object(gsa, "GrandSlam", FakeGS),
            mock.patch.object(gsa, "app_token", app_token),
            mock.patch.object(anisette, "advertised",
                              lambda client, server: advertised.append(server) or {}),
            mock.patch.object(anisette, "local_enabled", return_value=False),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        try:
            return gsa.resume(lambda account: None, self.home,
                              progress="progress", cancel=self.cancel), calls, advertised
        except Exception as e:
            return e, calls, advertised

    def test_local_login_saves_the_route(self):
        account = FakeAccount()
        fake_gs = mock.Mock()
        fake_gs.anisette_lock = threading.Lock()
        with mock.patch.object(gsa, "GrandSlam", return_value=fake_gs), \
                mock.patch.object(gsa, "login_through", return_value=account), \
                mock.patch.object(gsa, "saved_session", return_value=None):
            gsa.login("me@example.com", "pw", lambda p: None, lambda s: None,
                      None, self.home, local=True)
        self.assertEqual(gsa.saved_route(self.home), ("local", anisette.CURRENT_MAC))
        # A later server sign-in never tries "local" as a server.
        with mock.patch.object(anisette, "chosen", return_value=None), \
                mock.patch.object(gsa, "_listed_servers", return_value=[]):
            self.assertNotIn("local", gsa.candidate_servers(None, self.home))

    def test_local_account_resumes_locally_with_the_switch_off(self):
        result, calls, advertised = self.resume(("local", anisette.CURRENT_MAC))
        self.assertNotIsInstance(result, Exception, result)
        self.assertEqual(calls, [("local", anisette.CURRENT_MAC, "progress", self.cancel)])
        self.assertEqual(advertised, [])        # no server was asked

    def test_account_without_a_route_resumes_through_a_server(self):
        result, calls, advertised = self.resume(None)
        self.assertNotIsInstance(result, Exception, result)
        self.assertEqual(advertised, [anisette.SERVERS[0]])
        self.assertEqual(calls[0][0], anisette.SERVERS[0])

    def test_local_resume_failure_asks_instead_of_switching(self):
        result, calls, advertised = self.resume(
            ("local", anisette.CURRENT_MAC),
            token_error=anisette.AnisetteError("local anisette: boom"))
        self.assertIsInstance(result, gsa.LocalFailed)
        self.assertEqual(result.stage, "Generating sign-in data")
        self.assertEqual(advertised, [])        # no silent server switch

    def test_the_popup_offers_a_server_and_signs_in_through_it(self):
        a = app_mod.App()
        saved = FakeAccount()
        seen = {}
        with mock.patch.object(app_mod.accounts, "in_use", return_value=saved), \
                mock.patch.object(gsa, "resume",
                                  side_effect=gsa.LocalFailed("boom", "Generating sign-in data")), \
                mock.patch.object(a, "choose", return_value="Retry with a server") as choose, \
                mock.patch.object(a, "_sign_in",
                                  lambda email, only=False, local=None:
                                  seen.update(email=email, only=only, local=local) or "signed in"):
            self.assertEqual(a.apple(), "signed in")
        self.assertEqual(choose.call_args.args[2], ["Retry with a server"])
        self.assertEqual(seen, {"email": "me@example.com", "only": False, "local": False})


class OldLogAndLoginCrash(unittest.TestCase):
    def test_old_whole_file_lines_are_taken_out_of_the_log(self):
        secret = "U0VDUkVULUNFUlRJRklDQVRFLUNPTlRFTlRT" * 10
        with open(state.path("siboot.log"), "w", encoding="utf-8") as f:
            f.write("10:00:00.000Z task: done: {'file': {'data': '%s'}}\n" % secret)
            f.write("10:00:01.000Z task: done: fine\n")
        text = log_mod.read()
        self.assertNotIn(secret, text)
        self.assertIn("task: done: fine", text)
        with open(state.path("siboot.log"), encoding="utf-8") as f:
            self.assertNotIn(secret, f.read())   # cleaned on disk, not just shown

    def test_local_login_failing_before_it_starts_asks_about_a_server(self):
        # GrandSlam itself fails (Apple's address list unreachable): no
        # gs exists yet, and reading its stage must not crash over it.
        with mock.patch.object(gsa, "GrandSlam",
                               side_effect=gsa.Other("HTTP 503 from Apple")):
            with self.assertRaises(gsa.LocalFailed):
                gsa.login("me@example.com", "pw", lambda p: None, lambda s: None,
                          None, "", local=True)

    def test_local_generation_failing_at_the_portal_is_local_failed(self):
        # A fresh token let the account in; the portal's headers are the
        # first to generate, and that failure must reach the popup.
        class FakeLocal(anisette.LocalAnisette):
            def __init__(self):
                self.stage = "Generating sign-in data"

            def headers(self, client, gs, sim=None):
                raise anisette.AnisetteError("local anisette: boom")

        gs = object.__new__(gsa.GrandSlam)
        gs.anisette, gs.anisette_lock, gs.http, gs.recent = \
            FakeLocal(), threading.Lock(), None, None
        with self.assertRaises(gsa.LocalFailed):
            gs.headers()

    def test_cancelling_local_generation_is_cancelled_not_local_failed(self):
        # The download or the VM stops with its own cancelled shape;
        # above gsa it is the one Cancelled, so no "use a server"
        # popup is offered for a cancel the user asked for.
        from siboot.apple.macadi.vm import Cancelled as VmCancelled

        class FakeLocal(anisette.LocalAnisette):
            def __init__(self):
                self.stage = "Downloading Apple's program"
                self.cancel = threading.Event()
                self.cancel.set()

            def headers(self, client, gs, sim=None):
                raise VmCancelled("cancelled while downloading")

        gs = object.__new__(gsa.GrandSlam)
        gs.anisette, gs.anisette_lock, gs.http, gs.recent = \
            FakeLocal(), threading.Lock(), None, None
        with self.assertRaises(gsa.Cancelled):
            gs.headers()


class RefreshAfterLocalFailure(unittest.TestCase):
    def call(self, choose):
        a = app_mod.App()
        a.local.tool = "apps"
        a.apple_pair = (None, FakeAccount())
        runs = []

        def job(app):
            runs.append(1)
            if len(runs) == 1:
                raise gsa.LocalFailed("boom", "Generating sign-in data")
            return "Quick refresh done."

        seen = {}
        with mock.patch.object(a, "choose", return_value=choose), \
                mock.patch.object(a, "_sign_in",
                                  lambda email, only=False, local=None:
                                  seen.update(email=email, only=only, local=local)):
            return a._call(job), runs, seen

    def test_retry_with_a_server_signs_in_and_refreshes_again(self):
        (result, error, _title, _silent), runs, seen = self.call("Retry with a server")
        self.assertEqual((result, error), ("Quick refresh done.", None))
        self.assertEqual(len(runs), 2)
        self.assertEqual(seen, {"email": "me@example.com", "only": True, "local": False})

    def test_saying_no_cancels_quietly(self):
        (result, _error, _title, silent), runs, seen = self.call(None)
        self.assertIsNone(result)
        self.assertTrue(silent)
        self.assertEqual((len(runs), seen), (1, {}))


class RouteBadge(unittest.TestCase):
    def test_badge_follows_the_saved_route_old_accounts_remote(self):
        a = app_mod.App()
        homes = {"local@example.com": "h-local", "old@example.com": "h-old",
                 "server@example.com": "h-server"}
        saved = [mock.Mock(email=e, home=h) for e, h in homes.items()]
        routes = {"h-local": ("local", anisette.CURRENT_MAC), "h-old": None,
                  "h-server": ("https://one.example", anisette.ADVERTISED)}
        with mock.patch.object(app_mod.accounts, "saved", return_value=saved), \
                mock.patch.object(app_mod.accounts, "in_use", return_value=saved[0]), \
                mock.patch.object(app_mod, "saved_team", return_value=("TEAM", "", True)), \
                mock.patch.object(gsa, "saved_route", side_effect=lambda home="": routes[home]):
            a._show_accounts()
        self.assertEqual([(x["email"], x["local"]) for x in a.i["accounts"]],
                         [("local@example.com", True), ("old@example.com", False),
                          ("server@example.com", False)])


if __name__ == "__main__":
    unittest.main()

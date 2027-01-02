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

    def test_local_generation_failing_after_a_code_sent_asks_about_no_server(self):
        # Generation itself failing once a code has gone out must stop
        # here: asking about a server would sign in again and send
        # another code. Before any code it still asks (LocalFailed).
        for code_sent in (True, False):
            def login_through(gs, email, password, ask, trying, keep, flow, status):
                flow["code_sent"] = code_sent
                raise gsa.LocalFailed("boom", "Generating sign-in data",
                                      cause=anisette.AnisetteError("local anisette: boom"))
            with mock.patch.object(gsa, "GrandSlam", return_value=mock.Mock()), \
                    mock.patch.object(gsa, "login_through", side_effect=login_through), \
                    mock.patch.object(gsa, "saved_session", return_value=None):
                with self.assertRaises(gsa.Other) as caught:
                    gsa.login("me@example.com", "pw", lambda p: None, lambda s: None,
                              None, self.home, local=True)
            if code_sent:
                self.assertNotIsInstance(caught.exception, gsa.LocalFailed)
                self.assertIn("already sent", str(caught.exception))
            else:
                self.assertIsInstance(caught.exception, gsa.LocalFailed)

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
                                  side_effect=gsa.LocalFailed(
                                      "boom", "Generating sign-in data",
                                      cause=anisette.AnisetteError("local anisette: boom"))), \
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
                                  lambda email, only=False, local=None, expired=False:
                                  seen.update(email=email, only=only, local=local)):
            return a._call(job), runs, seen

    def test_retry_with_a_server_signs_in_and_refreshes_again(self):
        (result, error, _title, _silent), runs, seen = self.call("Retry with a server")
        self.assertEqual((result, error), ("Quick refresh done.", None))
        self.assertEqual(len(runs), 2)
        self.assertEqual(seen, {"email": "me@example.com", "only": True, "local": False})

    def test_temporary_mid_work_asks_about_no_server(self):
        a = app_mod.App()
        a.local.tool = "apps"
        a.apple_pair = (None, FakeAccount())

        def job(app):
            raise gsa.LocalFailed("x", cause=gsa.Other("HTTP 502 from Apple"))

        with mock.patch.object(a, "choose", side_effect=AssertionError("chose")), \
                mock.patch.object(a, "_sign_in", side_effect=AssertionError("signed in")):
            result, error, title, _silent = a._call(job)
        self.assertIsNone(result)
        self.assertEqual((title, error),
                         ("Connection failed",
                          "Temporarily unable to connect. Please try again later."))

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


OLD_INFO = {"client_info": "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> "
                           "<com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            "user_agent": "akd/1.0"}
NEW_INFO = {"client_info": "<MacBookPro15,1> <Mac OS X;10.15.2;19C57> "
                           "<com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            "user_agent": "akd/2.0"}


class ResumeKindAndKeptClaim(unittest.TestCase):
    """Resuming a saved sign-in: temporary failures ask for no password,
    Apple's limits say wait, only a sign-in really gone asks again; and
    what the sign-in claimed is kept with the route, so the server isn't
    asked what it advertises on every restart."""

    def setUp(self):
        self.home = helpers.scratch("resume")
        os.makedirs(os.path.join(state.home(), self.home), exist_ok=True)

    def resume(self, fresh=False, token_errors=(), advertised_info=None,
               claim=anisette.ADVERTISED, kept=None, write=True):
        calls, asked, tokens = [], [], []
        errors = list(token_errors)
        account = mock.Mock(home=self.home, email="me@example.com")
        account.token_fresh = lambda: fresh

        class FakeGS:
            def __init__(self, server, adv, claim_, home="", progress=None, cancel=None):
                calls.append((server, adv, claim_))
                self.anisette = mock.Mock(stage="")

        def app_token(gs, account):
            tokens.append(gs)
            if errors:
                raise errors.pop(0)

        if write:
            gsa._save_route("https://one.example", claim, self.home, kept)
        patches = [
            mock.patch.object(gsa, "saved_session", return_value=account),
            mock.patch.object(gsa, "GrandSlam", FakeGS),
            mock.patch.object(gsa, "app_token", app_token),
            mock.patch.object(anisette, "advertised",
                              lambda client, server: asked.append(server)
                              or dict(advertised_info or OLD_INFO)),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        try:
            return gsa.resume(lambda a: None, self.home), calls, asked, tokens
        except Exception as e:
            return e, calls, asked, tokens

    def test_kind_by_error_number_not_class(self):
        def checked(code):
            try:
                gsa.check({"Status": {"ec": code, "em": "words"}})
            except Exception as e:
                return e
        self.assertEqual(gsa.failure_kind(checked(-20101)), "expired")
        self.assertEqual(gsa.failure_kind(checked(-22406)), "wait")
        self.assertEqual(gsa.failure_kind(checked(-20970)), "temporary")
        self.assertEqual(gsa.failure_kind(checked(-29004)), "expired")
        self.assertEqual(gsa.failure_kind(checked(-20209)), "locked")
        self.assertEqual(gsa.failure_kind(gsa.Stop("429")), "wait")
        self.assertEqual(gsa.failure_kind(gsa.ServiceRefused("HTTP 503")), "temporary")
        self.assertEqual(gsa.failure_kind(gsa.Other("Apple error -12345")), "temporary")
        self.assertEqual(gsa.failure_kind(anisette.AnisetteError("down")), "temporary")
        self.assertEqual(gsa.failure_kind(RuntimeError("not signed in")), "expired")
        self.assertEqual(gsa.failure_kind(RuntimeError("https://x cannot sign in as advertised")), "expired")
        self.assertEqual(gsa.failure_kind(gsa.LocalFailed("x", cause=gsa.Stop("429"))), "wait")
        self.assertEqual(gsa.failure_kind(
            gsa.LocalFailed("x", cause=checked(-20209))), "locked")
        self.assertEqual(gsa.failure_kind(anisette.NotMade("-80045 refused")), "expired")
        # One classification for both routes: Apple stumbling on the
        # local route is temporary, exactly as on a server; only
        # generation itself is "local", the one kind asked about a
        # server for.
        self.assertEqual(gsa.failure_kind(
            gsa.LocalFailed("x", cause=gsa.ServiceRefused("HTTP 503"))), "temporary")
        self.assertEqual(gsa.failure_kind(
            gsa.LocalFailed("x", cause=gsa.Other("HTTP 502 from Apple"))), "temporary")
        self.assertEqual(gsa.failure_kind(
            gsa.LocalFailed("x", cause=anisette.AnisetteError("local anisette: boom"))), "local")
        self.assertEqual(gsa.failure_kind(gsa.LocalFailed("x")), "local")
        self.assertEqual(gsa.failure_kind(gsa.Offline("down")), "temporary")
        self.assertEqual(gsa.failure_kind(gsa.Unreachable("blocked")), "temporary")
        self.assertEqual(gsa.failure_kind(gsa.Cancelled()), "cancelled")

    def test_fresh_token_and_kept_claim_ask_nobody(self):
        result, calls, asked, tokens = self.resume(fresh=True, kept=OLD_INFO,
                                                   advertised_info=NEW_INFO)
        self.assertNotIsInstance(result, Exception, result)
        self.assertEqual((asked, tokens), ([], []))     # no request at all
        self.assertEqual(calls[0][1], OLD_INFO)

    def test_old_account_asked_once_then_kept(self):
        result, calls, asked, tokens = self.resume(advertised_info=OLD_INFO)
        self.assertNotIsInstance(result, Exception, result)
        self.assertEqual(len(asked), 1)
        self.assertEqual(gsa.saved_route_info(self.home), OLD_INFO)
        result, calls, asked, tokens = self.resume(fresh=True, write=False,
                                                   advertised_info=NEW_INFO)
        self.assertNotIsInstance(result, Exception, result)
        self.assertEqual(asked, [], "the second restart doesn't ask the server")

    def test_failed_resume_keeps_nothing_new(self):
        result, calls, asked, tokens = self.resume(
            token_errors=[gsa.Other("boom")], advertised_info=OLD_INFO)
        self.assertIsInstance(result, gsa.Other)
        self.assertIsNone(gsa.saved_route_info(self.home))

    def test_refused_kept_claim_asks_once_and_retries_only_if_changed(self):
        result, calls, asked, tokens = self.resume(
            kept=OLD_INFO, token_errors=[gsa.ServiceRefused("HTTP 503")],
            advertised_info=OLD_INFO)
        self.assertIsInstance(result, gsa.ServiceRefused)
        self.assertEqual((len(asked), len(tokens)), (1, 1), "same claim: no retry")
        result, calls, asked, tokens = self.resume(
            kept=OLD_INFO, token_errors=[gsa.IdentityRefused("-80045 refused")],
            advertised_info=NEW_INFO)
        self.assertNotIsInstance(result, Exception, result)
        self.assertEqual((len(asked), len(tokens)), (1, 2))
        self.assertEqual(gsa.saved_route_info(self.home), NEW_INFO)

    def test_network_temporary_never_asks_the_server(self):
        # A stumble says nothing about the claim: the server isn't
        # asked what it advertises now, however the failure arrived.
        for error in (RuntimeError("gsa.apple.com: timed out"),
                      gsa.Other("HTTP 502 from Apple"),
                      anisette.AnisetteError("server down"),
                      gsa.Offline("down"), gsa.Unreachable("blocked")):
            result, calls, asked, tokens = self.resume(
                kept=OLD_INFO, token_errors=[error], advertised_info=NEW_INFO)
            self.assertIs(result, error)
            self.assertEqual(asked, [], error)

    def test_wait_and_expired_never_retry(self):
        for error in (gsa.Stop("429"), gsa.WrongPassword("-20101 refused")):
            if isinstance(error, gsa.WrongPassword):
                error.code = -20101
            result, calls, asked, tokens = self.resume(
                kept=OLD_INFO, token_errors=[error], advertised_info=NEW_INFO)
            self.assertIs(result, error)
            self.assertEqual(asked, [])

    def test_hand_claim_is_not_kept_and_hand_fields_are_laid_over(self):
        gsa._save_route("https://one.example", anisette.CUSTOM, self.home, OLD_INFO)
        self.assertIsNone(gsa.saved_route_info(self.home))
        with mock.patch.object(anisette, "client_config",
                               return_value={"userAgent": "Hand/1", "customXcodeVersion": "99"}):
            info = anisette.claim_info(anisette.ADVERTISED, OLD_INFO)
        self.assertEqual((info["user_agent"], info["xcode_version"]), ("Hand/1", "99"))
        self.assertEqual(anisette.claim_info(anisette.ADVERTISED, OLD_INFO, {}), OLD_INFO)

    def test_url_bag_asked_once_when_needed(self):
        gs = object.__new__(gsa.GrandSlam)
        gs.bag, gs.bag_lock = None, threading.Lock()
        asked = []
        with mock.patch.object(gsa.GrandSlam, "_url_bag",
                               lambda self: asked.append(1) or {"gsService": "https://x"}):
            self.assertEqual(gs.url("gsService"), "https://x")
            self.assertEqual(gs.url("gsService"), "https://x")
        self.assertEqual(len(asked), 1)


class ResumeAnswers(unittest.TestCase):
    """What app.apple does with each kind: no password for temporary,
    wait in Ann's words, the expired popup only when really gone."""

    def apple(self, error):
        a = app_mod.App()
        saved = FakeAccount()
        seen = {}
        with mock.patch.object(app_mod.accounts, "in_use", return_value=saved), \
                mock.patch.object(gsa, "resume", side_effect=error), \
                mock.patch.object(a, "ask", side_effect=AssertionError("asked")), \
                mock.patch.object(a, "choose", side_effect=AssertionError("chose")), \
                mock.patch.object(a, "_sign_in",
                                  lambda email, only=False, local=None, expired=False:
                                  seen.update(email=email, expired=expired) or "signed in"):
            try:
                return a.apple(), seen
            except Exception as e:
                return e, seen

    def test_temporary_asks_for_no_password(self):
        result, seen = self.apple(gsa.Other("boom"))
        self.assertIsInstance(result, app_mod.Failure)
        self.assertEqual((result.title, str(result)),
                         ("Connection failed",
                          "Temporarily unable to connect. Please try again later."))
        self.assertEqual(seen, {})

    def test_wait_says_wait(self):
        result, seen = self.apple(gsa.Stop("429"))
        self.assertEqual((result.title, str(result)),
                         ("Too many sign-in attempts",
                          "Apple has temporarily limited sign-in attempts. "
                          "Please try again later."))
        result, seen = self.apple(gsa.LocalFailed("x", cause=gsa.Stop("429")))
        self.assertEqual(result.title, "Too many sign-in attempts")

    def test_locked_says_unlock_not_wait(self):
        # Locked is not throttling: waiting never unlocks an account,
        # on either route, and no password or server is asked for.
        try:
            gsa.check({"Status": {"ec": -20209, "em": "locked"}})
        except Exception as e:
            locked = e
        for error in (locked, gsa.LocalFailed("x", cause=locked)):
            result, seen = self.apple(error)
            self.assertIsInstance(result, app_mod.Failure)
            self.assertEqual((result.title, str(result)),
                             ("Account locked",
                              "This Apple ID has been locked. Please unlock it on "
                              "Apple's website and try again."))
            self.assertEqual(seen, {})

    def test_expired_asks_again_and_says_so(self):
        error = gsa.WrongPassword("-20101 refused")
        error.code = -20101
        result, seen = self.apple(error)
        self.assertEqual(result, "signed in")
        self.assertEqual(seen, {"email": "me@example.com", "expired": True})
        a = app_mod.App()
        with mock.patch.object(a, "ask", return_value=None) as ask:
            with self.assertRaises(app_mod.Cancelled):
                a._sign_in("me@example.com", expired=True)
        self.assertEqual(ask.call_args.args[1:3],
                         ("Sign-in has expired",
                          "The saved sign-in has expired. Please sign in again."))

    def test_local_temporary_asks_about_no_server(self):
        # Apple stumbling on the local route: the settled connection
        # words, no server popup, no password -- the same answer the
        # server route gives (the helper's choose/ask raise if called).
        for cause in (gsa.ServiceRefused("HTTP 503"), gsa.Other("HTTP 502 from Apple")):
            result, seen = self.apple(gsa.LocalFailed("x", cause=cause))
            self.assertIsInstance(result, app_mod.Failure)
            self.assertEqual((result.title, str(result)),
                             ("Connection failed",
                              "Temporarily unable to connect. Please try again later."))
            self.assertEqual(seen, {})

    def test_offline_and_unreachable_use_the_settled_words(self):
        for error in (gsa.Offline("down"), gsa.Unreachable("blocked")):
            result, seen = self.apple(error)
            self.assertIsInstance(result, app_mod.Failure)
            self.assertEqual((result.title, str(result)),
                             ("Connection failed",
                              "Temporarily unable to connect. Please try again later."))
            self.assertEqual(seen, {})

    def test_fresh_token_says_nothing_stale_token_speaks(self):
        for fresh, spoken in ((True, []), (False, ["Signing in with the saved sign-in"])):
            a = app_mod.App()
            saved = FakeAccount()
            saved.token_fresh = lambda fresh=fresh: fresh
            pair = (None, saved)
            with mock.patch.object(app_mod.accounts, "in_use", return_value=saved), \
                    mock.patch.object(gsa, "resume", return_value=pair), \
                    mock.patch.object(a, "_signed_in", lambda p: p), \
                    mock.patch.object(a, "status") as status:
                self.assertIs(a.apple(), pair)
            self.assertEqual([c.args[0] for c in status.call_args_list], spoken)

    def test_login_temporary_and_offline_use_the_settled_words(self):
        for error in (gsa.LocalFailed("x", cause=gsa.ServiceRefused("HTTP 503")),
                      gsa.Offline("down"), gsa.Unreachable("blocked")):
            a = app_mod.App()
            with mock.patch.object(gsa, "login", side_effect=error), \
                    mock.patch.object(a, "choose", side_effect=AssertionError("chose")):
                with self.assertRaises(app_mod.Failure) as caught:
                    a._login("me@example.com", "pw", "")
            self.assertEqual((caught.exception.title, str(caught.exception)),
                             ("Connection failed",
                              "Temporarily unable to connect. Please try again later."))

    def test_login_local_identity_refused_asks_about_a_server_once(self):
        # A whole sign-in is the one place switching route can still
        # get in: asked, never silent, and only once.
        refused = gsa.LocalFailed("x", cause=gsa.IdentityRefused("-80045 refused"))
        a = app_mod.App()
        routes = []
        def login(email, password, ask, status, client, home, local=None,
                  progress=None, cancel=None):
            routes.append(local)
            if local is not False:
                raise refused
            return "signed in"
        with mock.patch.object(gsa, "login", side_effect=login), \
                mock.patch.object(a, "choose", return_value="Retry with a server") as choose:
            self.assertEqual(a._login("me@example.com", "pw", "", local=True), "signed in")
        self.assertEqual(routes, [True, False])
        self.assertEqual(choose.call_args.args,
                         ("Apple refused the sign-in identity",
                          "Apple did not accept the identity generated on this iPhone. "
                          "You can retry with a server.",
                          ["Retry with a server"]))
        # Saying no switches nothing.
        a = app_mod.App()
        with mock.patch.object(gsa, "login", side_effect=refused), \
                mock.patch.object(a, "choose", return_value=None):
            with self.assertRaises(app_mod.Cancelled):
                a._login("me@example.com", "pw", "", local=True)

    def test_resume_identity_refused_asks_for_password_not_a_server(self):
        # The server question belongs to a whole sign-in alone: a saved
        # sign-in whose identity is refused asks for the password (the
        # helper's choose raises if called).
        result, seen = self.apple(
            gsa.LocalFailed("x", cause=gsa.IdentityRefused("-80045 refused")))
        self.assertEqual(result, "signed in")
        self.assertEqual(seen, {"email": "me@example.com", "expired": True})

    def test_quiet_background_read_stays_quiet(self):
        a = app_mod.App()
        saved = FakeAccount()
        with mock.patch.object(app_mod.accounts, "in_use", return_value=saved), \
                mock.patch.object(gsa, "resume", side_effect=gsa.Other("boom")), \
                mock.patch.object(a, "ask", side_effect=AssertionError("asked")):
            self.assertTrue(a.spawn_task("portal", "Developer portal",
                                         lambda app: app.apple(), quiet=True))
            for _ in range(100):
                if not a.i["task"] or not a.i["task"]["running"]:
                    break
                time.sleep(0.02)
        self.assertIsNone(a.i["task"])
        self.assertIsNone(a.i["error_popup"])


if __name__ == "__main__":
    unittest.main()

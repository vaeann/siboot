"""The verification-code flow after Ann's sign-in sent her several codes:
the popup first (choose when there are several destinations, "sending"
before the code goes out when there is one, straight to typing when Apple
already pushed one), a check that never reached Apple re-checked in the
same popup without a new code, and the brake — once a code has gone out,
no failure switches anisette server or identity and starts over. Plus the
anisette headers the second factor shares instead of re-asking each step.

    python3 -I tests/test_codeflow.py"""

import json
import os
import plistlib
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401  (a scratch SIBOOT_HOME)
from siboot import app as app_mod, http as bhttp  # noqa: E402
from siboot.apple import anisette, gsa  # noqa: E402


class Headers:
    routing_info = "17106176"

    def cpd(self):
        return {"bootstrap": True}

    def pairs(self):
        return [("X-Apple-I-MD", "x")]


class Response:
    def __init__(self, status, body=b""):
        self.status, self.body = status, body
        self.ok = 200 <= status < 300

    def read(self):
        return self.body


def _json(v):
    return json.dumps(v).encode()


class FakeApple:
    """GrandSlam as second_factor uses it: /auth lists the ways, PUT sends
    a phone code, POST checks it, the device endpoints likewise. Scripted
    failures: `check_failures` checks that never reach Apple, `send_error`
    a service error on sending, `refuse_send` an HTTP status."""

    def __init__(self, numbers=((1, "+86 ••• ••• 1234", False),), no_devices=True):
        self.numbers, self.no_devices = list(numbers), no_devices
        self.calls, self.code = [], "123456"
        self.check_failures, self.send_error, self.refuse_send = 0, None, None
        self.http = self
        self.header_asks = 0

    def url(self, key):
        return "https://gsa.example/" + key

    def headers(self):
        self.header_asks += 1
        return Headers()

    def base_headers(self, as_json):
        return {}

    def get(self, url, headers=None):
        self.calls.append(("GET", url, None))
        if url == "https://gsa.apple.com/auth":
            return Response(200, _json({"trustedPhoneNumbers": [
                {"id": i, "numberWithDialCode": shown,
                 "pushMode": "voice" if calls else "sms"}
                for i, shown, calls in self.numbers],
                "noTrustedDevices": self.no_devices}))
        if url.endswith("trustedDeviceSecondaryAuth"):
            return Response(200)
        if url.endswith("validateCode"):
            if self.check_failures:
                self.check_failures -= 1
                raise bhttp.HttpError("it did not answer in time")
            ok = headers["security-code"] == self.code
            return Response(200, plistlib.dumps({"Status": {"ec": 0 if ok else -21669}}))
        raise AssertionError(url)

    def put(self, url, headers=None, json=None):
        self.calls.append(("PUT", url, json))
        if self.refuse_send:
            return Response(self.refuse_send, b"")
        if self.send_error:
            return Response(423, _json({"serviceErrors": [
                {"code": self.send_error, "message": "Too many verification codes"}]}))
        return Response(200, b"{}")

    def post(self, url, headers=None, json=None):
        self.calls.append(("POST", url, json))
        if self.check_failures:
            self.check_failures -= 1
            raise bhttp.HttpError("it did not answer in time")
        if json["securityCode"]["code"] == self.code:
            return Response(200, b"{}")
        return Response(400, _json({"serviceErrors": [
            {"code": "-21669", "message": "Incorrect code"}]}))

    def sends(self):
        return [c for c in self.calls
                if c[0] == "PUT" or c[1].endswith("trustedDeviceSecondaryAuth")]


class Ask:
    """The popup as app.ask_code drives it: a "sending" prompt is shown,
    its work() runs under it, and the prompt work() returns is shown in
    the same popup; each shown prompt takes the next scripted answer.
    `seen` records (phase, message, sends so far) at show time."""

    def __init__(self, apple, answers):
        self.apple, self.answers, self.seen = apple, list(answers), []

    def __call__(self, prompt):
        self.seen.append((prompt.phase, prompt.message, len(self.apple.sends()), prompt))
        if prompt.phase == "sending":
            nxt = prompt.work()
            self.seen.append((nxt.phase, nxt.message, len(self.apple.sends()), nxt))
        return self.answers.pop(0) if self.answers else None


SPD = {"adsid": "1", "GsIdmsToken": "t"}


class CodeFlow(unittest.TestCase):
    def run_flow(self, apple, answers, by_phone=True, sent=False, flow=None):
        ask = Ask(apple, answers)
        self.statuses = []
        gsa.second_factor(apple, SPD, by_phone, sent, ask, flow, self.statuses.append)
        return ask

    def test_one_destination_popup_first_then_send_then_type(self):
        # Ann's case: no trusted devices, one number. The sending popup is
        # up before anything is sent; no tap is asked for.
        apple = FakeApple()
        ask = self.run_flow(apple, ["123456"])
        self.assertEqual([(p, s) for p, _, s, _ in ask.seen],
                         [("sending", 0), ("input", 1)])
        self.assertIn("Texting a code to +86", ask.seen[0][1])
        self.assertIn("Enter the code Apple texted to +86", ask.seen[1][1])
        self.assertEqual(len(apple.sends()), 1)
        # The status line follows the real steps: the code is on its
        # way and waited for, then checked.
        self.assertEqual(self.statuses, ["Waiting for the verification code", "Verifying the code"])

    def test_several_destinations_choose_before_any_send(self):
        apple = FakeApple(numbers=((1, "+86 ••• 1234", False), (2, "+1 ••• 77", False)),
                          no_devices=False)
        ask = self.run_flow(apple, ["text:2", "123456"])
        self.assertEqual([(p, s) for p, _, s, _ in ask.seen],
                         [("choose", 0), ("sending", 0), ("input", 1)])
        self.assertEqual(apple.sends()[0][2], {"phoneNumber": {"id": 2}, "mode": "sms"})
        self.assertEqual(self.statuses, ["Choose how the code is sent.",
                                         "Waiting for the verification code", "Verifying the code"])

    def test_pushed_code_goes_straight_to_typing(self):
        apple = FakeApple(no_devices=False)
        flow = {}
        ask = self.run_flow(apple, ["123456"], by_phone=False, sent=True, flow=flow)
        self.assertEqual([(p, s) for p, _, s, _ in ask.seen], [("input", 0)])
        self.assertTrue(flow["code_sent"])

    def test_check_timeout_rechecks_same_code_no_new_send(self):
        apple = FakeApple()
        apple.check_failures = 1
        ask = self.run_flow(apple, ["123456", "retry"])
        self.assertEqual(len(apple.sends()), 1)
        retry_prompt = ask.seen[-1][3]
        self.assertTrue(retry_prompt.retry)
        self.assertIn("the code wasn't checked", retry_prompt.message)
        posts = [c for c in apple.calls if c[0] == "POST"]
        self.assertEqual([c[2]["securityCode"]["code"] for c in posts],
                         ["123456", "123456"])

    def test_wrong_code_then_right_in_the_popup(self):
        apple = FakeApple()
        ask = self.run_flow(apple, ["654321", "123456"])
        self.assertIn("wrong or has expired", ask.seen[-1][1])
        self.assertEqual(len(apple.sends()), 1)
        # Wrong code: verifying, then waiting again for the next try.
        self.assertEqual(self.statuses, ["Waiting for the verification code", "Verifying the code",
                                         "Waiting for the verification code", "Verifying the code"])

    def test_too_many_codes_asks_for_the_last_one(self):
        apple = FakeApple()
        apple.send_error = "-22979"
        ask = self.run_flow(apple, ["123456"])
        self.assertIn("too many codes have been sent", ask.seen[-1][1])
        self.assertIn("last one you received", ask.seen[-1][1])

    def test_cancel_at_choose_and_at_input_stops(self):
        apple = FakeApple(numbers=((1, "+86 ••• 1234", False), (2, "+1 ••• 77", False)))
        with self.assertRaises(gsa.Cancelled):
            self.run_flow(apple, [None])
        self.assertEqual(apple.sends(), [])
        apple = FakeApple()
        with self.assertRaises(gsa.Cancelled):
            self.run_flow(apple, [None])
        self.assertEqual(len(apple.sends()), 1)   # the one already sent, no more

    def test_refused_before_a_choice_is_nocode_and_no_brake(self):
        apple = FakeApple()
        apple.refuse_send = 403
        flow = {}
        with self.assertRaises(gsa.NoCode):
            self.run_flow(apple, [], flow=flow)
        self.assertFalse(flow.get("code_sent"))

    def test_refused_after_a_choice_offers_other_ways(self):
        apple = FakeApple(numbers=((1, "+86 ••• 1234", False), (2, "+1 ••• 77", False)))
        apple.refuse_send = 403
        ask = Ask(apple, ["text:1", None])
        with self.assertRaises(gsa.Cancelled):
            gsa.second_factor(apple, SPD, True, False, ask, {})
        self.assertIn("did not send it that way", ask.seen[-1][1])


class Brake(unittest.TestCase):
    """login(): after a code has gone out, a failure stops instead of
    switching server/claim; before that, switching still happens."""

    def attempt(self, failures):
        """gsa.login with scripted per-claim outcomes: each is an exception
        to raise (after marking the flow as its second entry says) or an
        account. Returns (claims tried, result-or-exception)."""
        tried = []

        def login_through(gs, email, password, ask, trying, keep, flow, status=None):
            outcome, code_sent = failures[len(tried)]
            tried.append(gs)
            if code_sent:
                flow["code_sent"] = True
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        account = mock.Mock(home="")
        with mock.patch.object(gsa, "candidate_servers",
                               return_value=["https://one.example", "https://two.example"]), \
                mock.patch.object(gsa.anisette, "advertised", return_value={}), \
                mock.patch.object(gsa.anisette, "claims", return_value=["a", "b"]), \
                mock.patch.object(gsa.anisette, "claim_info",
                                  return_value={"client_info": "<Mac>"}), \
                mock.patch.object(gsa, "GrandSlam",
                                  side_effect=lambda s, a, c, h: mock.Mock(
                                      anisette_lock=threading.Lock())), \
                mock.patch.object(gsa, "login_through", side_effect=login_through), \
                mock.patch.object(gsa, "saved_route", return_value=None), \
                mock.patch.object(gsa, "_save_route"):
            try:
                return tried, gsa.login("a@example.com", "pw", lambda p: None,
                                        lambda s: None, None)
            except Exception as e:
                return tried, e

    def test_failure_after_code_sent_stops_no_switch(self):
        for outcome in (gsa.Other("it did not answer in time"), gsa.NoCode("HTTP 403"),
                        gsa.ServiceRefused("HTTP 503"), gsa.Mismatch("-29004 x")):
            tried, result = self.attempt([(outcome, True), (mock.Mock(home=""), False)])
            self.assertEqual(len(tried), 1, outcome)
            self.assertIsInstance(result, gsa.LoginError)

    def test_failure_before_any_code_still_switches(self):
        account = mock.Mock(home="")
        tried, result = self.attempt([(gsa.Other("it did not answer in time"), False),
                                      (account, False)])
        self.assertEqual(len(tried), 2)
        self.assertEqual(result[1], account)


class SharedHeaders(unittest.TestCase):
    def grand_slam(self, outcomes):
        gs = gsa.GrandSlam.__new__(gsa.GrandSlam)
        gs.http, gs.recent = None, None
        gs.anisette_lock = threading.Lock()
        asks = []

        class FakeAnisette:
            def headers(self, client, gs_, sim=None):
                asks.append(1)
                outcome = outcomes.pop(0)
                if isinstance(outcome, Exception):
                    raise outcome
                return outcome

        gs.anisette = FakeAnisette()
        return gs, asks

    def test_second_factor_steps_share_one_set(self):
        gs, asks = self.grand_slam([Headers()])
        for _ in range(3):
            self.assertIsNotNone(gs.headers_cached())
        self.assertEqual(len(asks), 1)
        gs.recent = (time.monotonic() - 31, Headers())   # stale: asked again
        outcomes = [Headers()]
        gs.anisette.headers = lambda client, gs_, sim=None: outcomes.pop(0)
        gs.headers_cached()

    def test_a_timeout_is_asked_once_more_in_place(self):
        gs, asks = self.grand_slam([anisette.AnisetteError("it did not answer in time"), Headers()])
        with mock.patch.object(gsa.time, "sleep", lambda s: None):
            self.assertIsNotNone(gs.headers())
        self.assertEqual(len(asks), 2)

    def test_forget_headers_drops_the_cache(self):
        gs, asks = self.grand_slam([Headers(), Headers()])
        gs.headers_cached()
        gs.forget_headers()
        gs.headers_cached()
        self.assertEqual(len(asks), 2)


@unittest.skipUnless(hasattr(app_mod.App, "ask_code"),
                     "app.ask_code not landed yet (interface batch)")
class AskCodePopup(unittest.TestCase):
    """app.ask_code: the sending popup is up while work() runs, then the
    same question becomes the input prompt; cancelling while sending
    stops without another send."""

    def bare_app(self):
        app = app_mod.App.__new__(app_mod.App)
        app.lock = threading.RLock()
        app.answers, app.local = {}, threading.local()
        app.i = {"question": None, "next_id": 0}
        app.stopped = lambda: False
        return app

    def test_sending_then_input_same_question(self):
        app = self.bare_app()
        seen = []

        def work():
            seen.append(dict(app.i["question"]))
            return gsa.CodePrompt("Enter the code.", [("again", "Send the code again")])

        result = []
        thread = threading.Thread(
            target=lambda: result.append(app.ask_code(
                gsa.CodePrompt("Texting a code…", [], phase="sending", work=work))))
        thread.start()
        for _ in range(200):
            q = app.i["question"]
            if q and q["phase"] == "input":
                break
            time.sleep(0.01)
        self.assertEqual(seen[0]["phase"], "sending")
        self.assertEqual(q["id"], seen[0]["id"])
        app.answer(q["id"], "123456")
        thread.join(5)
        self.assertEqual(result, ["123456"])
        self.assertIsNone(app.i["question"])

    def test_cancel_while_sending(self):
        app = self.bare_app()

        def work():
            app.answer(app.i["question"]["id"], None)
            return gsa.CodePrompt("Enter the code.", [])

        self.assertIsNone(app.ask_code(
            gsa.CodePrompt("Sending…", [], phase="sending", work=work)))
        self.assertIsNone(app.i["question"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Settings › Developer portal: what siboot asks Apple for each thing the page
does, and what the page is shown after it. Apple is a stand-in that keeps a
team's App IDs, app groups, profiles and devices, and answers the calls
(developerservices2.apple.com's plists) as it does.

    python3 -I tests/test_devportal.py"""

import base64
import datetime
import json
import os
import plistlib
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_tools import Case  # noqa: E402
from siboot import app as app_mod, http, state, web  # noqa: E402
from siboot.apple import gsa, portal  # noqa: E402

UDID = "00008140-001122334455001C"
OTHER = "00008030-00AABBCCDDEE002E"
SOON = datetime.datetime(2030, 1, 2, 3, 4, 5)


class Answer:
    def __init__(self, body, status=200):
        self.body, self.status, self.ok = body, status, status == 200

    def read(self):
        return self.body


class Apple:
    """One team at developerservices2.apple.com."""

    def __init__(self):
        self.asked = []             # (call, what was sent with it)
        self.refuse = {}            # call -> (code, Apple's words)
        self.down = False
        self.free = True
        self.left = 8
        self.delays = {}            # call -> seconds it takes to answer
        self.events = []            # (call, "start"/"end", when)
        self.active = self.most = 0
        self.lock = threading.Lock()
        self.app_ids = [self.app_id("A1", "com.example.one", "One", {"APG3427HIY": True, "push": False,
                                                                     "dataProtection": "", "inAppPurchase": True}),
                        self.app_id("A2", "com.example.two", "Two", {"gameCenter": True})]
        self.groups = [{"applicationGroup": "G1", "identifier": "group.com.example.one", "name": "One"},
                       {"applicationGroup": "G2", "identifier": "group.com.example.two", "name": "Two"}]
        self.given = {"A1": ["group.com.example.one"]}
        self.profiles = [self.listed("P1", "iOS Team Provisioning Profile: com.example.one", self.app_ids[0], True),
                         self.listed("P2", "By hand", self.app_ids[1], False)]
        self.devices = [{"deviceId": "D1", "deviceNumber": UDID.replace("-", "").lower(), "name": "My iPhone",
                         "deviceClass": "iphone", "status": "c"},
                        {"deviceId": "D2", "deviceNumber": OTHER, "name": "Old", "deviceClass": "ipad", "status": "r"}]

    @staticmethod
    def app_id(id, identifier, name, features):
        return {"appIdId": id, "identifier": identifier, "name": name, "features": features, "expirationDate": SOON}

    @staticmethod
    def listed(id, name, app, managed):
        return {"provisioningProfileId": id, "name": name, "UUID": "UUID-" + id, "type": "iOS Development",
                "appId": app, "isTeamProfile": managed, "dateExpire": SOON if managed else "2030-01-02T03:04:05Z"}

    def post(self, url, headers=None, body=b""):
        call = url.split("/QH65B2/")[1].split(".action")[0]
        sent = plistlib.loads(body)
        for k in ("clientId", "protocolVersion", "requestId", "userLocale"):
            sent.pop(k)
        with self.lock:
            self.asked.append((call, {k: v for k, v in sent.items() if k != "teamId"}))
            self.active += 1
            self.most = max(self.most, self.active)
            self.events.append((call, "start", time.monotonic()))
        try:
            time.sleep(self.delays.get(call, 0))
            if self.down:
                raise http.HttpError("connection reset")
            if call in self.refuse:
                code, words = self.refuse[call]
                return Answer(plistlib.dumps({"resultCode": code, "userString": words}))
            assert call == "listTeams" or sent["teamId"] == "TEAM123456", sent
            return Answer(plistlib.dumps(dict(getattr(self, call.split("/")[-1])(sent) or {}, resultCode=0)))
        finally:
            with self.lock:
                self.active -= 1
                self.events.append((call, "end", time.monotonic()))

    def last(self, *without):
        """The last thing asked that wasn't a list."""
        return next(x for x in reversed(self.asked) if not x[0].startswith("ios/list"))

    def listTeams(self, _):
        kinds = [{"name": "Xcode Free Provisioning Program" if self.free else "Apple Developer Program"}]
        teams = [{"teamId": "TEAM123456", "name": "Test", "type": "Individual", "memberships": kinds}]
        return {"teams": teams + getattr(self, "more_teams", [])}

    def listAppIds(self, _):
        return {"appIds": self.app_ids, "maxQuantity": 10, "availableQuantity": self.left}

    def listProvisioningProfiles(self, sent):
        assert sent["includeTeamProfiles"] is True
        return {"provisioningProfiles": self.profiles}

    def listAllDevelopmentCerts(self, _):
        return {"certificates": []}

    def listApplicationGroups(self, _):
        return {"applicationGroupList": self.groups}

    def listDevices(self, _):
        return {"devices": self.devices}

    def addAppId(self, sent):
        self.app_ids.append(self.app_id("A3", sent["identifier"], sent["name"], {}))
        return {"appId": self.app_ids[-1]}

    def updateAppId(self, sent):
        app = next(a for a in self.app_ids if a["appIdId"] == sent["appIdId"])
        app["features"].update({k: v for k, v in sent.items() if k not in ("appIdId", "teamId")})
        return {"appId": app}

    def deleteAppId(self, sent):
        self.app_ids = [a for a in self.app_ids if a["appIdId"] != sent["appIdId"]]

    def assignApplicationGroupToAppId(self, sent):
        assert isinstance(sent["applicationGroups"], list)
        self.given[sent["appIdId"]] = [g["identifier"] for g in self.groups
                                       if g["applicationGroup"] in sent["applicationGroups"]]

    def downloadTeamProvisioningProfile(self, sent):
        p = {"Entitlements": {"com.apple.security.application-groups": self.given.get(sent["appIdId"], [])}}
        return {"provisioningProfile": {"encodedProfile": b"cms" + plistlib.dumps(p) + b"cms"}}

    def downloadProvisioningProfile(self, sent):
        return {"provisioningProfile": {"encodedProfile": b"profile " + sent["provisioningProfileId"].encode()}}

    def deleteProvisioningProfile(self, sent):
        self.profiles = [p for p in self.profiles if p["provisioningProfileId"] != sent["provisioningProfileId"]]

    def addApplicationGroup(self, sent):
        self.groups.append({"applicationGroup": "G3", "identifier": sent["identifier"], "name": sent["name"]})
        return {"applicationGroup": self.groups[-1]}

    def updateApplicationGroup(self, sent):
        next(g for g in self.groups if g["applicationGroup"] == sent["applicationGroup"])["name"] = sent["name"]

    def deleteApplicationGroup(self, sent):
        self.groups = [g for g in self.groups if g["applicationGroup"] != sent["applicationGroup"]]

    def addDevice(self, sent):
        self.devices.append({"deviceId": "D3", "deviceNumber": sent["deviceNumber"], "name": sent["name"], "status": "c"})

    def updateDevice(self, sent):
        next(d for d in self.devices if d["deviceNumber"] == sent["deviceNumber"])["name"] = sent["name"]

    def deleteDevice(self, sent):
        next(d for d in self.devices if d["deviceNumber"] == sent["deviceNumber"])["status"] = "r"


class Headers:
    pairs = staticmethod(lambda: [])


class Session:
    """GrandSlam's part in a portal call: its headers and connection."""

    def __init__(self, apple):
        self.http = apple

    portal_headers = lambda self: Headers
    base_headers = lambda self, as_json: {}


def stand_in(app, apple):
    """`app`, signed in, with Apple stood in for."""
    account = gsa.Account("a@example.com", xcode_token="t")
    account.save()
    app.apple = lambda account=None: (Session(apple), account or gsa.Account.load(''))
    app._show_accounts()


class Portal(Case):
    def setUp(self):
        super().setUp()
        self.at = Apple()
        stand_in(self.siboot, self.at)

    def do(self, action, **r):
        """An action from the page, once its task has ended."""
        self.assertEqual(self.act(action, **r), {"ok": True})
        task = self.ended()
        self.state = self.siboot.snapshot()
        return task

    def done(self, action, **r):
        task = self.do(action, **r)
        self.assertEqual(task["error"], "")
        return task["result"]

    def refused(self, action, **r):
        task = self.do(action, **r)
        self.assertEqual(task["result"], "")
        # Every portal error is a popup, not the red box (Ann).
        self.assertTrue(task["error_popup"])
        self.assertTrue(task["error_title"])
        self.siboot.dismiss("error")        # read, as the page's button does
        return task["error"]

    def load_all(self):
        """Every list read by hand from its own page, as a user opening
        each in turn would: the portal's page itself reads only the
        App IDs (Ann's light reading)."""
        for part in ("app_ids", "profiles", "certs", "groups", "devices"):
            self.done("portal", part=part)
        return self.state

    def quiet_done(self):
        """The quiet reading behind a page has ended."""
        self.until(lambda: self.siboot.developer._quota_thread is None, "the quiet reading's end")
        self.state = self.siboot.snapshot()
        return self.state

    def backdate_asked(self, seconds=301):
        """Every list as if last asked after `seconds` ago, in memory
        and in the cache alike."""
        at = time.time() - seconds
        for key in list(self.siboot.developer._asked):
            self.siboot.developer._asked[key] = at
        cache = state.path("portal-cache-TEAM123456.json")
        if os.path.isfile(cache):
            with open(cache) as f:
                data = json.load(f)
            data["asked_at"] = {part: at for part in ("app_ids", "profiles", "certs", "groups", "devices")}
            data.pop("read_at", None)
            with open(cache, "w") as f:
                json.dump(data, f)
        quota = state.path("app-id-quota-TEAM123456.json")
        if os.path.isfile(quota):
            with open(quota) as f:
                data = json.load(f)
            data["read_at"] = data["attempt_at"] = at
            with open(quota, "w") as f:
                json.dump(data, f)

    def names(self, part, key="name"):
        return [x[key] for x in (self.state["app_ids"] if part == "app_ids" else self.state["portal"][part])]


class Lists(Portal):
    def test_everything_the_team_has(self):
        self.load_all()
        s = self.state
        self.assertEqual(s["app_ids"][0], {"id": "A1", "identifier": "com.example.one", "name": "One",
                                           "expires": 1893553445, "capabilities": ["App Groups", "In-App Purchase"],
                                           "grouped": True})
        self.assertEqual((s["app_ids"][1]["capabilities"], s["app_ids"][1]["grouped"]), (["Game Center"], False))
        self.assertEqual(s["portal"]["groups"][0], {"id": "G1", "identifier": "group.com.example.one", "name": "One"})
        self.assertEqual(s["portal"]["profiles"], [
            {"id": "P1", "name": "iOS Team Provisioning Profile: com.example.one", "uuid": "UUID-P1",
             "identifier": "com.example.one", "kind": "iOS Development", "managed": True, "expires": 1893553445},
            {"id": "P2", "name": "By hand", "uuid": "UUID-P2", "identifier": "com.example.two",
             "kind": "iOS Development", "managed": False, "expires": 1893553445}])
        self.assertEqual([(d["name"], d["disabled"]) for d in s["portal"]["devices"]], [("My iPhone", False), ("Old", True)])
        self.assertEqual((s["certs"], s["portal"]["left"], s["portal"]["refused"]), ([], 8, {}))
        self.assertEqual(s["portal"]["teams"], 1)      # one team: no Change team on the page
        self.assertEqual(s["account"]["team_name"], "Test")

    def test_how_many_teams_the_apple_id_has(self):
        self.at.free = False
        self.done("portal")          # the team in use is saved, so no asking which
        self.at.more_teams = [{"teamId": "TEAM654321", "name": "Other", "type": "Individual",
                               "memberships": [{"name": "Apple Developer Program"}]}]
        self.done("portal")          # a paid one's count is read again behind the lists
        self.assertEqual(self.state["portal"]["teams"], 2)

    def test_a_free_team_is_the_one_team_and_isnt_asked_about(self):
        self.done("portal")          # the first load reads and saves the team
        self.at.asked = []
        self.at.more_teams = [{"teamId": "TEAM654321", "name": "Other", "type": "Individual",
                               "memberships": [{"name": "Apple Developer Program"}]}]
        self.done("portal")
        self.assertEqual(self.state["portal"]["teams"], 1)
        self.assertNotIn("listTeams", [call for call, _ in self.at.asked])

    def test_a_paid_team_has_no_weekly_limit(self):
        self.at.free = False
        self.done("portal")
        self.assertIsNone(self.state["portal"]["left"])

    def test_one_list_refused_leaves_the_others(self):
        self.at.refuse["ios/listProvisioningProfiles"] = (1200, "Not for free teams.")
        self.done("portal", part="profiles")   # said refused in its place, no popup
        self.assertEqual(self.state["portal"]["refused"], {"profiles": "Not for free teams. (Apple code 1200)"})
        self.assertIsNone(self.state["portal"]["profiles"])
        self.done("portal", part="groups")
        self.assertEqual(self.names("groups"), ["One", "Two"])
        # Allowed again, it's there and no longer said to be refused.
        self.at.refuse.clear()
        self.done("portal", part="profiles")
        self.assertEqual((len(self.state["portal"]["profiles"]), self.state["portal"]["refused"]), (2, {}))

    def test_a_refused_list_is_said_in_its_place(self):
        # Nothing shown yet: refreshing by hand says it in the list's
        # place, no popup; the other lists weren't asked after at all.
        self.at.refuse["ios/listAppIds"] = (1100, "Your session has expired. Please log in.")
        self.done("portal")
        self.assertIsNone(self.state["app_ids"])
        self.assertEqual(self.state["portal"]["refused"],
                         {"app_ids": "Your session has expired. Please log in. (Apple code 1100)"})
        self.assertEqual([call for call, _ in self.at.asked if call.startswith("ios/list")],
                         ["ios/listAppIds"])

    def test_signing_in_is_said_in_the_button_not_a_popup(self):
        """Ann: in the portal the sign-in stage goes in the refresh
        button (the task's status), no progress popup over the page;
        its error is a popup, and cancelling leaves nothing behind."""
        seen = []

        def signing_in(app):
            app.local_progress("Generating sign-in data")
            snap = app.snapshot()
            seen.append(("signin_progress" in snap, snap["task"]["status"]))
            raise app_mod.Failure("Apple said no.")

        self.assertTrue(self.siboot.spawn_task(
            "portal", "Reading the developer portal", signing_in))
        task = self.ended()
        self.assertEqual(seen, [(False, "Generating sign-in data")])
        self.assertEqual((task["error"], task["error_popup"], task["error_title"]),
                         ("Apple said no.", True, "Reading the developer portal"))

        self.siboot.dismiss("error")        # the popup read
        def cancelled(app):
            raise app_mod.Cancelled("Sign-in cancelled.")

        self.assertTrue(self.siboot.spawn_task(
            "portal", "Reading the developer portal", cancelled))
        self.assertIsNone(self.ended())

    def test_no_connection_is_said_once(self):
        self.load_all()
        self.at.down = True
        self.assertIn("lost the connection to Apple", self.refused("portal"))
        self.assertEqual(self.names("groups"), ["One", "Two"])          # what was read stays

    def test_the_page_loads_it_by_itself(self):
        self.at.down = True
        self.assertEqual(self.act("portal", auto=True), {"ok": True})
        self.quiet_done()                                               # nobody asked for it: no error
        self.assertIsNone(self.state["task"])
        self.assertIsNone(self.state["error_popup"])
        self.at.down = False
        self.act("portal", auto=True)                                   # the failure started the five minutes
        self.quiet_done()
        self.assertIsNone(self.state["app_ids"])
        self.backdate_asked()
        self.act("portal", auto=True)
        self.quiet_done()
        self.assertEqual(len(self.state["app_ids"]), 2)                 # the App IDs alone
        self.assertIsNone(self.state["portal"]["devices"])

    def test_the_tools_share_its_lists(self):
        self.done("app_ids")
        self.assertEqual(self.names("app_ids"), ["One", "Two"])
        self.assertEqual(self.state["app_ids"][0]["capabilities"], ["App Groups", "In-App Purchase"])

    def test_gone_with_the_apple_id(self):
        self.done("portal")
        self.assertEqual(self.act("sign_out"), {"ok": True})
        s = self.siboot.snapshot()
        self.assertEqual((s["portal"], s["app_ids"], s["certs"]), (None, None, None))


class Cache(Portal):
    def restarted(self):
        """siboot started again: the cached lists show before anything is read."""
        app = app_mod.App()
        stand_in(app, self.at)
        return app, app.snapshot()

    def test_the_lists_show_at_once_after_a_restart(self):
        self.load_all()
        _app, s = self.restarted()
        self.assertEqual([a["identifier"] for a in s["app_ids"]], ["com.example.one", "com.example.two"])
        self.assertEqual((s["certs"], s["portal"]["left"], s["portal"]["teams"]), ([], 8, 1))
        self.assertEqual([g["name"] for g in s["portal"]["groups"]], ["One", "Two"])
        self.assertEqual(len(s["portal"]["profiles"]), 2)
        self.assertEqual(len(s["portal"]["devices"]), 2)

    def test_a_change_is_kept_for_the_next_opening(self):
        self.load_all()
        self.done("delete_group", id="G1")
        _app, s = self.restarted()
        self.assertEqual([g["name"] for g in s["portal"]["groups"]], ["Two"])

    def test_a_damaged_or_another_teams_cache_is_no_cache(self):
        self.load_all()
        cache = state.path("portal-cache-TEAM123456.json")
        with open(cache, "w") as f:
            f.write("{not json")
        _app, s = self.restarted()
        self.assertIsNone(s["portal"])
        self.done("portal")                       # read again, and kept again
        with open(state.path("team"), "w") as f:
            f.write("OTHERTEAM1\nOther\nfree\n")
        _app, s = self.restarted()
        self.assertIsNone(s["portal"])            # another team's lists aren't shown

    def test_a_failed_refresh_keeps_what_was_shown(self):
        self.load_all()
        self.at.down = True
        self.assertIn("lost the connection to Apple", self.refused("portal"))
        self.assertEqual(self.names("groups"), ["One", "Two"])
        self.at.down = False
        self.at.refuse["ios/listProvisioningProfiles"] = (1200, "Not for free teams.")
        # Refreshing that very list by hand says it; the cached list stays.
        self.assertIn("Not for free teams", self.refused("portal", part="profiles"))
        self.assertEqual(len(self.state["portal"]["profiles"]), 2)
        self.assertEqual(self.state["portal"]["refused"], {})
        self.at.refuse["ios/listAppIds"] = (1100, "Your session has expired. Please log in.")
        self.assertIn("session has expired", self.refused("portal"))
        self.assertEqual(self.names("groups"), ["One", "Two"])       # still shown

    def test_a_paid_teams_count_is_cached_and_brought_up_to_date(self):
        self.at.free = False
        self.done("portal")
        _app, s = self.restarted()
        self.assertEqual(s["portal"]["teams"], 1)             # shown from the cache
        self.at.more_teams = [{"teamId": "TEAM654321", "name": "Other", "type": "Individual",
                               "memberships": [{"name": "Apple Developer Program"}]}]
        self.done("portal")
        self.assertEqual(self.state["portal"]["teams"], 2)    # updated behind the lists
        _app, s = self.restarted()
        self.assertEqual(s["portal"]["teams"], 2)

    def test_signing_out_takes_the_cache_with_it(self):
        self.done("portal")
        self.assertTrue(os.path.isfile(state.path("portal-cache-TEAM123456.json")))
        self.assertEqual(self.act("sign_out"), {"ok": True})
        self.assertFalse(os.path.isfile(state.path("portal-cache-TEAM123456.json")))
        self.assertIsNone(self.siboot.snapshot()["portal"])


class Light(Portal):
    """Ann's light reading: opening the portal reads only the App IDs
    quietly, a list's page only that list, each at most every five
    minutes (a failure counting), and refreshing by hand reads the
    list in front of the user. Nothing else is asked after."""

    def lists_asked(self):
        return [call for call, _ in self.at.asked if call.startswith("ios/list")]

    def opened(self, part=None):
        """A portal page opening by itself, once its quiet reading ended."""
        sent = {"auto": True}
        if part:
            sent["part"] = part
        self.assertEqual(self.act("portal", **sent), {"ok": True})
        return self.quiet_done()

    def test_opening_the_portal_reads_only_the_app_ids(self):
        self.opened()                             # first opening: the team, then the App IDs
        self.assertEqual(self.lists_asked(), ["ios/listAppIds"])
        self.assertEqual(len(self.state["app_ids"]), 2)
        self.assertEqual(self.state["quota"]["left"], 8)
        # The other rows have no count until their list is read.
        self.assertIsNone(self.state["portal"]["groups"])
        self.assertIsNone(self.state["portal"]["devices"])
        self.assertIsNone(self.state["certs"])
        self.at.asked = []
        self.opened()                             # within five minutes: Apple isn't asked again
        self.assertEqual(self.lists_asked(), [])
        self.backdate_asked()
        self.opened()                             # five minutes on: the App IDs again, still alone
        self.assertEqual(self.lists_asked(), ["ios/listAppIds"])

    def test_a_lists_page_reads_only_that_list(self):
        self.opened("groups")
        self.assertEqual(self.lists_asked(), ["ios/listApplicationGroups"])
        self.assertEqual(self.names("groups"), ["One", "Two"])
        self.assertIsNone(self.state["app_ids"])  # the portal's page wasn't opened for it
        self.at.asked = []
        self.opened("groups")                     # within five minutes
        self.assertEqual(self.lists_asked(), [])
        self.opened("devices")                    # another list has its own five minutes
        self.assertEqual(self.lists_asked(), ["ios/listDevices"])
        self.backdate_asked()
        self.at.asked = []
        self.opened("groups")
        self.assertEqual(self.lists_asked(), ["ios/listApplicationGroups"])

    def test_a_free_teams_profiles_are_never_read_quietly(self):
        self.done("portal")                       # the team is saved, and free
        self.at.asked = []
        self.opened("profiles")
        self.assertEqual(self.lists_asked(), [])  # Apple refuses it every time: not asked
        self.assertIsNone(self.state["portal"]["profiles"])
        self.done("portal", part="profiles")      # by hand asks anyway
        self.assertEqual(self.lists_asked(), ["ios/listProvisioningProfiles"])
        self.assertEqual(len(self.state["portal"]["profiles"]), 2)

    def test_a_quiet_failure_is_silent_and_waits_five_minutes(self):
        self.done("portal")
        self.backdate_asked()
        self.at.down = True
        self.at.asked = []
        self.opened("groups")
        self.assertEqual(self.lists_asked(), ["ios/listApplicationGroups"])
        self.assertFalse(self.state["task"] and self.state["task"]["running"])   # no task of its own
        self.assertIsNone(self.state["error_popup"])
        self.at.down = False
        self.opened("groups")                     # the failure started the five minutes
        self.assertEqual(self.lists_asked(), ["ios/listApplicationGroups"])
        self.backdate_asked()
        self.opened("groups")
        self.assertEqual(self.names("groups"), ["One", "Two"])

    def test_by_hand_always_reads_and_starts_the_five_minutes(self):
        self.done("portal")
        self.at.asked = []
        self.done("portal")                       # the refresh button: the App IDs, no wait
        self.assertEqual(self.lists_asked(), ["ios/listAppIds"])
        self.at.asked = []
        self.opened()
        self.assertEqual(self.lists_asked(), [])
        self.done("portal", part="groups")        # a list's own refresh: that list
        self.assertEqual(self.lists_asked(), ["ios/listApplicationGroups"])
        self.at.asked = []
        self.opened("groups")
        self.assertEqual(self.lists_asked(), [])

    def test_a_change_reads_its_list_and_starts_its_five_minutes(self):
        self.load_all()
        self.backdate_asked()
        self.at.asked = []
        self.done("delete_group", id="G1")
        self.assertEqual(self.lists_asked(), ["ios/listApplicationGroups"])
        self.at.asked = []
        self.opened("groups")
        self.assertEqual(self.lists_asked(), [])
        self.assertEqual(self.names("groups"), ["Two"])
        self.opened()                             # the App IDs are still due
        self.assertEqual(self.lists_asked(), ["ios/listAppIds"])

    def test_stale_lists_dont_wait(self):
        self.load_all()
        self.at.asked = []
        with self.siboot.lock:
            self.siboot._apple_changed()          # switched Apple ID or team, an install…
        self.opened()
        self.assertEqual(self.lists_asked(), ["ios/listAppIds"])
        self.opened("groups")                     # stale too, however fresh its asking
        self.assertEqual(self.lists_asked(), ["ios/listAppIds", "ios/listApplicationGroups"])

    def test_a_cache_from_before_each_list_had_its_time(self):
        self.load_all()
        cache = state.path("portal-cache-TEAM123456.json")
        with open(cache) as f:
            data = json.load(f)
        data.pop("asked_at", None)
        data["read_at"] = time.time()             # read whole just now, the old way
        with open(cache, "w") as f:
            json.dump(data, f)
        app = app_mod.App()
        stand_in(app, self.at)
        self.at.asked = []
        self.assertTrue(app.developer.open_portal() is False)   # within five minutes of it
        self.assertEqual(self.lists_asked(), [])
        data["read_at"] = time.time() - 301
        with open(cache, "w") as f:
            json.dump(data, f)
        os.remove(state.path("app-id-quota-TEAM123456.json"))   # kept before the record was
        app = app_mod.App()
        stand_in(app, self.at)
        app.developer.open_portal()
        self.until(lambda: app.developer._quota_thread is None, "the quiet reading's end")
        self.assertEqual(self.lists_asked(), ["ios/listAppIds"])

    def test_certificates_share_their_five_minutes_with_the_portal(self):
        self.assertEqual(self.act("certs", auto=True), {"ok": True})
        self.quiet_done()
        self.assertEqual(self.state["certs"], [])
        self.assertEqual(self.lists_asked(), ["ios/listAllDevelopmentCerts"])
        self.at.asked = []
        self.act("certs", auto=True)              # opening Tools › Certificates again
        self.quiet_done()
        self.opened("certs")                      # and the portal's count is the same list
        self.assertEqual(self.lists_asked(), [])
        self.done("certs")                        # by hand always reads
        self.assertEqual(self.lists_asked(), ["ios/listAllDevelopmentCerts"])
        self.at.asked = []
        self.act("certs", auto=True)
        self.quiet_done()
        self.assertEqual(self.lists_asked(), [])

    def test_a_paid_teams_count_is_read_by_hand_not_on_opening(self):
        self.at.free = False
        self.done("portal")                       # by hand: the App IDs and the count
        self.assertEqual(self.state["portal"]["teams"], 1)
        self.at.more_teams = [{"teamId": "TEAM654321", "name": "Other", "type": "Individual",
                               "memberships": [{"name": "Apple Developer Program"}]}]
        self.backdate_asked()
        self.at.asked = []
        self.opened()                             # quietly: the App IDs alone, no listTeams
        self.assertEqual(self.lists_asked(), ["ios/listAppIds"])
        self.assertEqual(self.state["portal"]["teams"], 1)      # the cached count stands
        self.done("portal")                       # by hand brings it up to date
        self.assertEqual(self.state["portal"]["teams"], 2)

    def test_the_quota_check_and_the_portal_ask_once_between_them(self):
        self.done("portal")
        self.backdate_asked()
        with open(state.path("app-id-quota-TEAM123456.json")) as f:
            data = json.load(f)
        data["read_at"] = data["attempt_at"] = time.time() - 301
        with open(state.path("app-id-quota-TEAM123456.json"), "w") as f:
            json.dump(data, f)
        self.at.delays = {"ios/listAppIds": 0.4}
        self.at.asked = []
        self.act("quota_check")                   # behind Install
        self.until(lambda: self.lists_asked(), "the check asking Apple")
        self.act("portal", auto=True)             # the portal opening over it
        self.quiet_done()
        self.assertEqual(self.lists_asked(), ["ios/listAppIds"])   # one asking, not two
        self.assertEqual(len(self.state["app_ids"]), 2)

    def test_a_quiet_reading_gives_way_to_what_the_user_starts(self):
        self.done("portal")
        self.backdate_asked()
        self.at.app_ids.append(self.at.app_id("A3", "com.example.three", "Three", {}))
        self.at.delays = {"ios/listAppIds": 0.5}
        self.act("portal", auto=True)
        self.until(lambda: self.at.asked and self.at.asked[-1][0] == "ios/listAppIds", "the quiet asking")
        self.done("portal", part="groups")        # the user starts something: it goes first
        self.quiet_done()
        self.assertEqual(len(self.siboot.snapshot()["app_ids"]), 2)   # the quiet answer was dropped


class OneList(Portal):
    """A list's own page refreshes that list only; the portal's page,
    the App IDs."""

    def lists_asked(self):
        return [call for call, _ in self.at.asked if call.startswith("ios/list")]

    def test_only_that_list_is_read_again(self):
        self.load_all()
        self.at.groups.append({"applicationGroup": "G3", "identifier": "group.com.example.three", "name": "Three"})
        self.at.devices = self.at.devices[:1]
        self.at.asked = []
        self.done("portal", part="groups")
        self.assertEqual(self.lists_asked(), ["ios/listApplicationGroups"])
        self.assertEqual(self.names("groups"), ["One", "Two", "Three"])
        self.assertEqual(self.names("devices"), ["My iPhone", "Old"])   # untouched, cache and all
        app = app_mod.App()
        stand_in(app, self.at)
        s = app.snapshot()
        self.assertEqual([g["name"] for g in s["portal"]["groups"]], ["One", "Two", "Three"])
        self.assertEqual(len(s["portal"]["devices"]), 2)

    def test_the_app_ids_bring_their_room_with_them(self):
        self.done("portal")
        self.at.left = 7
        self.at.asked = []
        self.done("portal", part="app_ids")
        self.assertEqual(self.lists_asked(), ["ios/listAppIds"])
        self.assertEqual(self.state["portal"]["left"], 7)

    def test_one_that_cant_be_read_stays_shown_and_is_said(self):
        self.load_all()
        self.at.refuse["ios/listApplicationGroups"] = (1200, "Not now.")
        # The user tapped refresh on this very list: one popup, the
        # cache stays, and no second saying in its place.
        self.assertEqual(self.refused("portal", part="groups"), "Not now. (Apple code 1200)")
        self.assertEqual(self.names("groups"), ["One", "Two"])
        self.assertEqual(self.state["portal"]["refused"], {})
        self.at.refuse.clear()
        self.at.down = True
        self.assertIn("lost the connection to Apple", self.refused("portal", part="devices"))
        self.assertEqual(self.names("devices"), ["My iPhone", "Old"])

    def test_one_never_read_yet_is_said_to_be_refused(self):
        self.at.refuse["ios/listProvisioningProfiles"] = (1200, "Not for free teams.")
        self.done("portal", part="profiles")        # said refused in its place, no popup
        self.assertEqual(self.state["portal"]["refused"], {"profiles": "Not for free teams. (Apple code 1200)"})
        self.assertIsNone(self.state["portal"]["groups"])              # the others weren't read
        self.at.refuse.clear()
        self.done("portal", part="profiles")
        self.assertEqual((len(self.state["portal"]["profiles"]), self.state["portal"]["refused"]), (2, {}))

    def test_a_part_that_isnt_one_reads_the_app_ids(self):
        self.done("portal", part="nonsense")
        self.assertEqual(len(self.state["app_ids"]), 2)
        self.assertIsNone(self.state["portal"]["devices"])
        self.assertEqual(self.lists_asked(), ["ios/listAppIds"])


class Changes(Portal):
    def setUp(self):
        super().setUp()
        self.load_all()
        self.at.asked = []

    def test_an_app_id(self):
        self.assertEqual(self.done("add_app_id", name="Tom's app", identifier=" com.example.three "),
                         "Registered “com.example.three”.")
        # Apple takes letters, digits and spaces in a name.
        self.assertEqual(self.at.asked, [("ios/addAppId", {"identifier": "com.example.three", "name": "Tom s app"}),
                                         ("ios/listAppIds", {})])
        self.assertEqual(self.names("app_ids", "identifier"), ["com.example.one", "com.example.two", "com.example.three"])
        self.assertEqual(self.done("delete_app_id", id="A2"), "Deleted “com.example.two”.")
        self.assertEqual(self.at.last(), ("ios/deleteAppId", {"appIdId": "A2"}))
        self.assertEqual(self.names("app_ids"), ["One", "Tom s app"])

    def test_what_apple_neednt_be_asked(self):
        for action, sent, words in (
                ("add_app_id", {"name": "X", "identifier": "nodots"}, "looks like com.example.app"),
                ("add_app_id", {"name": "X", "identifier": "com.example.*"}, "looks like com.example.app"),
                ("delete_app_id", {"id": "gone"}, "isn't in the list any more"),
                ("delete_app_id", {}, "isn't in the list any more"),
                ("add_group", {"name": "X", "identifier": "com.example"}, "starts with “group.”"),
                ("set_groups", {"id": "A2", "groups": ["group.unknown"]}, "isn't in the list any more"),
                ("rename_group", {"id": "G1", "name": " "}, "Type a name"),
                ("add_device", {"name": "X", "udid": "1234"}, "isn't a UDID"),
                ("rename_device", {"udid": OTHER, "name": ""}, "Type a name")):
            self.assertIn(words, self.refused(action, **sent), action)
        self.assertEqual(self.at.asked, [])

    def test_apples_refusal_is_said(self):
        self.at.refuse["ios/addAppId"] = (9400, "An App ID with Identifier 'com.example.x' is not available.")
        self.assertEqual(self.refused("add_app_id", name="X", identifier="com.example.x"),
                         "An App ID with Identifier 'com.example.x' is not available. (Apple code 9400)")
        self.assertEqual(self.names("app_ids"), ["One", "Two"])

    def test_a_change_stays_when_only_the_list_is_lost(self):
        self.at.refuse["ios/listApplicationGroups"] = (500, "Later.")
        self.assertEqual(self.done("delete_group", id="G1"), "Deleted “group.com.example.one”.")
        self.assertIsNone(self.state["portal"]["groups"])               # to load again, not a list that's wrong
        self.assertEqual(self.state["portal"]["refused"], {"groups": "Later. (Apple code 500)"})
        self.at.refuse["ios/listAppIds"] = (500, "Later.")
        self.assertEqual(self.done("delete_app_id", id="A1"), "Deleted “com.example.one”.")
        self.assertIsNone(self.state["app_ids"])

    def test_the_groups_an_app_id_has_are_read_before_theyre_replaced(self):
        self.assertEqual(self.state["portal"]["assigned"], {})
        self.done("read_groups", id="A1")
        self.assertEqual(self.at.asked, [("ios/downloadTeamProvisioningProfile", {"appIdId": "A1"})])
        self.assertEqual(self.state["portal"]["assigned"], {"A1": ["group.com.example.one"]})
        self.assertIn("“One” has 2 app groups now", self.done(
            "set_groups", id="A1", groups=["group.com.example.two", "group.com.example.one"]))
        # App Groups is on already: only the groups are sent, by the portal's ids.
        self.assertEqual(self.at.asked[1:], [("ios/assignApplicationGroupToAppId", {
            "appIdId": "A1", "applicationGroups": ["G2", "G1"]}), ("ios/listAppIds", {})])
        self.assertEqual(self.state["portal"]["assigned"], {"A1": ["group.com.example.one", "group.com.example.two"]})
        self.assertIn("“One” has no app group now", self.done("set_groups", id="A1", groups=[]))
        self.assertEqual(self.at.given["A1"], [])
        # A list loaded anew knows nothing of them.
        self.done("portal")
        self.assertEqual(self.state["portal"]["assigned"], {})

    def test_app_groups_is_turned_on_for_the_first_one(self):
        self.assertIn("“Two” has 1 app group now", self.done("set_groups", id="A2", groups=["group.com.example.two"]))
        self.assertEqual(self.at.asked[:2], [
            ("ios/updateAppId", {"appIdId": "A2", "APG3427HIY": True}),
            ("ios/assignApplicationGroupToAppId", {"appIdId": "A2", "applicationGroups": ["G2"]})])
        self.assertTrue(self.state["app_ids"][1]["grouped"])

    def test_profiles(self):
        self.assertEqual(self.done("delete_profile", id="P2"), "Deleted “By hand”.")
        self.assertEqual(self.at.last(), ("ios/deleteProvisioningProfile", {"provisioningProfileId": "P2"}))
        self.assertEqual(self.names("profiles", "id"), ["P1"])

    def test_all_profiles_at_once(self):
        self.at.profiles.append(self.at.listed("P3", "Another", self.at.app_ids[0], False))
        self.done("portal", part="profiles")
        self.assertEqual(self.done("delete_profiles"), "Deleted 3 profiles.")
        self.assertEqual(self.names("profiles"), [])
        self.at.profiles = [self.at.listed("P4", "Kept", self.at.app_ids[0], True)]
        self.done("portal", part="profiles")
        self.at.refuse["ios/deleteProvisioningProfile"] = (35, "No.")
        self.assertEqual(self.refused("delete_profiles"), "No. (Apple code 35)")

    def test_profiles_as_files(self):
        # A task, like every portal read: its stage in the refresh
        # button, the file delivered with the ended task.
        def fetched(action, **r):
            self.assertEqual(self.act(action, **r), {"ok": True})
            return self.ended()
        task = fetched("profile", id="P2")
        self.assertEqual((task["error"], task["file"]["name"], base64.b64decode(task["file"]["data"])),
                         ("", "By hand.mobileprovision", b"profile P2"))
        # A name with a colon and slashes makes no path.
        self.assertEqual(fetched("profile", id="P1")["file"]["name"],
                         "iOS Team Provisioning Profile- com.example.one.mobileprovision")
        task = fetched("app_profile", id="A1")
        r = {"file": task["file"]}
        self.assertEqual(r["file"]["name"], "com.example.one.mobileprovision")
        self.assertIn(b"application-groups", base64.b64decode(r["file"]["data"]))
        self.assertIn("isn't in the list", self.refused("profile", id="gone"))
        # Files shows it once it's saved.
        said = self.act("save_file", name=r["file"]["name"], data=r["file"]["data"])["message"]
        self.assertIn("siboot › com.example.one.mobileprovision", said)

    def test_app_groups(self):
        self.assertEqual(self.done("add_group", name="Three", identifier="group.com.example.three"),
                         "Added “group.com.example.three”.")
        self.assertEqual(self.at.last(), ("ios/addApplicationGroup", {"identifier": "group.com.example.three",
                                                                      "name": "Three"}))
        self.done("rename_group", id="G1", name="First")
        self.assertEqual(self.at.last(), ("ios/updateApplicationGroup", {
            "applicationGroup": "G1", "identifier": "group.com.example.one", "name": "First"}))
        self.done("delete_group", id="G2")
        self.assertEqual(self.at.last(), ("ios/deleteApplicationGroup", {"applicationGroup": "G2"}))
        self.assertEqual(self.names("groups"), ["First", "Three"])

    def test_devices(self):
        self.assertEqual(self.done("add_device", name="iPad", udid=" 00008030-00AABBCCDDEE003F ", kind="ios"),
                         "Registered “iPad”.")
        self.assertEqual(self.at.last(), ("ios/addDevice", {"deviceNumber": "00008030-00AABBCCDDEE003F", "name": "iPad",
                                                            "DTDK_Platform": "ios"}))
        self.done("add_device", name="TV", udid="a" * 40, kind="tv")
        self.assertEqual(self.at.last()[1], {"deviceNumber": "a" * 40, "name": "TV", "DTDK_Platform": "tvos",
                                             "subPlatform": "tvOS"})
        self.done("rename_device", udid=OTHER, name="Older")
        self.assertEqual(self.at.last(), ("ios/updateDevice", {"deviceNumber": OTHER, "deviceId": "D2", "name": "Older",
                                                               "status": "r"}))
        # Apple keeps a removed one listed, disabled.
        self.assertEqual(self.done("delete_device", udid="00008030-00AABBCCDDEE003F"), "Removed “iPad”.")
        self.assertEqual(self.at.last(), ("ios/deleteDevice", {"deviceNumber": "00008030-00AABBCCDDEE003F",
                                                               "deviceId": "D3"}))
        self.assertEqual([d["disabled"] for d in self.state["portal"]["devices"]], [False, True, True, False])

    def test_an_install_still_finds_its_device_and_group(self):
        p = self.siboot.portal(self.siboot.apple())
        p.ensure_device("TEAM123456", UDID, "My iPhone")        # Apple's, written without the hyphen
        self.assertEqual(self.at.asked, [("ios/listDevices", {})])
        self.assertEqual(p.group_id("TEAM123456", "group.com.example.two"), "G2")
        self.assertEqual(p.group_id("TEAM123456", "group.com.new"), "G3")
        self.assertEqual(self.at.last()[1]["name"], "siboot group com new")
        self.at.refuse["ios/addApplicationGroup"] = (35, "No groups.")
        self.assertIsNone(p.group_id("TEAM123456", "group.com.newer"))

    def test_a_cancelled_one_shows_nothing(self):
        slow = self.at.listDevices

        def listDevices(sent):
            time.sleep(0.3)
            return slow(sent)

        self.at.listDevices = listDevices
        self.act("rename_device", udid=OTHER, name="Older")
        self.until(lambda: self.at.asked, "the first call")
        self.siboot.cancel_task()
        self.siboot.i["portal"] = None              # signed out meanwhile, say
        self.until(lambda: not self.siboot.busy(), "its end")
        self.assertIsNone(self.siboot.snapshot()["portal"])



class Quota(Portal):
    """Ann's rebuild: the App ID quota is one record per Apple ID and
    team. Install shows the remembered number at once and Apple is
    asked again quietly behind it; registering takes one off there and
    then; every read of the list brings Apple's number back."""

    def save_team(self, kind="free", home=""):
        path = state.path(os.path.join(home, "team"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write("TEAM123456\nTest\n%s\n" % kind)

    def quota_file(self, home=""):
        return state.path(os.path.join(home, "app-id-quota-TEAM123456.json"))

    def backdate_quota(self, seconds=301, home=""):
        with open(self.quota_file(home)) as f:
            data = json.load(f)
        data["read_at"] = data["attempt_at"] = time.time() - seconds
        with open(self.quota_file(home), "w") as f:
            json.dump(data, f)
        if not home:
            self.backdate_asked(seconds)     # the App IDs' asking is the same asking
        return data

    def asked_app_ids(self):
        return [call for call, _ in self.at.asked if call == "ios/listAppIds"]

    def checked(self):
        self.until(lambda: self.siboot.developer._quota_thread is None, "the quiet check's end")
        return self.siboot.snapshot()

    def test_the_quiet_check_reads_only_the_app_ids_and_waits_five_minutes(self):
        self.save_team()
        self.at.left = 7
        self.assertEqual(self.act("quota_check"), {"ok": True})
        s = self.checked()
        self.assertEqual(s["quota"], {"left": 7, "next_release": 1893553445})
        self.assertIsNone(s["portal"]["groups"])     # no other list was read for it
        self.assertEqual(len(s["app_ids"]), 2)       # the list itself is kept, as the portal shows it
        self.assertEqual([call for call, _ in self.at.asked], ["ios/listAppIds"])
        self.assertIsNone(s["task"])                 # nothing on the page says it ran
        self.assertIsNone(s["error_popup"])
        self.at.left = 6
        self.act("quota_check")                      # within five minutes: not asked again
        time.sleep(0.2)
        self.assertEqual(len(self.asked_app_ids()), 1)
        self.assertEqual(self.siboot.snapshot()["quota"]["left"], 7)
        self.backdate_quota()
        self.act("quota_check")
        self.assertEqual(self.checked()["quota"]["left"], 6)

    def test_a_failed_quiet_check_says_nothing_and_waits_just_as_long(self):
        self.save_team()
        self.at.down = True
        self.act("quota_check")
        s = self.checked()
        self.assertIsNone(s["quota"])                # no number made up, no line drawn
        self.assertIsNone(s["task"])
        self.assertIsNone(s["error_popup"])          # no connection pops nothing up
        self.at.down = False
        self.at.left = 5
        self.act("quota_check")                      # the failure started the five minutes
        time.sleep(0.2)
        self.assertEqual(len(self.asked_app_ids()), 1)
        self.backdate_quota()
        self.act("quota_check")
        self.assertEqual(self.checked()["quota"]["left"], 5)

    def test_no_check_for_a_paid_team_an_imported_certificate_or_no_team(self):
        self.act("quota_check")                      # team not saved yet
        time.sleep(0.2)
        self.assertEqual(self.at.asked, [])
        self.save_team("paid")
        self.act("quota_check")
        time.sleep(0.2)
        self.assertEqual(self.at.asked, [])
        self.assertIsNone(self.siboot.snapshot()["quota"])
        self.save_team()
        cert = state.path("certificates/0123456789abcdef.json")
        os.makedirs(os.path.dirname(cert), exist_ok=True)
        with open(cert, "w") as f:
            f.write("{}")
        state.save_settings({"signing_certificate": "0123456789abcdef"})
        self.act("quota_check")                      # an imported certificate signs
        time.sleep(0.2)
        self.assertEqual(self.at.asked, [])
        state.save_settings({"signing_certificate": ""})
        self.act("quota_check")                      # back to the Apple ID: asked
        self.assertEqual(self.checked()["quota"]["left"], 8)

    def test_the_old_caches_number_is_taken_over_once(self):
        self.done("portal")
        os.remove(self.quota_file())
        app = app_mod.App()
        stand_in(app, self.at)
        s = app.snapshot()
        self.assertEqual((s["quota"]["left"], s["portal"]["left"]), (8, 8))
        self.assertTrue(os.path.isfile(self.quota_file()))
        # Read just now, by the cache's time: the quiet check waits.
        self.at.asked = []
        app.check_quota()
        time.sleep(0.2)
        self.assertEqual(self.asked_app_ids(), [])

    def test_registering_takes_one_off_and_an_old_answer_cant_cover_it(self):
        self.done("portal")
        self.assertEqual(self.state["quota"]["left"], 8)
        account = gsa.Account.load("")
        team = portal.Team("TEAM123456", "Test", "", True)
        with open(self.quota_file()) as f:
            seq = json.load(f)["seq"]
        self.siboot.developer.spend_quota(account, team,
                                          portal.AppId("A3", "com.example.three", "Three", {}, 1893553445))
        s = self.siboot.snapshot()
        self.assertEqual((s["quota"]["left"], s["portal"]["left"]), (7, 7))
        # A quiet check that set out before the registration brings 8:
        # dropped whole, the spent place stays spent.
        self.assertFalse(self.siboot.developer.note_quota(account, team, 8, [], expected_seq=seq))
        self.assertEqual(self.siboot.snapshot()["quota"]["left"], 7)
        self.assertTrue(self.siboot.developer.note_quota(account, team, 5, []))
        self.assertEqual(self.siboot.snapshot()["quota"]["left"], 5)

    def test_registering_in_the_portal_spends_even_when_the_list_wont_read_again(self):
        self.done("portal")
        self.at.refuse["ios/listAppIds"] = (1100, "Your session has expired. Please log in.")
        self.done("add_app_id", identifier="com.example.three", name="Three")
        self.assertEqual(self.siboot.snapshot()["quota"]["left"], 7)

    def test_switching_accounts_drops_the_old_check_whole(self):
        self.done("portal")                          # a@example.com: 8 remembered
        self.backdate_quota()
        other = gsa.Account("b@example.com", xcode_token="t", home="accounts/b")
        other.save()
        self.save_team(home="accounts/b")
        self.at.left = 3
        self.at.delays = {"ios/listAppIds": 0.5}
        self.act("quota_check")
        self.until(lambda: len(self.asked_app_ids()) == 2, "the check asking Apple")
        self.assertEqual(self.act("account_use", email="b@example.com"), {"ok": True})
        # The old check's answer is dropped; the new account's own check
        # (the switch's trigger, not lost) reads its number.
        self.until(lambda: (self.siboot.snapshot()["quota"] or {}).get("left") == 3,
                   "the new account's quota")
        with open(self.quota_file()) as f:
            self.assertEqual(json.load(f)["left"], 8)   # not overwritten, not the other's
        with open(self.quota_file("accounts/b")) as f:
            self.assertEqual(json.load(f)["left"], 3)

    def test_signing_out_takes_the_record_with_it(self):
        self.done("portal")
        self.assertTrue(os.path.isfile(self.quota_file()))
        self.assertEqual(self.act("sign_out"), {"ok": True})
        self.assertFalse(os.path.isfile(self.quota_file()))
        self.assertIsNone(self.siboot.snapshot()["quota"])

class Names(unittest.TestCase):
    def test_every_change_has_its_method_and_takes_what_the_page_sends(self):
        import inspect
        from siboot import devportal
        for name, (_, fields) in devportal.CHANGES.items():
            takes = list(inspect.signature(getattr(devportal.Developer, name)).parameters)
            self.assertEqual(len(takes), 3 + len(fields), name)

    def test_the_page_asks_only_for_what_there_is(self):
        """Every action web.html sends is one siboot knows."""
        import re
        from siboot import devportal
        page = web.page().decode()
        with open(web.__file__, encoding="utf-8") as f:
            known = set(re.findall(r'a == "(\w+)"', f.read())) | set(devportal.CHANGES) | {"devmode_show", "devmode_on"}
        asked = set(re.findall(r"\b(?:act|askFile)\('(\w+)'", page))
        self.assertGreater(len(asked), 40)
        self.assertEqual(asked - known, set())

    def test_capabilities(self):
        self.assertEqual(portal.capabilities({"push": True, "dataProtection": "complete", "homeKit": False, "iCloud": "off",
                                              "cloudKitVersion": 1, "UNKNOWN": True}), ["Data Protection", "Push Notifications"])


if __name__ == "__main__":
    unittest.main()

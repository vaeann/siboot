"""Refresh reminders: the plan (batches, lead times, quiet nights, names
in the words), the picks kept to at least one, and a refused permission
turning the switch back off. The native center itself is the phone's.

    python3 -I tests/test_notify.py"""

import os
import sys
import tempfile
import threading
import time
import unittest

os.environ["SIBOOT_HOME"] = tempfile.mkdtemp(prefix="siboot-notify-home-")
os.environ["TZ"] = "Asia/Shanghai"
if hasattr(time, "tzset"):
    time.tzset()
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from siboot import app as app_mod  # noqa: E402
from siboot import notify, state  # noqa: E402


def at(day, hour, minute=0):
    return int(time.mktime((2026, 1, day, hour, minute, 0, 0, 0, -1)))


NOW = at(1, 12)


class Plan(unittest.TestCase):
    def test_apps_close_together_remind_together(self):
        items = notify.plan([(at(4, 12), "LiveContainer"), (at(4, 18), "SideStore"),
                             (at(5, 2), "Madeira"), (at(1, 11), "Gone")],
                            [24, 6], now=NOW)
        self.assertEqual([(i["count"], i["lead"]) for i in items],
                         [(2, 24), (2, 6), (1, 24), (1, 6)])
        self.assertEqual(items[0]["names"], ["LiveContainer", "SideStore"])
        # Every reminder rings (Ann): the plan carries no silent flag,
        # and _queue always sets the default sound.
        self.assertTrue(all("sound" not in i for i in items))

    def test_at_most_four_batches(self):
        entries = [(at(4 + n, 12), "App %d" % n) for n in range(6)]
        items = notify.plan(entries, [24], now=NOW)
        self.assertEqual(len(items), 4)

    def test_a_lead_time_past_is_skipped_not_made_up(self):
        items = notify.plan([(at(1, 17), "LiveContainer")], [24, 6, 1], now=NOW)
        self.assertEqual([i["lead"] for i in items], [1])

    def test_quiet_nights_move_to_the_morning(self):
        # 24 hours before a 07:00 expiry is 07:00 the day before: 08:00.
        items = notify.plan([(at(3, 7), "LiveContainer")], [24], now=NOW)
        self.assertEqual(items[0]["at"], at(2, 8))
        # Too close to expiry for the morning: the evening before, 23:00.
        self.assertEqual(notify._night(at(2, 23, 30), at(3, 10)), at(2, 23))
        # 6 and 1 hour stay as picked, night or not.
        items = notify.plan([(at(2, 5), "LiveContainer")], [6], now=NOW)
        self.assertEqual(items[0]["at"], at(1, 23))

    def test_a_night_move_never_rings_twice_or_says_the_wrong_hours(self):
        # Expiry 14:00, leads 12+6: the 12-hour reminder moves from
        # 02:00 to 08:00, where the 6-hour one already rings. One
        # reminder, saying the 6 hours actually left.
        items = notify.plan([(at(3, 14), "LiveContainer")], [12, 6], now=NOW)
        self.assertEqual([(i["at"], i["hours"]) for i in items],
                         [(at(3, 8), 6)])
        # Expiry 13:00: the 6-hour rings at 07:00 saying 6, the moved
        # 12-hour at 08:00 saying the 5 actually left -- in order, each
        # saying fewer than the one before, never 12 after 6.
        items = notify.plan([(at(3, 13), "LiveContainer")], [12, 6], now=NOW)
        self.assertEqual([(i["at"], i["hours"]) for i in items],
                         [(at(3, 7), 6), (at(3, 8), 5)])
        # The default 24+6 at a morning expiry: the 24-hour moves to
        # 08:00 the day before and says the hours then left, not 24.
        items = notify.plan([(at(3, 7), "LiveContainer")], [24, 6], now=NOW)
        self.assertEqual(items[0]["at"], at(2, 8))
        self.assertEqual(items[0]["hours"], 23)
        self.assertEqual([i["hours"] for i in items],
                         sorted((i["hours"] for i in items), reverse=True))
        self.assertEqual(len({i["id"] for i in items}), len(items))

    def test_first_enable_inside_a_day_catches_up_once(self):
        items = notify.plan([(at(2, 6), "LiveContainer")], [24, 6],
                            now=NOW, first_enable=True)
        self.assertIn(0, [i["lead"] for i in items])
        catch = next(i for i in items if i["lead"] == 0)
        self.assertEqual(catch["at"], NOW + 1800)
        # Kept across a replan while it is still ahead; not re-made after.
        again = notify.plan([(at(2, 6), "LiveContainer")], [24, 6],
                            now=NOW + 600, keep=items)
        self.assertIn(catch["id"], [i["id"] for i in again])
        # Under 2 hours to expiry: nothing, the Install card says it.
        items = notify.plan([(at(1, 13, 30), "LiveContainer")], [24],
                            now=NOW, first_enable=True)
        self.assertEqual(items, [])


    def test_a_kept_catch_up_recounts_its_apps(self):
        # Queued for two apps, one deleted before it rings: the kept
        # catch-up keeps its time but says the one app left.
        items = notify.plan([(at(2, 6), "LiveContainer"),
                             (at(2, 7), "SideStore")], [24, 6],
                            now=NOW, first_enable=True)
        again = notify.plan([(at(2, 6), "LiveContainer")], [24, 6],
                            now=NOW + 600, keep=items)
        catch = next(i for i in again if i["lead"] == 0)
        self.assertEqual((catch["count"], catch["names"]),
                         (1, ["LiveContainer"]))


class Words(unittest.TestCase):
    def setUp(self):
        state.save_settings({"language": "zh-Hans"})

    def item(self, names, count, lead=24):
        return {"names": names, "count": count, "lead": lead}

    def test_names_by_count(self):
        self.assertEqual(notify.body(self.item(["LiveContainer"], 1)),
                         "LiveContainer 24小时后到期，打开 siboot V 续签。")
        self.assertEqual(notify.body(self.item(["LiveContainer", "SideStore"], 2)),
                         "LiveContainer、SideStore 24小时后到期，打开 siboot V 续签。")
        self.assertEqual(
            notify.body(self.item(["LiveContainer", "SideStore"], 5)),
            "LiveContainer、SideStore 等 5 个应用24小时后到期，打开 siboot V 续签。")
        # Three in a batch still write two names at most.
        items = notify.plan([(at(4, 12), "LiveContainer"),
                             (at(4, 13), "SideStore"),
                             (at(4, 14), "Madeira")], [24], now=NOW)
        self.assertEqual(items[0]["names"], ["LiveContainer", "SideStore"])
        self.assertIn("等 3 个应用24小时后到期", notify.body(items[0]))
        for lead in (12, 6, 1):
            self.assertEqual(
                notify.body(self.item(["LiveContainer", "SideStore"], 2, lead=lead)),
                "LiveContainer、SideStore %d小时后到期，打开 siboot V 续签。" % lead)
        # A night-moved reminder says the hours actually left (plan's
        # `hours`), not the lead it came from.
        moved = dict(self.item(["LiveContainer"], 1, lead=12), hours=5)
        self.assertEqual(notify.body(moved),
                         "LiveContainer 5小时后到期，打开 siboot V 续签。")
        moved = dict(self.item(["LiveContainer", "SideStore"], 5, lead=24),
                     hours=15)
        self.assertEqual(notify.body(moved),
                         "LiveContainer、SideStore 等 5 个应用15小时后到期，打开 siboot V 续签。")

    def test_names_together_stay_within_the_banner(self):
        # Two long names together pass ~30 half-width units once each is
        # shortened: they still fit, and the words say how many in all,
        # so the last half sentence shows in a banner's two lines.
        items = notify.plan([(at(4, 12), "LiveContainerPlus"),
                             (at(4, 13), "SideStorePlus"),
                             (at(4, 14), "MadeiraPlus")], [24], now=NOW)
        self.assertLessEqual(notify._width("、".join(items[0]["names"])), 30)
        self.assertEqual(len(items[0]["names"]), 2)
        state.save_settings({"language": "zh-Hans"})
        self.assertIn("等 3 个应用24小时后到期", notify.body(items[0]))
        # Chinese counts double.
        self.assertEqual(notify._width("应用快到期"), 10)

    def test_a_long_name_is_shortened(self):
        items = notify.plan([(at(4, 12), "A" * 40), (at(4, 13), "B" * 40)],
                            [24], now=NOW)
        self.assertTrue(all(len(n) <= 14 and n.endswith("…")
                            for n in items[0]["names"]))


class PicksAndPermission(unittest.TestCase):
    def setUp(self):
        state.save_settings({"language": "", "notify_expiry": False,
                             "notify_leads": [24, 6]})

    def test_at_least_one_lead_time_always(self):
        state.save_settings({"notify_leads": []})
        self.assertEqual(state.settings()["notify_leads"], [24, 6])
        state.save_settings({"notify_leads": [1, 99, 12]})
        self.assertEqual(state.settings()["notify_leads"], [12, 1])

    def bare_app(self):
        app = app_mod.App.__new__(app_mod.App)
        app.lock = threading.RLock()
        app.i = {"notify": {"permission": "not_asked", "next": None}}
        return app

    def test_refused_permission_turns_the_switch_back_off(self):
        old = notify.request, notify.sync, app_mod.ashell.is_ashell
        notify.request = lambda: "denied"
        notify.sync = lambda items: items
        app_mod.ashell.is_ashell = lambda: True
        try:
            ok, _ = self.bare_app().notify_set(True)
        finally:
            notify.request, notify.sync, app_mod.ashell.is_ashell = old
        self.assertFalse(ok)
        self.assertFalse(state.settings()["notify_expiry"])

    def test_sync_takes_back_the_old_ids_before_queueing(self):
        # A replan after the night-move fix: the old plan's ids (a
        # dropped duplicate among them) are removed pending and
        # delivered before the new plan is queued, so nothing rings
        # twice; the saved plan is the new one.
        old = [{"id": "siboot-v-expiry-100-12h", "at": NOW + 3600},
               {"id": "siboot-v-expiry-100-6h", "at": NOW + 3600}]
        notify._save_scheduled(old)
        cleared, queued = [], []
        saved = (notify._with_center, notify._clear, notify._queue)
        notify._with_center = lambda work: work(None, None)
        notify._clear = lambda o, center, ids: cleared.extend(ids)
        notify._queue = lambda o, center, ident, title, text, after: \
            queued.append(ident) or ""
        try:
            items = notify.plan([(at(3, 14), "LiveContainer")], [12, 6],
                                now=NOW)
            done = notify.sync(items)
        finally:
            notify._with_center, notify._clear, notify._queue = saved
        self.assertEqual([i["id"] for i in old],
                         [i for i in cleared if i in
                          ("siboot-v-expiry-100-12h", "siboot-v-expiry-100-6h")])
        # A delivered test notification is taken back too, so its old
        # names and count don't stay in Notification Center.
        self.assertIn(notify.TEST_ID, cleared)
        self.assertEqual(queued, [i["id"] for i in items])
        self.assertEqual([i["id"] for i in done], queued)
        self.assertEqual([i["id"] for i in notify.scheduled()], queued)

    def test_a_replan_takes_back_the_old_plan(self):
        # sync() is what removes the old identifiers; the app hands it
        # the whole new plan each time, never additions.
        seen = []
        old = notify.permission, notify.sync, app_mod.ashell.is_ashell
        notify.permission = lambda: "allowed"
        notify.sync = lambda items: seen.append(items) or items
        app_mod.ashell.is_ashell = lambda: True
        state.save_settings({"notify_expiry": True})
        try:
            self.bare_app().notify_reschedule()
            self.bare_app().notify_reschedule()
        finally:
            notify.permission, notify.sync, app_mod.ashell.is_ashell = old
        self.assertEqual(len(seen), 2)
        self.assertEqual(seen[0], seen[1])


class OpeningCheck(unittest.TestCase):
    def bare_app(self):
        app = app_mod.App.__new__(app_mod.App)
        app.lock = threading.RLock()
        app.i = {"apps": [], "notify": {"permission": "not_asked",
                                        "next": None}}
        app.local = threading.local()
        app.headless = False
        app.busy = lambda: False
        app.session = object()
        return app

    def test_gone_apps_are_forgotten_on_opening(self):
        from siboot import customize, install
        entries = [install.Installed(bundle_id="a.one", name="One"),
                   install.Installed(bundle_id="a.two", name="Two")]
        saved = (install.installed, install.save,
                 customize.of_installed, customize.forget_installed_icon,
                 app_mod.services.installed_apps)
        forgotten = []
        install.installed = lambda: list(entries)
        install.save = lambda kept: entries.__setitem__(
            slice(None), kept)
        customize.of_installed = lambda bid: type(
            "C", (), {"forget": lambda self: forgotten.append(bid)})()
        customize.forget_installed_icon = lambda bid: None
        app_mod.services.installed_apps = lambda s: [
            {"CFBundleIdentifier": "a.one"}]
        app = self.bare_app()
        app.device_for_tool = lambda: object()
        app.mobile = type("M", (), {
            "begin": lambda self, name, quiet=False: object(),
            "finish": lambda self, action: None})()
        replanned = []
        app.notify_reschedule = lambda: replanned.append(True)
        try:
            app.opening_check()
        finally:
            (install.installed, install.save, customize.of_installed,
             customize.forget_installed_icon,
             app_mod.services.installed_apps) = saved
        self.assertEqual([e.bundle_id for e in entries], ["a.one"])
        self.assertEqual(forgotten, ["a.two"])
        self.assertEqual(replanned, [True])

    def test_opening_check_writes_the_actual_version_back(self):
        # Ann: siboot recorded combined LiveContainer 459, SideStore
        # put 460 there; on opening the 460 is written back, so the
        # Install list stops prompting without My apps being read.
        # A version changed on the Customize page is what the iPhone
        # says, not the app's own, and stands.
        from siboot import install
        entries = [install.Installed(
                       bundle_id="com.kdt.livecontainer.TEAM123456",
                       original_id="com.kdt.livecontainer",
                       version="3.8.16.459", installed_at=1767225600),
                   install.Installed(bundle_id="a.two", version="1.0",
                                     shown_version="9.9", installed_at=5)]
        saved = install.installed, install.save, app_mod.services.installed_apps
        install.installed = lambda: list(entries)
        install.save = lambda kept: entries.__setitem__(slice(None), kept)
        app_mod.services.installed_apps = lambda s: [
            {"CFBundleIdentifier": "com.kdt.livecontainer.TEAM123456",
             "CFBundleShortVersionString": "3.8.16.460"},
            {"CFBundleIdentifier": "a.two", "CFBundleShortVersionString": "9.9"}]
        app = self.bare_app()
        app.device_for_tool = lambda: object()
        app.mobile = type("M", (), {
            "begin": lambda self, name, quiet=False: object(),
            "finish": lambda self, action: None})()
        app.notify_reschedule = lambda: None
        try:
            app.opening_check()
        finally:
            install.installed, install.save, app_mod.services.installed_apps = saved
        self.assertEqual((entries[0].version, entries[0].installed_at),
                         ("3.8.16.460", 0))
        self.assertEqual((entries[1].version, entries[1].shown_version,
                          entries[1].installed_at), ("1.0", "9.9", 5))

    def test_a_version_from_another_team_is_written_back(self):
        # The same app signed for another team carries that team's
        # ID; one record alone is named by the original identifier.
        # Two such records are ambiguous and neither is touched.
        from siboot import install
        entries = [install.Installed(bundle_id="com.example.foo.TEAM123456",
                                     original_id="com.example.foo",
                                     version="1.0", installed_at=5)]
        saved = install.installed, install.save
        install.installed = lambda: list(entries)
        install.save = lambda kept: entries.__setitem__(slice(None), kept)
        app = self.bare_app()
        try:
            self.assertTrue(app.sync_recorded_versions(
                [("com.example.foo.OTHERTEAM1", "2.0")]))
            entries.append(install.Installed(
                bundle_id="com.example.foo.THIRDTEAM1",
                original_id="com.example.foo", version="1.0"))
            self.assertFalse(app.sync_recorded_versions(
                [("com.example.foo.OTHERTEAM1", "3.0")]))
        finally:
            install.installed, install.save = saved
        self.assertEqual([e.version for e in entries], ["2.0", "1.0"])

    def test_an_unreachable_iphone_forgets_nothing(self):
        from siboot import install
        entries = [install.Installed(bundle_id="a.one", name="One")]
        saved = install.installed, install.save
        install.installed = lambda: list(entries)
        install.save = lambda kept: self.fail("nothing may be saved")
        app = self.bare_app()
        app.device_for_tool = lambda: (_ for _ in ()).throw(
            RuntimeError("no route"))
        app.mobile = type("M", (), {
            "begin": lambda self, name, quiet=False: object(),
            "finish": lambda self, action: None})()
        replanned = []
        app.notify_reschedule = lambda: replanned.append(True)
        try:
            app.opening_check()
        finally:
            install.installed, install.save = saved
        self.assertEqual(replanned, [True])


if __name__ == "__main__":
    unittest.main()

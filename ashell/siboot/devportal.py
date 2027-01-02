"""Settings › Developer portal, as SideStore has it: what the team has at
Apple (App IDs, provisioning profiles, certificates, app groups, devices), and
changes to it. Certificates are changed in Tools › Certificates.

Every change is one of the page's tasks. It asks Apple, whose own words are
shown when it refuses, then that list is read again. The App IDs and the
certificates are the lists Tools › Entitlements and Tools › Certificates show;
the rest is the state's `portal`.

The lists are kept on disk per Apple ID and team (`portal-cache-<team>.json`
in the account's folder), with when each was last asked after (Ann's light
reading): opening the portal shows the cached counts at once and quietly
reads only the App IDs behind the page; a list's own page quietly reads
only that list. Each list is asked after at most every five minutes, a
failure counting as an asking, and a quiet read never pops anything up,
never holds the busy lock, and gives way to whatever the user starts.
Refreshing by hand reads the list in front of the user (the portal's own
page: the App IDs, and a paid team's team count) and says its failure.
A free team's profiles are never read quietly — Apple refuses that list
every time — its page says so, and refreshing by hand asks anyway.

The App ID quota left is its own record per Apple ID and team
(`app-id-quota-<team>.json`, Ann's rebuild): the one place Install, the
App IDs page and the popups read it from. Every read of the App ID list
brings the number back into it, registering an App ID takes one off it
there and then, and behind Install it is checked against Apple again —
quietly, at most every five minutes, never in the way of what the user
started."""

import base64
import json
import os
import re
import threading
import time

from . import state
from .apple import accounts, portal
from .log import line as log
from .sign import bundle

# The lists, in the order they're read, by what the status line calls them.
PARTS = {"app_ids": "App IDs", "profiles": "provisioning profiles", "certs": "certificates", "groups": "app groups",
         "devices": "devices"}

# What the page can change: the task's title, and what the page sends for it,
# which the method of that name takes.
CHANGES = {
    "add_app_id": ("Registering the App ID", ("identifier", "name")),
    "delete_app_id": ("Deleting the App ID", ("id",)),
    "read_groups": ("Reading its app groups", ("id",)),
    "set_groups": ("Setting its app groups", ("id", "groups")),
    "delete_profile": ("Deleting the profile", ("id",)),
    "delete_profiles": ("Deleting the profiles", ()),
    "add_group": ("Adding the app group", ("identifier", "name")),
    "rename_group": ("Renaming the app group", ("id", "name")),
    "delete_group": ("Deleting the app group", ("id",)),
    "add_device": ("Registering the device", ("udid", "name", "kind")),
    "rename_device": ("Renaming the device", ("udid", "name")),
    "delete_device": ("Removing the device", ("udid",)),
}

NONE = {"profiles": None, "groups": None, "devices": None, "left": None, "teams": None, "assigned": {}, "refused": {}}

# A list is asked after quietly at most this often (Ann): a read that
# failed waits just as long as one that read. The quota behind Install
# is the App ID list's own asking, on the same five minutes.
LIST_FOR = 300
QUOTA_FOR = LIST_FOR
UDID = re.compile("[0-9A-Fa-f]{40}|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}")

# The cache's shape: each list's entries and the fields the page reads of
# them (str, num, bool, or [str]). Anything else on disk is no cache.
_FIELDS = {
    "app_ids": {"id": str, "identifier": str, "name": str, "expires": "num", "capabilities": [str], "grouped": bool},
    "certs": {"serial": str, "name": str, "expires": "num", "current": bool},
    "profiles": {"id": str, "name": str, "uuid": str, "identifier": str, "kind": str, "managed": bool,
                 "expires": "num"},
    "groups": {"id": str, "identifier": str, "name": str},
    "devices": {"id": str, "udid": str, "name": str, "kind": str, "status": str, "disabled": bool},
}


def _fits(value, kind):
    if kind is str:
        return isinstance(value, str)
    if kind is bool:
        return type(value) is bool
    if kind == "num":
        return type(value) in (int, float)
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _list_ok(part, value):
    return value is None or (isinstance(value, list) and all(
        isinstance(e, dict) and all(_fits(e.get(k), kind) for k, kind in _FIELDS[part].items()) for e in value))


def _cache_ok(data, email, team_id):
    """A cache read from disk, checked whole: its Apple ID and team, every
    list's shape, the counts. An old or damaged one is simply not used."""
    if not isinstance(data, dict) or data.get("version") != 1:
        return False
    if data.get("email") != email or data.get("team") != team_id:
        return False
    read_at = data.get("read_at")       # a whole read's time, in a cache kept before each list had its own
    if read_at is not None and not (type(read_at) in (int, float) and read_at >= 0):
        return False
    asked = data.get("asked_at")        # when each list was last asked after, read or refused
    if asked is not None and not (isinstance(asked, dict) and all(
            k in PARTS and type(v) in (int, float) and v >= 0 for k, v in asked.items())):
        return False
    if not all(_list_ok(part, data.get(part)) for part in PARTS):
        return False
    shown = data.get("portal")
    if not isinstance(shown, dict):
        return False
    if any(shown.get(part) != data.get(part) for part in ("profiles", "groups", "devices")):
        return False
    if not all(shown.get(k) is None or type(shown.get(k)) is int for k in ("left", "teams")):
        return False
    refused, assigned = shown.get("refused"), shown.get("assigned")
    return (isinstance(refused, dict)
            and all(k in PARTS and isinstance(v, str) for k, v in refused.items())
            and isinstance(assigned, dict)
            and all(isinstance(k, str) and _fits(v, [str]) for k, v in assigned.items()))


class Refused(ValueError):
    """What Apple needn't be asked: said by siboot itself."""


class Developer:
    def __init__(self, app):
        self.app = app
        # Lists that may have changed at Apple since they were read
        # (another Apple ID or team, an install): their next quiet
        # reading doesn't wait out the five minutes.
        self.stale = set()
        # When each list was last asked after, by (Apple ID, team, list):
        # kept in the cache too, so the five minutes survive a restart.
        self._asked = {}
        # The quota record's lock, and the quiet reading behind the
        # pages: one list at a time, told to stop by whatever the user
        # starts. `_quiet_pending`: lists asked for while one is being
        # read, each with who may ask (the quota check's word on an
        # imported certificate, and whether only a free team counts).
        self._quota_lock = threading.RLock()
        self._quota_cancel = None
        self._quota_thread = None
        self._quota_gen = 0
        self._quiet_pending = {}

    # ------------------------------------------------------------ the lists

    def _signed_in(self):
        apple = self.app.apple()
        return self.app.portal(apple), self.app.team(apple)

    def _keep(self, **parts):
        """Shows what was read, unless its task was cancelled (App._keep)."""
        with self.app.lock:
            self.app._keep(portal=dict(self.app.i["portal"] or NONE, **parts))

    # ------------------------------------------------------------ the cache

    @staticmethod
    def _cache_path(account, team_id):
        safe = re.sub(r"[^A-Za-z0-9-]", "-", team_id)
        return account.path("portal-cache-%s.json" % safe)

    def _read_cache(self, account, team_id):
        try:
            with open(self._cache_path(account, team_id), encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return None
        return data if _cache_ok(data, account.email, team_id) else None

    @staticmethod
    def _asked_of(data):
        """When each list in a cache was last asked after: its own times,
        or a whole read's one time for them all (a cache kept before)."""
        if not data:
            return {}
        asked = dict(data.get("asked_at") or {})
        whole = data.get("read_at")
        if type(whole) in (int, float):
            for part in PARTS:
                asked.setdefault(part, whole)
        return asked

    def _asked_at(self, account, team_id, part):
        """When this list was last asked after for this Apple ID and
        team, or 0: this run's memory, else the cache's word. The App
        IDs' asking is also the quota record's (a free team)."""
        key = (account.email.lower(), team_id or "", part)
        at = self._asked.get(key, 0)
        if not at and team_id:
            at = self._asked_of(self._read_cache(account, team_id)).get(part, 0)
            self._asked[key] = at
        if part == "app_ids" and team_id:
            # Installing and Tools read the list too, and say so in the
            # quota record: that asking counts here as well.
            record = self._quota_record(account, team_id)
            if record:
                at = max(at, record.get("read_at") or 0, record.get("attempt_at") or 0)
        return at

    def _due(self, account, team_id, part):
        """Whether Apple may be asked for this list again quietly: five
        minutes since it was last asked after, however that went, or
        the list is stale (it may have changed since). A clock put
        back waits for nothing."""
        if part in self.stale:
            return True
        return not 0 <= time.time() - self._asked_at(account, team_id, part) < LIST_FOR

    def _mark_asked(self, account, team_id, part, at=None):
        """This list was just asked after, read or refused: the next
        quiet reading waits its five minutes from here."""
        self._asked[(account.email.lower(), team_id or "", part)] = time.time() if at is None else at
        self.stale.discard(part)

    def _write_cache(self, account, team_id):
        """The lists as the page shows them now, kept for the next
        opening, with when each was last asked after. A cache that
        can't be written is only a slower opening next time."""
        # Only the Apple ID and team in use have their lists shown, so
        # only theirs are kept: another account's lists never land in
        # this one's cache file.
        current = accounts.in_use()
        saved = self._saved_team(account.home)
        if not current or current.email.lower() != account.email.lower() or not saved or saved[0] != team_id:
            return
        asked = self._asked_of(self._read_cache(account, team_id))
        for part in PARTS:
            at = self._asked.get((account.email.lower(), team_id, part))
            if at:
                asked[part] = max(asked.get(part, 0), at)
        with self.app.lock:
            shown = self.app.i["portal"]
            if shown is None:
                return
            shown = dict(shown)
            record = self._quota_record(account, team_id) if saved[2] is True else None
            shown["left"] = record["left"] if record else None
            data = {"version": 1, "email": account.email, "team": team_id,
                    "app_ids": self.app.i["app_ids"], "certs": self.app.i["certs"],
                    "profiles": shown["profiles"], "groups": shown["groups"], "devices": shown["devices"],
                    "portal": shown}
            if asked:
                data["asked_at"] = asked
        try:
            state.write_private(self._cache_path(account, team_id), json.dumps(data))
        except (OSError, TypeError, ValueError) as e:
            log("portal: the cache couldn't be kept: %s" % e)

    def note_teams(self, account, team_id, count):
        """How many teams the Apple ID has, just read from Apple (the
        team being chosen, or the portal refreshed by hand): shown and
        kept, so opening the portal needn't ask again for the count."""
        current = accounts.in_use()
        saved = self._saved_team(account.home)
        if not current or current.email.lower() != account.email.lower() or not saved or saved[0] != team_id:
            return
        with self.app.lock:
            if self.app.i["portal"] is None:
                self.app.i["portal"] = dict(NONE)
            self.app.i["portal"] = dict(self.app.i["portal"], teams=count)
        self._write_cache(account, team_id)

    def remember(self):
        """Keeps the lists as they stand for the Apple ID and team in use:
        after Tools › Certificates read its list outside the portal."""
        account = accounts.in_use()
        team = self._saved_team(account.home) if account else None
        if account and team:
            self._write_cache(account, team[0])

    @staticmethod
    def _saved_team(home):
        """The team saved for the Apple ID in `home`: (id, name, free or
        None), as app.saved_team reads it."""
        lines = [l.strip() for l in state.read_text(os.path.join(home, "team")).splitlines()]
        if not lines or not lines[0]:
            return None
        kind = lines[2] if len(lines) > 2 else ""
        return lines[0], lines[1] if len(lines) > 1 else "", True if kind == "free" else False if kind == "paid" else None

    # ------------------------------------------------------------ the quota
    # One record per Apple ID and team: how many App IDs are left, when
    # the next one frees up, when Apple last said so and when it was last
    # asked. Install, the App IDs page and the popups all read this one
    # record (through the state's `quota`, and the portal's `left` kept
    # in step with it); every read of the App ID list writes the number
    # Apple gave back into it, and registering an App ID takes one off
    # it at once. `seq` rises with every write, so a quiet check that
    # was overtaken by a registration (or a newer read) knows its answer
    # is old and drops it instead of covering the newer number.

    @staticmethod
    def _quota_path(account, team_id):
        safe = re.sub(r"[^A-Za-z0-9-]", "-", team_id)
        return account.path("app-id-quota-%s.json" % safe)

    @staticmethod
    def _next_release(app_ids, at=None):
        """When the next App ID frees up (unix seconds), or None: the
        soonest expiry still to come among `app_ids` (the portal's
        entries or Apple's AppIds)."""
        at = time.time() if at is None else at
        ends = []
        for a in app_ids or []:
            end = a.get("expires") if isinstance(a, dict) else getattr(a, "expires", 0)
            if type(end) in (int, float) and end > at:
                ends.append(end)
        return min(ends) if ends else None

    @staticmethod
    def _quota_shown(record):
        """The record as the page is shown it, or None when no number is
        known (never read, a paid team): no line is drawn then."""
        if not record or type(record.get("left")) is not int:
            return None
        return {"left": record["left"], "next_release": record.get("next_release")}

    def _read_quota(self, account, team_id):
        try:
            with open(self._quota_path(account, team_id), encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict) or data.get("version") != 1:
            return None
        if data.get("email") != account.email or data.get("team") != team_id:
            return None
        if data.get("left") is not None and type(data.get("left")) is not int:
            return None
        for k in ("next_release", "read_at", "attempt_at"):
            if data.get(k) is not None and type(data.get(k)) not in (int, float):
                return None
        if type(data.get("seq")) is not int:
            return None
        return data

    def _write_quota(self, account, team_id, record):
        try:
            state.write_private(self._quota_path(account, team_id), json.dumps(record))
        except (OSError, TypeError, ValueError) as e:
            log("quota: the record couldn't be kept: %s" % e)

    def _quota_record(self, account, team_id):
        """The quota record kept for this Apple ID and team, or None.
        Before the record existed the number lived in the portal's
        cache: that one is taken over once, with when it was read, and
        from then on the record is the only place it lives."""
        with self._quota_lock:
            record = self._read_quota(account, team_id)
            if record is not None:
                return record
            cache = self._read_cache(account, team_id)
            left = (cache.get("portal") or {}).get("left") if cache else None
            if type(left) is not int:
                return None
            read_at = self._asked_of(cache).get("app_ids") or 0
            record = {"version": 1, "email": account.email, "team": team_id,
                      "left": max(0, min(portal.FREE_APP_IDS, left)),
                      "next_release": self._next_release(cache.get("app_ids"), read_at or None),
                      "read_at": read_at, "attempt_at": read_at, "seq": 1}
            self._write_quota(account, team_id, record)
            return record

    def _sync_quota(self, account, team_id, record):
        """Shows `record` where the page reads the quota, when it is the
        Apple ID and team in use (a refresh signs in with another: its
        record is kept, the page keeps showing this one's)."""
        current = accounts.in_use()
        if not current or current.email.lower() != account.email.lower():
            return
        saved = self._saved_team(account.home)
        if not saved or saved[0] != team_id:
            return
        shown = self._quota_shown(record) if saved[2] is True else None
        with self.app.lock:
            self.app.i["quota"] = shown
            if self.app.i["portal"] is not None:
                self.app.i["portal"] = dict(self.app.i["portal"],
                                             left=shown["left"] if shown else None)

    @staticmethod
    def _team_parts(team):
        """(id, free) of a portal Team or a saved (id, name, free)."""
        if isinstance(team, tuple):
            return team[0], team[2]
        return team.id, team.free

    def note_quota(self, account, team, left, app_ids=None, expected_seq=None):
        """Apple has just said how many App IDs are left: that number,
        whole, is the record now. `expected_seq`: the record as it stood
        when a quiet check set out — changed since (a registration took
        one off, a newer read landed), the check's older answer is
        dropped whole. True when it was kept."""
        team_id, free = self._team_parts(team)
        if not free or type(left) is not int:
            if free is False:
                self._sync_quota(account, team_id, None)
            return False
        with self._quota_lock:
            record = self._quota_record(account, team_id)
            if expected_seq is not None and (record["seq"] if record else 0) != expected_seq:
                return False
            now = time.time()
            record = {"version": 1, "email": account.email, "team": team_id,
                      "left": max(0, min(portal.FREE_APP_IDS, left)),
                      "next_release": (self._next_release(app_ids, now) if app_ids is not None
                                       else record.get("next_release") if record else None),
                      "read_at": now, "attempt_at": now,
                      "seq": (record["seq"] if record else 0) + 1}
            self._write_quota(account, team_id, record)
        self._mark_asked(account, team_id, "app_ids")
        self._sync_quota(account, team_id, record)
        return True

    def spend_quota(self, account, team, app_id=None):
        """An App ID was just registered: one place is gone, taken off
        the record there and then — whatever fails after the
        registration, the place is spent. With no number known yet
        there is nothing to take off; the next read says it whole."""
        team_id, free = self._team_parts(team)
        if not free:
            return
        with self._quota_lock:
            record = self._quota_record(account, team_id)
            if record is None or type(record.get("left")) is not int:
                return
            now = time.time()
            ends = [e for e in (record.get("next_release"),
                                getattr(app_id, "expires", None)) if type(e) in (int, float) and e > now]
            record = dict(record, left=max(0, record["left"] - 1),
                          next_release=min(ends) if ends else None,
                          attempt_at=max(record.get("attempt_at") or 0, now),
                          seq=record["seq"] + 1)
            self._write_quota(account, team_id, record)
        self._sync_quota(account, team_id, record)

    def note_quota_failure(self, account, team):
        """Asking Apple for the App ID list failed: the number kept
        stands, and the quiet check waits its five minutes from this
        attempt just as from one that read."""
        team_id, free = self._team_parts(team)
        if not free:
            return
        with self._quota_lock:
            record = self._quota_record(account, team_id) or {
                "version": 1, "email": account.email, "team": team_id, "left": None,
                "next_release": None, "read_at": 0, "attempt_at": 0, "seq": 0}
            record = dict(record, attempt_at=time.time(), seq=record["seq"] + 1)
            self._write_quota(account, team_id, record)
        self._mark_asked(account, team_id, "app_ids")
        self._sync_quota(account, team_id, record)

    def _quota_target(self):
        """(account, saved team) the quota check may ask for, or None:
        signed in, its team saved and free. An imported certificate
        signing instead is the caller's word (`check_quota`)."""
        if self.app.headless:
            return None
        account = accounts.in_use()
        team = self._saved_team(account.home) if account else None
        return (account, team) if account and team and team[2] is True else None

    def _quiet_target(self):
        """(account, saved team or None) a quiet list reading may ask
        for, or None: signed in. No team saved yet is read quietly
        only when Apple lists the one team (choosing is a question,
        and a quiet reading asks none)."""
        if self.app.headless:
            return None
        account = accounts.in_use()
        if not account:
            return None
        return account, self._saved_team(account.home)

    def cancel_quota(self):
        """What the user started goes first: a quiet reading waiting or
        asking stops, whatever it brings is dropped, and lists still
        waiting their turn are let go (their page asks again as it
        next opens)."""
        with self._quota_lock:
            self._quota_gen += 1
            self._quiet_pending = {}
            if self._quota_cancel is not None:
                self._quota_cancel.set()

    def check_quota(self, eligible=lambda: True):
        """Behind Install (Ann): the quota remembered shows at once, and
        Apple is asked again quietly — only the App ID list, only while
        nothing the user started is running, at most every five
        minutes, and a failure (the sign-in run out, a code wanted, no
        connection) says nothing and pops nothing up. `eligible`: False
        while an imported certificate signs, when there is no quota to
        show or ask after. True when a check was set going."""
        if not eligible():
            return False
        target = self._quota_target()
        if target is None or not self._due(target[0], target[1][0], "app_ids"):
            return False
        return self._quietly("app_ids", eligible, free_only=True)

    def open_portal(self):
        """The portal opening by itself: the cached counts already
        show, and only the App IDs are read quietly behind the page —
        the same asking the quota check makes, never a second one."""
        return self.open_part("app_ids")

    def open_part(self, part):
        """A list's page opening by itself (the portal's, Tools ›
        Certificates, Tools › Entitlements): the cached list already
        shows, and that list alone is read quietly behind the page,
        at most every five minutes. A free team's profiles are never
        asked after quietly: Apple refuses that list every time, and
        its page says so. True when a reading was set going."""
        if part not in PARTS:
            return False
        target = self._quiet_target()
        if target is None:
            return False
        account, team = target
        if part == "profiles" and team and team[2] is True:
            return False
        if not self._due(account, team[0] if team else None, part):
            return False
        return self._quietly(part)

    def _quietly(self, part, eligible=lambda: True, free_only=False):
        """Sets the quiet reading of `part` going, or leaves it waiting
        its turn behind the list being read now (one at a time: the
        same list asked for twice is read once)."""
        with self._quota_lock:
            if self._quota_thread is not None and self._quota_thread.is_alive():
                self._quiet_pending.setdefault(part, []).append((eligible, free_only))
                return False
            self._quota_gen += 1
            gen, cancel = self._quota_gen, threading.Event()
            self._quota_cancel = cancel
            thread = threading.Thread(target=self._quiet_run, args=(gen, cancel, part, eligible, free_only),
                                      daemon=True, name="portal-quiet")
            self._quota_thread = thread
        thread.start()
        return True

    def _quiet_run(self, gen, cancel, part, eligible, free_only):
        app = self.app
        app.local.quiet = True       # asks for nothing: no password, no code
        app.local.cancel = cancel
        app.local.tool = "quota"     # and says nothing anywhere (local_progress)
        try:
            while part is not None:
                self._quiet_one(gen, cancel, part, eligible, free_only)
                with self._quota_lock:
                    if cancel.is_set() or gen != self._quota_gen or not self._quiet_pending:
                        return
                    part, askers = next(iter(self._quiet_pending.items()))
                    del self._quiet_pending[part]
                # Whoever asked for it: read it if any of them may.
                eligible = lambda askers=askers: any(e() for e, _ in askers)
                free_only = all(f for _, f in askers)
        finally:
            with self._quota_lock:
                if self._quota_thread is threading.current_thread():
                    self._quota_thread = None
                    self._quota_cancel = None
                    if self._quiet_pending:
                        # Asked for after this reading was cancelled (the
                        # account switched, and its own check queued
                        # behind the old one): it runs now, fresh.
                        part, askers = next(iter(self._quiet_pending.items()))
                        del self._quiet_pending[part]
                        self._quota_gen += 1
                        gen, cancel = self._quota_gen, threading.Event()
                        self._quota_cancel = cancel
                        thread = threading.Thread(
                            target=self._quiet_run,
                            args=(gen, cancel, part,
                                  lambda askers=askers: any(e() for e, _ in askers),
                                  all(f for _, f in askers)),
                            daemon=True, name="portal-quiet")
                        self._quota_thread = thread
                        thread.start()

    def _quiet_one(self, gen, cancel, part, eligible, free_only):
        """One list read quietly: only while idle, only the Apple ID
        and team still in use when the answer lands, and a failure
        leaves what was shown standing and says nothing."""
        app = self.app
        # Only while idle: a task the user started is never waited
        # behind for long, and starting one cancels this outright.
        while app.busy() and not cancel.is_set():
            cancel.wait(0.1)
        if cancel.is_set() or gen != self._quota_gen or not eligible():
            return
        target = self._quiet_target()
        if target is None:
            return
        account, saved = target
        if free_only and not (saved and saved[2] is True):
            return
        if part == "profiles" and saved and saved[2] is True:
            return
        if not self._due(account, saved[0] if saved else None, part):
            return
        seq = None
        if part == "app_ids" and saved and saved[2] is True:
            record = self._quota_record(account, saved[0])
            seq = record["seq"] if record else 0
        try:
            apple = app.apple(account)
            # The saved team, or Apple listing the one team there is
            # (several is a choice, and quiet asks none: it cancels).
            team = app.team(apple)
            if saved is None or saved[0] != team.id or saved[2] is None:
                # The team is saved now (or is another than the lists
                # shown): its cached lists and quota show before this
                # list lands over them.
                with app.lock:
                    self.show_cached(stale=True)
            got = self._fetch(part, app.portal(apple), team)
        except Exception as e:
            if not cancel.is_set() and gen == self._quota_gen and self._still_current(account, saved):
                log("portal: the quiet reading of the %s couldn't: %s" % (PARTS[part], e))
                try:
                    self._quiet_failed(part, account, self._saved_team(account.home) or saved, e)
                except Exception:
                    if not cancel.is_set():
                        raise
            return
        if cancel.is_set() or gen != self._quota_gen or not eligible():
            return
        if not self._still_current(account, (team.id, team.name, team.free)):
            return                   # switched meanwhile: dropped whole
        try:
            self._show(part, got, account, team, expected_seq=seq)
        except Exception:
            if not cancel.is_set():
                raise                # cancelled as it landed: dropped whole

    def _still_current(self, account, saved):
        """The Apple ID in use is still `account`, on the team `saved`
        names (or no team was saved when the reading set out, and the
        one it saved is the one in use)."""
        current = accounts.in_use()
        if not current or current.email.lower() != account.email.lower():
            return False
        now = self._saved_team(account.home)
        return saved is None or bool(now and now[0] == saved[0])

    def _quiet_failed(self, part, account, saved, error):
        """A quiet reading that couldn't: the five minutes run from
        this asking, what was shown stands, and a list Apple refused
        with nothing shown is said refused in its place. No connection
        says nothing at all."""
        team_id = saved[0] if saved else None
        self._mark_asked(account, team_id, part)
        if part == "app_ids" and saved and saved[2] is True:
            self.note_quota_failure(account, saved)
        if team_id and isinstance(error, portal.PortalError) and not isinstance(error, portal.Lost):
            with self.app.lock:
                shown = self.app.i[part] if part in ("app_ids", "certs") else (self.app.i["portal"] or {}).get(part)
            if shown is None:
                self._refused(part, error)
        if team_id:
            self._write_cache(account, team_id)

    def show_cached(self, stale=False):
        """The last lists read for the Apple ID and team in use, shown at
        once when siboot starts or the Apple ID changes; each is read
        again quietly behind its own page as that opens, five minutes
        from when it was last asked after. `stale`: they may have
        changed at Apple since (another Apple ID or team, an install),
        so that next reading doesn't wait. With the app's lock, or
        before anything else runs."""
        self.stale = set(PARTS) if stale else set()
        account = accounts.in_use()
        team = self._saved_team(account.home) if account else None
        # The quota remembered for this Apple ID and team shows at once,
        # cache or no cache: Install needn't wait for the portal.
        record = self._quota_record(account, team[0]) if account and team and team[2] is True else None
        self.app.i["quota"] = self._quota_shown(record)
        data = self._read_cache(account, team[0]) if account and team else None
        if data is None:
            return
        for part, at in self._asked_of(data).items():
            key = (account.email.lower(), team[0], part)
            self._asked[key] = max(self._asked.get(key, 0), at)
        shown = dict(data["portal"])
        if team[2] is True:
            shown["teams"] = 1          # a free Apple ID has the one team
        # The quota record is the one place the number lives: whatever an
        # older cache kept in its lists, the record's number is shown.
        shown["left"] = record["left"] if record else None
        self.app.i.update(app_ids=data["app_ids"], certs=data["certs"], portal=shown)

    def _listed(self, part, key, value):
        """One entry of a list the page shows."""
        with self.app.lock:
            entries = self.app.i["app_ids"] if part == "app_ids" else (self.app.i["portal"] or NONE)[part]
        found = next((e for e in entries or [] if e[key] == value), None)
        if not value or found is None:
            raise Refused("It isn't in the list any more. Reload it.")
        return found

    def _fetch(self, part, p, team):
        """One list from Apple, as what the page is shown of it. Nothing
        is shown here: `_show` shows and keeps it."""
        if part == "app_ids":
            listed, left = p.app_ids_and_room(team.id)
            if team.free and left is None:   # Apple didn't say: count what's held
                left = max(portal.FREE_APP_IDS - sum(
                    1 for a in listed if not a.expires or a.expires > time.time()), 0)
            return {"app_ids": [{"id": a.id, "identifier": a.identifier, "name": a.name, "expires": a.expires,
                                 "capabilities": portal.capabilities(a.features),
                                 "grouped": a.features.get(portal.APP_GROUPS) is True} for a in listed],
                    "left": left if team.free else None}
        if part == "certs":
            return {"certs": [c.json() for c in p.certificate_list(team.id)]}
        return {part: getattr(p, part)(team.id)}

    def _show(self, part, got, account, team, expected_seq=None):
        """One list just read, shown and kept, its asking timed for the
        five minutes. The App ID list brings the quota Apple gave with
        it, into the one record Install reads; a quiet reading overtaken
        since it set out (`expected_seq`) is dropped whole, list and
        all. True when it was shown."""
        if part == "app_ids" and expected_seq is not None:
            if not self.note_quota(account, team, got["left"], got["app_ids"], expected_seq=expected_seq):
                return False
        self._mark_asked(account, team.id, part)
        if part in ("app_ids", "certs"):
            self.app._keep(**{part: got[part]})
            if part == "app_ids":
                if expected_seq is None:
                    self.note_quota(account, team, got["left"], got["app_ids"])
                self._keep(left=got["left"] if team.free else None)
        else:
            self._keep(**got)
        with self.app.lock:
            refused = (self.app.i["portal"] or {}).get("refused") or {}
        if part in refused:
            self._keep(refused={k: v for k, v in refused.items() if k != part})
        self._write_cache(account, team.id)
        return True

    def read(self, part, p, team, account=None):
        """One list from Apple, shown and kept (Tools › Certificates and
        Entitlements, and a list read again after a change)."""
        self.app.status("Reading the %s" % PARTS[part])
        account = account or p.account
        try:
            got = self._fetch(part, p, team)
        except Exception:
            self._mark_asked(account, team.id, part)
            if part == "app_ids":
                self.note_quota_failure(account, team)
            raise
        self._show(part, got, account, team)

    def load(self, part=None, teams=True):
        """Refreshing by hand: just `part`, from that list's own page, or
        the portal's own page — the App IDs alone (its live count and
        the quota), and a paid team's team count with them (`teams`:
        not when the team was just chosen, which read the count on its
        way). The other lists are left as shown; their own pages read
        them. A list Apple refuses with nothing shown is said refused
        in its place and the task succeeds; refused with an older copy
        shown, the user tapped refresh on this very list, so the error
        popup says it. No connection is the popup either way."""
        try:
            p, team = self._signed_in()
        except Exception:
            target = self._quota_target()
            if target is not None:
                self.note_quota_failure(*target)
            raise
        if part in PARTS:
            return self._load_one(part, p, team)
        said = self._load_one("app_ids", p, team)
        # A list loaded anew knows nothing of an App ID's groups.
        self._keep(assigned={})
        if team.free:
            self.note_teams(p.account, team.id, 1)
        elif teams:
            try:
                self.note_teams(p.account, team.id, len(p.teams()))
            except (portal.Lost, portal.PortalError):
                pass                    # the cached count stands
        self._write_cache(p.account, team.id)
        return said

    def _load_one(self, part, p, team):
        self.app.status("Reading the %s" % PARTS[part])
        with self.app.lock:
            shown = self.app.i["portal"] or {}
            had = (self.app.i[part] if part in ("app_ids", "certs") else shown.get(part)) is not None
        try:
            self._show(part, self._fetch(part, p, team), p.account, team)
        except portal.PortalError as e:
            self._mark_asked(p.account, team.id, part)
            if part == "app_ids":
                self.note_quota_failure(p.account, team)
            if isinstance(e, portal.Lost) or had:
                self._write_cache(p.account, team.id)
                raise
            log("portal: the %s: %s" % (PARTS[part], e))
            self._refused(part, e)
            self._write_cache(p.account, team.id)
            return ""
        except Exception:
            self._mark_asked(p.account, team.id, part)
            raise
        return ""

    def _refused(self, part, e):
        with self.app.lock:
            refused = dict((self.app.i["portal"] or {}).get("refused") or {})
        refused[part] = str(e)
        self._keep(refused=refused)

    def _again(self, part, p, team):
        """The list after a change. Apple has made it: one that can't be read
        again doesn't undo it, it's only no longer known here, and said
        refused in its place (no connection: the change's result says
        so). True when it was read again, else what stopped it."""
        try:
            self.read(part, p, team)
            return True
        except portal.PortalError as e:
            log("portal: the %s couldn't be read again after the change: %s" % (PARTS[part], e))
            if part == "app_ids":
                self.app._keep(app_ids=None)
            else:
                self._keep(**{part: None})
            if not isinstance(e, portal.Lost):
                self._refused(part, e)
            self._write_cache(p.account, team.id)
            return e

    def change(self, name, *args):
        """One of CHANGES; what it says when it's done."""
        try:
            p, team = self._signed_in()
        except Exception:
            target = self._quota_target()
            if target is not None:
                self.note_quota_failure(*target)
            raise
        self.app.status("Asking Apple")
        part, said = getattr(self, name)(p, team, *args)
        again = self._again(part, p, team) if part else True
        if isinstance(again, portal.Lost):
            said += " The list couldn't be read again: %s" % again
        return said

    # -------------------------------------------------------------- App IDs

    def add_app_id(self, p, team, identifier, name):
        identifier = identifier.strip()
        if not re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+", identifier):
            raise Refused("A bundle ID looks like com.example.app: letters, digits, dots and hyphens.")
        added = p.add_app_id(team.id, identifier, name.strip() or identifier)
        # The place is spent now, whatever reading the list again brings.
        self.spend_quota(p.account, team, added)
        log("portal: new App ID %s" % added.identifier)
        return "app_ids", "Registered “%s”." % added.identifier

    def delete_app_id(self, p, team, app_id):
        a = self._listed("app_ids", "id", app_id)
        p.delete_app_id(team.id, app_id)
        log("portal: deleted the App ID %s" % a["identifier"])
        return "app_ids", "Deleted “%s”." % a["identifier"]

    def _app(self, app_id):
        a = self._listed("app_ids", "id", app_id)
        return portal.AppId(a["id"], a["identifier"], a["name"], {portal.APP_GROUPS: a["grouped"]}, a["expires"])

    def _assigned(self, app_id, groups, p, team):
        with self.app.lock:
            now = (self.app.i["portal"] or NONE)["assigned"]
            self._keep(assigned=dict(now, **{app_id: sorted(groups)}))
        self._write_cache(p.account, team.id)

    def read_groups(self, p, team, app_id):
        """The app groups an App ID has now. Apple lists them nowhere but in
        its profile, which is made or renewed as it's asked for: only on a
        tap. They're known before others are set in their place."""
        entitlements = bundle.profile_plist(p.profile(team.id, self._app(app_id))).get("Entitlements")
        groups = entitlements.get("com.apple.security.application-groups") if isinstance(entitlements, dict) else None
        self._assigned(app_id, [g for g in groups if isinstance(g, str)] if isinstance(groups, list) else [], p, team)
        return None, ""

    def set_groups(self, p, team, app_id, identifiers):
        app = self._app(app_id)
        ids = [self._listed("groups", "identifier", g)["id"] for g in identifiers]
        p.set_groups(team.id, app, ids)
        self._assigned(app_id, identifiers, p, team)
        log("portal: %s has %s" % (app.identifier, ", ".join(identifiers) or "no app group"))
        return "app_ids", ("“%s” has %s now. An app gets them once it's signed and installed again (My apps › Refresh)."
                           % (app.name, "%d app group%s" % (len(ids), "" if len(ids) == 1 else "s") if ids
                              else "no app group"))

    # ------------------------------------------------------------- profiles

    def _file(self, name, data):
        return {"name": "%s.mobileprovision" % re.sub(r'[/\\:]', "-", name), "data": base64.b64encode(data).decode(),
                "type": "application/octet-stream"}

    def app_profile(self, app_id):
        """An App ID's own profile, as a file."""
        p, team = self._signed_in()
        app = self._app(app_id)
        return self._file(app.identifier, p.profile(team.id, app))

    def profile(self, profile_id):
        """One of the listed profiles, as a file."""
        p, team = self._signed_in()
        listed = self._listed("profiles", "id", profile_id)
        return self._file(listed["name"], p.profile_by_id(team.id, profile_id))

    def delete_profile(self, p, team, profile_id):
        listed = self._listed("profiles", "id", profile_id)
        p.delete_profile(team.id, profile_id)
        log("portal: deleted the profile %s" % listed["name"])
        return "profiles", "Deleted “%s”." % listed["name"]

    def delete_profiles(self, p, team):
        """Every profile; Apple's word on the first it refuses."""
        with self.app.lock:
            ids = [x["id"] for x in (self.app.i["portal"] or NONE)["profiles"] or [] if x["id"]]
        done, refused = 0, None
        for n, profile_id in enumerate(ids):
            self.app.progress("Deleting the profiles (%d of %d)" % (n + 1, len(ids)), n * 100 // len(ids))
            try:
                p.delete_profile(team.id, profile_id)
                done += 1
            except portal.Lost:
                raise
            except portal.PortalError as e:
                refused = refused or e
        log("portal: deleted %d of %d profiles" % (done, len(ids)))
        if refused and not done:
            raise refused
        return "profiles", "Deleted %d profile%s." % (done, "" if done == 1 else "s") + (
            " Apple kept %d: %s" % (len(ids) - done, refused) if refused else "")

    # ----------------------------------------------------------- app groups

    def add_group(self, p, team, identifier, name):
        identifier = identifier.strip()
        if not re.fullmatch(r"group(\.[A-Za-z0-9-]+)+", identifier):
            raise Refused("An app group's identifier starts with “group.”, like group.com.example.app.")
        p.add_group(team.id, identifier, name.strip() or identifier)
        return "groups", "Added “%s”." % identifier

    def rename_group(self, p, team, group_id, name):
        group = self._listed("groups", "id", group_id)
        if not name.strip():
            raise Refused("Type a name.")
        p.rename_group(team.id, group, name.strip())
        return "groups", "Renamed “%s”." % group["identifier"]

    def delete_group(self, p, team, group_id):
        group = self._listed("groups", "id", group_id)
        p.delete_group(team.id, group_id)
        log("portal: deleted the app group %s" % group["identifier"])
        return "groups", "Deleted “%s”." % group["identifier"]

    # -------------------------------------------------------------- devices

    def add_device(self, p, team, udid, name, kind):
        udid = udid.strip()
        if not UDID.fullmatch(udid):
            # Apple may keep a wrong one for a year.
            raise Refused("That isn't a UDID: 40 letters and digits, or 8, a hyphen and 16.")
        p.add_device(team.id, udid, name.strip() or "Device", kind == "tv")
        return "devices", "Registered “%s”." % (name.strip() or "Device")

    def rename_device(self, p, team, udid, name):
        device = self._listed("devices", "udid", udid)
        if not name.strip():
            raise Refused("Type a name.")
        p.rename_device(team.id, device, name.strip())
        return "devices", "Renamed to “%s”." % name.strip()

    def delete_device(self, p, team, udid):
        device = self._listed("devices", "udid", udid)
        p.delete_device(team.id, device)
        log("portal: removed a device")           # a device's name is often its owner's
        return "devices", "Removed “%s”." % device["name"]

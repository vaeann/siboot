"""Settings › Developer portal, as SideStore has it: what the team has at
Apple (App IDs, provisioning profiles, certificates, app groups, devices), and
changes to it. Certificates are changed in Tools › Certificates.

Every change is one of the page's tasks. It asks Apple, whose own words are
shown when it refuses, then that list is read again. The App IDs and the
certificates are the lists Tools › Entitlements and Tools › Certificates show;
the rest is the state's `portal`.

The lists are kept on disk per Apple ID and team (`portal-cache-<team>.json`
in the account's folder), with when they were last read whole: opening the
portal shows them at once and reads them again behind the page, two lists
at a time, each shown as it lands — unless they were read whole less than
90 seconds ago (Ann's throttle), when the cached lists are simply shown.
Refreshing by hand, a change, one list's own page, another Apple ID or
team: none of those wait."""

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

# Opening the portal again this soon after the lists were last read whole
# shows the cache and doesn't read them again.
FRESH_FOR = 90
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
    read_at = data.get("read_at")       # absent in a cache kept before it was
    if read_at is not None and not (type(read_at) in (int, float) and read_at >= 0):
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
        # The lists may have changed at Apple since they were read whole
        # (another Apple ID or team, an install): the next opening reads
        # them however fresh the cache says it is.
        self.stale = False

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

    def _write_cache(self, account, team_id, read_at=None):
        """The lists as the page shows them now, kept for the next opening.
        `read_at` is when they were last read whole, given only by a whole
        read (or a change's list read again): kept as it was otherwise, so
        one list read again doesn't make the rest look fresh. A cache that
        can't be written is only a slower opening next time."""
        if read_at is None:
            kept = self._read_cache(account, team_id)
            read_at = kept.get("read_at") if kept else None
        with self.app.lock:
            shown = self.app.i["portal"]
            if shown is None:
                return
            data = {"version": 1, "email": account.email, "team": team_id,
                    "app_ids": self.app.i["app_ids"], "certs": self.app.i["certs"],
                    "profiles": shown["profiles"], "groups": shown["groups"], "devices": shown["devices"],
                    "portal": shown}
            if read_at is not None:
                data["read_at"] = read_at
        try:
            state.write_private(self._cache_path(account, team_id), json.dumps(data))
        except (OSError, TypeError, ValueError) as e:
            log("portal: the cache couldn't be kept: %s" % e)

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

    def show_cached(self, stale=False):
        """The last lists read for the Apple ID and team in use, shown at
        once when siboot starts or the Apple ID changes; the portal reads
        them again behind the page as it opens, unless they were read
        whole moments ago. `stale`: they may have changed at Apple since
        (another Apple ID or team, an install), so the next opening reads
        them however fresh the cache is. With the app's lock, or before
        anything else runs."""
        self.stale = stale
        account = accounts.in_use()
        team = self._saved_team(account.home) if account else None
        data = self._read_cache(account, team[0]) if account and team else None
        if data is None:
            return
        shown = dict(data["portal"])
        if team[2] is True:
            shown["teams"] = 1          # a free Apple ID has the one team
        self.app.i.update(app_ids=data["app_ids"], certs=data["certs"], portal=shown)

    def opening_fresh(self):
        """The portal opening by itself needn't read the lists: the cache
        for the Apple ID and team in use was read whole less than
        FRESH_FOR seconds ago, and nothing since may have changed them.
        No cache, no saved team, or a time still to come (the clock was
        put back): read them, as a first opening does."""
        if self.stale:
            return False
        with self.app.lock:
            shown = self.app.i["portal"]
            if shown is None:
                return False            # cleared since (Tools changed a capability, say)
            refused = shown.get("refused") or {}
            have = {part: (self.app.i[part] if part in ("app_ids", "certs") else shown.get(part)) is not None
                    or part in refused for part in PARTS}
            if not all(have.values()):
                return False            # a list is missing, not merely refused: read it
        account = accounts.in_use()
        team = self._saved_team(account.home) if account else None
        data = self._read_cache(account, team[0]) if account and team else None
        read_at = data.get("read_at") if data else None
        return read_at is not None and 0 <= time.time() - read_at < FRESH_FOR

    def _listed(self, part, key, value):
        """One entry of a list the page shows."""
        with self.app.lock:
            entries = self.app.i["app_ids"] if part == "app_ids" else (self.app.i["portal"] or NONE)[part]
        found = next((e for e in entries or [] if e[key] == value), None)
        if not value or found is None:
            raise Refused("It isn't in the list any more. Reload it.")
        return found

    def _fetch(self, part, p, team):
        """One list from Apple, as what the page is shown of it. Nothing is
        shown here: `load` reads two at a time in their own threads and
        shows each as it lands, from its own thread."""
        if part == "app_ids":
            listed, left = p.app_ids_and_room(team.id)
            return {"app_ids": [{"id": a.id, "identifier": a.identifier, "name": a.name, "expires": a.expires,
                                 "capabilities": portal.capabilities(a.features),
                                 "grouped": a.features.get(portal.APP_GROUPS) is True} for a in listed],
                    "left": left if team.free else None}
        if part == "certs":
            return {"certs": [c.json() for c in p.certificate_list(team.id)]}
        return {part: getattr(p, part)(team.id)}

    def _show(self, part, got, account, team):
        """One list just read, shown and kept."""
        if part in ("app_ids", "certs"):
            self.app._keep(**{part: got[part]})
            if part == "app_ids":
                self._keep(left=got["left"])
        else:
            self._keep(**got)
        with self.app.lock:
            refused = (self.app.i["portal"] or {}).get("refused") or {}
        if part in refused:
            self._keep(refused={k: v for k, v in refused.items() if k != part})
        self._write_cache(account, team.id)

    def read(self, part, p, team, account=None):
        """One list from Apple, shown and kept (Tools › Entitlements, and a
        list read again after a change)."""
        self.app.status("Reading the %s" % PARTS[part])
        self._show(part, self._fetch(part, p, team), account or p.account, team)

    def _batch(self, parts, p, team):
        """Two lists read at once: {part: (what was read, or the error)}.
        The portal and its connection are safe to ask from two threads
        (http.Client is, and the anisette headers are one cached set under
        their lock); showing and keeping happen in `load`'s thread. A
        cancelled load stops waiting: the reads are only reads, and what
        they bring is dropped."""
        got = {}

        def fetch(part):
            try:
                got[part] = (self._fetch(part, p, team), None)
            except Exception as e:      # said in `load`, in the lists' order
                got[part] = (None, e)

        threads = [threading.Thread(target=fetch, args=(part,), daemon=True, name="portal-" + part)
                   for part in parts]
        for t in threads:
            t.start()
        while any(t.is_alive() for t in threads):
            self.app.check_cancel()
            time.sleep(0.02)
        return got

    def load(self, part=None, auto=False):
        """All of them, two at a time, each shown and kept as it lands; or
        just `part`, from that list's own page, the others left as shown.
        A list Apple refuses this team is said in its place, with the others
        shown; one already shown from the cache stays shown. How many teams
        the Apple ID has: a free one has the one, and isn't asked; a paid
        one's is read after the lists, so the cached count shows meanwhile
        and is brought up to date behind the page. `auto` is the page
        opening by itself: read whole moments ago, the cache is shown and
        Apple isn't asked again. By hand, and one list's own page, always
        read."""
        if auto and part not in PARTS and self.opening_fresh():
            return ""
        p, team = self._signed_in()
        if part in PARTS:
            return self._load_one(part, p, team)
        account = p.account
        with self.app.lock:
            shown = self.app.i["portal"] or {}
            teams = 1 if team.free else shown.get("teams")
            had = {part: (self.app.i[part] if part in ("app_ids", "certs") else shown.get(part)) is not None
                   for part in PARTS}
        refused, lost = {}, None
        parts = list(PARTS)
        for at in range(0, len(parts), 2):
            batch = parts[at:at + 2]
            self.app.status("Reading the %s" % PARTS[batch[0]])
            got = self._batch(batch, p, team)
            for part in batch:
                read, error = got[part]
                if error is None:
                    self._show(part, read, account, team)
                elif isinstance(error, portal.Lost):
                    lost = lost or error
                elif isinstance(error, portal.PortalError):
                    log("portal: the %s: %s" % (PARTS[part], error))
                    refused[part] = error
                else:
                    raise error
            if lost is not None:
                raise lost              # no connection: the rest would say the same
        if len(refused) == len(PARTS):
            # An expired session, say: one popup, and each list with
            # nothing shown said refused in its place behind it.
            self._keep(refused={part: str(e) for part, e in refused.items() if not had[part]})
            self._write_cache(account, team.id)
            raise refused[parts[0]]
        if not team.free:
            try:
                teams = len(p.teams())
            except (portal.Lost, portal.PortalError):
                pass                    # the cached count stands
        # A refused list is a list's state, not a task error: with
        # nothing shown it is said refused in its place; an older copy
        # stays shown and a whole load says nothing (a free team's
        # profiles are refused every time). Only every list refused,
        # no connection or a failed sign-in is the error popup.
        self._keep(refused={part: str(e) for part, e in refused.items() if not had[part]},
                   assigned={}, teams=teams)
        # Read whole: the next opening within FRESH_FOR shows this cache.
        # (Some lists refused still counts: they were asked, and a free
        # team's profiles are refused every time. No connection, or every
        # list refused, raised above and keeps the old time.)
        self.stale = False
        self._write_cache(account, team.id, read_at=time.time())
        return ""

    def _load_one(self, part, p, team):
        """One list read again from its own page: shown and kept, the other
        lists and the cache's copy of them untouched. Refused with
        nothing shown, it is said refused in its place and the task
        succeeds, as in a full load; refused with an older copy shown,
        the user tapped refresh on this very list, so the error popup
        says it. No connection is the popup either way."""
        self.app.status("Reading the %s" % PARTS[part])
        with self.app.lock:
            shown = self.app.i["portal"] or {}
            had = (self.app.i[part] if part in ("app_ids", "certs") else shown.get(part)) is not None
        try:
            self._show(part, self._fetch(part, p, team), p.account, team)
        except portal.PortalError as e:
            if isinstance(e, portal.Lost) or had:
                raise
            log("portal: the %s: %s" % (PARTS[part], e))
            self._refused(part, e)
            self._write_cache(p.account, team.id)
            return ""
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
        p, team = self._signed_in()
        self.app.status("Asking Apple")
        part, said = getattr(self, name)(p, team, *args)
        again = self._again(part, p, team) if part else True
        if part and again is True:
            # The change and its list are current: an opening within
            # FRESH_FOR shows the cache, as after a whole read. One that
            # couldn't be read again isn't stamped: it has to be read.
            self.stale = False
            self._write_cache(p.account, team.id, read_at=time.time())
        elif isinstance(again, portal.Lost):
            said += " The list couldn't be read again: %s" % again
        return said

    # -------------------------------------------------------------- App IDs

    def add_app_id(self, p, team, identifier, name):
        identifier = identifier.strip()
        if not re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+", identifier):
            raise Refused("A bundle ID looks like com.example.app: letters, digits, dots and hyphens.")
        added = p.add_app_id(team.id, identifier, name.strip() or identifier)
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

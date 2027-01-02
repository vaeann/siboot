"""siboot while it runs: SideInstaller's app, served as a page. The state the
page shows, the install run with SideInstaller's eight steps, the one tool
task at a time, the popups it asks through, and the device and Apple
sessions it keeps between them (BariStore's app is the model).

Each install or tool task runs on a thread of its own. Python can't stop a
thread from outside, so Cancel ends the run on the page at once and the
thread stops at its next step, question or download piece."""

import base64
import json
import os
import re
import threading
import time
import traceback

from . import (BETA_PUSH, BRANCH, VERSION, ashell, awake, catalog, devicekind, customize, devportal, handoff, held, http, install, lcapps, location,
               autostart, loopback, maps, mobiledata, notify, owncert, planner, report, routes, sidebyside, sources, state, update)
from .apple import accounts, anisette, gsa, portal as portal_mod
from .device import dvt, jit, services, session as session_mod, tcp, tls_psk, xpc
from .log import line as log
from .pairing import flow, imported, netinfo, verify
from .redact import masked_email, masked_team
from .sign import bundle, p12

# SideInstaller's eight steps, as its Install tab names them.
STEPS = ("network", "pair", "connect", "signin", "download", "sign", "install", "finish")
PENDING, ACTIVE, WAITING, DONE, FAILED = "pending", "active", "waiting", "done", "failed"

DEVMODE_OFF = "Developer Mode is off."
NO_DEVICE = "This iPhone isn't paired yet. Pair it in Tools › Pairing."
# Below iOS 27 Settings has no Pair with siboot V: a pairing file made on a
# computer is imported instead (pairing/imported.py), as SideInstaller asks.
NEEDS_PAIRING_FILE = ("iOS %s can't pair with itself: that needs iOS 27. Import a pairing file made on a computer "
                      "in Tools › Pairing.")
IMPORTED_REFUSED = ("This iPhone doesn't take the pairing file you imported (%s): it's for another iPhone, or this "
                    "one was erased or its computers' trust reset since. Make a new one on a computer and import it.")
# A file with a lockdown record needs no VPN; iLoader's has both records, so
# Loopback works with it as the backup on every iOS.
IMPORT_GUIDE = {"title": "Import a pairing file", "action": ["Open Tools › Pairing", "#tools/pairing"], "steps": [
    "On a computer, open iLoader with this iPhone plugged in and unlocked.",
    "Choose Manage Pairing File, then Export. (No iLoader? idevice_pair's “Lockdown” file and jitterbugpair's work "
    "too.)",
    "Put the file in Files on this iPhone (AirDrop, iCloud Drive).",
    "In siboot V, open Tools › Pairing and tap Import pairing file."]}
# From iOS 27 on a refused file isn't replaced behind the user's back: one
# with a lockdown record needs no VPN, and pairing this iPhone with itself does.
NEW_FILE_GUIDE = {"title": "Import a new pairing file", "action": ["Open Tools › Pairing", "#tools/pairing"], "steps": [
    "Make a new pairing file on the computer, and import it in Tools › Pairing.",
    "No computer around? Tap Pair again there: this iPhone pairs with itself, and siboot V connects through Loopback."]}
# iOS refused a fourth app (install.TooManyApps).
TOO_MANY_APPS = {"title": "Three sideloaded apps already", "action": ["Show sideloaded apps", "#tools/apps"], "steps": [
    "Expired apps count too. Delete one you no longer need from the Home Screen.",
    "Not on the Home Screen? Tools › Sideloaded apps lists them all: delete it there, or in Settings › General › "
    "iPhone Storage.",
    "Then tap Install again."]}
# The imported certificate that installs sign with can't (owncert).
SIGNING_GUIDE = {"title": "Your certificate can't sign this", "action": ["Open Tools › Certificates", "#tools/certs"], "steps": [
    "In Tools › Certificates, import another certificate and profile, or pick your Apple ID.",
    "Then tap Install again."]}
SIDESTORE_NEEDS_GROUP = ("SideStore can't be signed with your certificate: its profile has no SideStore app group, and "
                         "SideStore won't start without one.")
# An IPA picked in Files or got from a link, until it's known to be an app (App.set_custom).
CUSTOM_PART = "Custom.part"
BUSY = "siboot V is busy. Try again when it’s done."
PAIRING_NEEDS_WIFI = ("Pairing needs Wi-Fi: siboot V shows itself to Settings over Wi-Fi. Join Wi-Fi and pair once; "
                      "after that, Mobile Data Mode (beta) works on mobile data.")
# Under the Turn on Loopback popup while nothing answers.
WAITING_LOOPBACK = "Waiting for Loopback…"
# Under the popup of a pairing file that needs no VPN (App.wait_for_way).
WAITING_NETWORK = "Waiting for Wi-Fi or Personal Hotspot…"
WAITING_OTHER = "Waiting for another network…"
WAITING_BACKUP = "Waiting for another network, or for Loopback…"
# A popup's Try again (App.hold).
AGAIN = "again"
# At most this long for a tunnel with no VPN at one address: its own limit
# direct dialling has no such limit (Ann's route).
DIRECT_BOUND = 20
# How this iPhone is reached (reach_of).
DIRECT, BACKUP, NETWORK, LOOPBACK, FAILED_HERE, VERIFY = "direct", "backup", "network", "loopback", "failed", "verify"
# Ann: a pairing record proved to be another iPhone's stops the task with
# this, and only these two buttons (pairing again makes no Lockdown record,
# so it can't bring direct connection back).
NOT_THIS_IPHONE = "This pairing file is not for this iPhone."
NOT_THIS_IPHONE_WHY = ("It was made for another iPhone, or this one was erased or its computers' trust reset since. "
                       "Import a pairing file made for this iPhone.")
# How long a Shortcut's task waits for Loopback, which its Set VPN turned on
# just before: the WireGuard app tries a server that didn't answer (siboot,
# not running yet) again after 5 s.
SHORTCUT_LOOPBACK_WAIT = 8


def route_guide(why):
    """An install's guide for a route check that failed (session.route)."""
    if why == session_mod.MOBILE_DATA_WIREGUARD:
        return {"title": "Join Wi-Fi", "action": None, "steps": [
            "Join Wi-Fi: WireGuard stops in Airplane Mode, so Mobile Data Mode can't use it.", "Tap Install again."]}
    if why == session_mod.WIREGUARD_TAKEN:
        return {"title": "Close the other app", "action": None, "steps": [
            "Swipe SideStore and SideInstaller away in the App Switcher.", "Tap Install again."]}
    return {"title": "Turn on Loopback", "action": ["Set up Loopback", "loopback"], "steps": [
        "Join Wi-Fi.", "Turn on Loopback in WireGuard.", "Tap Install again."]}


class Failure(Exception):
    """A task's end, in words for the page, with SideInstaller's guide for it
    when there's one ({title, steps, action: [label, what] or None})."""

    def __init__(self, message, guide=None, title=""):
        super().__init__(message)
        self.guide = guide
        self.title = title    # the error popup's own title, where it has one


class Cancelled(Failure):
    pass


def unpaired_device():
    """What the page knows of the iPhone before a pairing. `imported`: the
    pairing file's name when siboot connects with one imported. `reach`: how
    it's reached now (reach_of), None before the first look."""
    return dict({"paired": False, "name": "", "udid": "", "file_udid": "", "model": "", "ios": "", "devmode": None,
                 "vpn": None, "via": None, "mobile": None, "imported": "", "reach": None,
                 "direct_via": None}, **ways_of(None))


def ways_of(record):
    """How a pairing file (or none yet) connects, for the page: `direct`, with
    no VPN (flow.opens_directly); `backup`, through the loopback on this iOS
    (flow.backup_opens); and each record's verdict (pairing/verify.py). A
    record proved another iPhone's opens nothing, so it doesn't count as a
    way at all; one still to verify counts, but `direct_ready` won't call it
    ready (Ann: another iPhone's file must never read as direct available)."""
    verdicts = verify.states(record)
    direct = flow.opens_directly(record) and verdicts[verify.LOCKDOWN] != verify.REFUSED
    backup = record is None or (
        (record.host is not None and verdicts[verify.REMOTE] != verify.REFUSED)
        or (record.lockdown is not None and verdicts[verify.LOCKDOWN] != verify.REFUSED
            and flow.lockdown_works()))
    return {"direct": direct, "backup": backup, "verification": verdicts,
            "records": {"lockdown": record is not None and record.lockdown is not None,
                        "remote": record is not None and record.host is not None}}


def device_of(record, was=None):
    """The page's device for `record`: the UDID shown is this iPhone's as
    actually known (proved by a connection, or siboot's own pairing), never
    the file's own claim -- that rides separately as `file_udid` until the
    record holding it is verified."""
    d = dict(unpaired_device(), paired=record is not None,
             udid=verify.known_udid(record),
             file_udid=(record.peer.udid if record is not None and record.imported else ""),
             name=record.peer.name if record is not None else "",
             model=record.peer.model if record is not None else "",
             imported=(record.imported or "") if record is not None else "", **ways_of(record))
    if was:
        d.update({n: was.get(n) for n in ("vpn", "via", "mobile", "ios", "devmode", "reach", "direct_via")})
    return d


def reach_of(direct, failed, backup, wifi, opens_directly, verdict=None):
    """How things stand between siboot and this iPhone (SideInstaller's
    Engine.reach). `direct`: it has an address of its own to dial with no
    VPN, and `failed` when no tunnel opened there the last time; `backup`:
    the loopback is on and opens a tunnel with this pairing file. DIRECT or
    BACKUP: it connects that way. NETWORK: there's no Wi-Fi (nor, where the
    file needs no VPN, a hotspot). LOOPBACK: the file connects only through
    it, and it's off. FAILED_HERE: it didn't open on this network and the
    backup isn't on; a Wi-Fi that gives no IPv4 address leaves only the
    backup too."""
    if verdict == verify.REFUSED:
        return BACKUP if backup else FAILED_HERE
    if direct and not failed:
        return VERIFY if verdict == verify.PENDING else DIRECT
    if backup:
        return BACKUP
    if not opens_directly:
        return LOOPBACK if wifi else NETWORK
    return FAILED_HERE if direct or wifi else NETWORK


def direct_via_of(ways):
    """Which network a direct reach rides, for the page's words: "hotspot"
    or "wifi". The endpoint that actually opened last wins while it's
    still among `ways`; otherwise the first of them, which is the order
    they're dialled in (Wi-Fi before Personal Hotspot). None with no way
    at all. Ann: on cellular with the hotspot on, the page said Wi-Fi."""
    if not ways:
        return None
    opened = session_mod.direct_opened()
    way = opened if opened in ways else ways[0]
    return "hotspot" if way.iface.startswith("bridge") else "wifi"


def not_paired():
    """Why there's no device yet: not paired, or (below iOS 27, which can't
    pair with itself) no pairing file imported."""
    return NO_DEVICE if flow.can_self_pair() else NEEDS_PAIRING_FILE % ashell.ios_text()


class NotPairedYet(Exception):
    pass


def bounded(f, secs, why):
    """f() on a thread of its own, at most `secs` seconds: after a-Shell was
    in the background, a tunnel iOS took away may never answer."""
    out = {}

    def run():
        try:
            out["value"] = f()
        except BaseException as e:
            out["error"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(secs)
    if t.is_alive():
        raise session_mod.NoRoute(why)
    if "error" in out:
        raise out["error"]
    return out.get("value")


def certificate_only(team, cert):
    """The certificate alone, as a sign-in to hand over: what SideInstaller
    reads (siboot X's)."""
    try:
        data = p12.pkcs12(cert.der, cert.key, cert.machine_id, "siboot")
    except Exception as e:
        log("handoff: no .p12 for SideInstaller: %s" % e)
        return None
    return handoff.SignIn("", "", team, "", 0, data, cert.machine_id, bytes(16), b"", [])


def jit_requests_of(bundle_id):
    """The kinds of JIT request found in the code of an app siboot installed
    (bundle.jit_requests, read at its first JIT), else none known."""
    e = next((x for x in install.installed() if x.bundle_id == bundle_id), None)
    return e.jit_requests if e is not None else []


def jit_target(name):
    """`siboot openjit APP`: the app named by its bundle id as installed (with
    the team) or as published, in any case, among the apps siboot
    installed; else the id as typed (an app another tool installed).
    (bundle id, name to show)."""
    entries = install.installed()
    want = name.strip().lower()
    e = next((x for x in entries if x.bundle_id.lower() == want), None) or next(
        (x for x in entries if x.original_id.lower() == want), None)
    return (e.bundle_id, e.name) if e else (name.strip(), name.strip())


def words(e):
    """An exception in words for the page; one siboot didn't expect is
    logged with where it happened."""
    known = (Failure, NotPairedYet, gsa.LoginError, portal_mod.PortalError, install.InstallError,
             catalog.CatalogError, session_mod.OpenError, bundle.BundleError, p12.P12Error, jit.JitError,
             services.ServiceError, tcp.TcpError, xpc.XpcError, tls_psk.TlsError, owncert.CertificateError,
             location.LocationError, sidebyside.SideError, dvt.DvtError, routes.RouteError, planner.PlanError, maps.MapError,
             RuntimeError, ValueError, OSError, TimeoutError)
    if isinstance(e, known):
        return str(e) or type(e).__name__
    log("crashed:\n%s" % "".join(traceback.format_exception(type(e), e, e.__traceback__)))
    return "siboot V failed: %s: %s" % (type(e).__name__, e)


BOOT = os.urandom(6).hex()


def boot_id():
    """This run's id: the page reloads when it changes (a new siboot)."""
    return BOOT


def _text(d, k):
    v = d.get(k) if isinstance(d, dict) else None
    return v if isinstance(v, str) else ""


def display_name(d):
    """An installed app's name as its Home Screen shows it."""
    return _text(d, "CFBundleDisplayName") or _text(d, "CFBundleName") or _text(d, "CFBundleIdentifier")


# The entitlements any app has: the others are what a profile's App ID may do.
USUAL = ("application-identifier", "com.apple.developer.team-identifier", "keychain-access-groups", "get-task-allow")


def profile_source(p, rights, made, expires):
    """Where an app came from, as its profile tells it: TestFlight's
    beta entitlement, an enterprise profile's all-devices flag, and a
    device list whose profile lasts a free Apple ID's week or a paid
    developer's longer span. Anything else is left unsaid."""
    if rights.get("beta-reports-active") is True:
        return "testflight"
    if p.get("ProvisionsAllDevices") is True:
        return "enterprise"
    devices = p.get("ProvisionedDevices")
    if not isinstance(devices, list) or not any(isinstance(d, str) and d for d in devices):
        return ""
    ttl = p.get("TimeToLive")
    days = ttl if isinstance(ttl, (int, float)) and not isinstance(ttl, bool) else \
        (expires - made) / 86400 if made and expires > made else 0
    return "free" if 0 < days <= 7 else "paid" if days > 7 else ""


def profile_facts(p):
    """What Tools › Sideloaded apps says of a profile on the iPhone."""
    rights = p.get("Entitlements") if isinstance(p.get("Entitlements"), dict) else {}
    made, expires = install._unix(p.get("CreationDate")), install._unix(p.get("ExpirationDate"))
    return {"app_id": _text(rights, "application-identifier"), "name": _text(p, "AppIDName") or _text(p, "Name"),
            "team": _text(p, "TeamName"), "team_id": next((t for t in p.get("TeamIdentifier") or [] if isinstance(t, str)), ""),
            "uuid": _text(p, "UUID"), "made": made, "expires": expires,
            "source": profile_source(p, rights, made, expires),
            "can": sorted(k for k in rights if k not in USUAL)}


def steps_for(build):
    name = catalog.short_of(build)
    titles = {"network": "Check the connection", "pair": "Get pairing file", "connect": "Open the device link",
              "signin": "Use your certificate" if owncert.chosen() else "Sign in to Apple ID",
              "download": "Use your imported IPA" if build == catalog.CUSTOM
              else "Download %s" % name, "sign": "Sign the app",
              "install": "Install it" if build == catalog.CUSTOM else "Install %s" % name, "finish": "Finish setup"}
    return [{"key": k, "title": titles[k], "state": PENDING} for k in STEPS]


def sign_failure(e):
    """A signing failure, with SideInstaller's guide for it when there's one."""
    if isinstance(e, portal_mod.Lost):
        return Failure(e.words(" while signing the app"))
    m = str(e).lower()
    if "app id" in m and ("all 10" in m or "no app id left" in m):
        guide = {"title": "Out of App IDs", "action": None, "steps": [
            "A free Apple ID gets 10 App IDs a week, one per app.", "Wait for one to expire, or use another Apple ID."]}
    elif "1102" in m:
        guide = {"title": "Apple won't sign for this Apple ID", "action": None, "steps": [
            "Apple's developer services aren't available to this Apple ID.", "Use another Apple ID."]}
    elif "2160" in m:
        guide = {"title": "Verify the Apple ID's email", "action": None, "steps": [
            "Verify your email at account.apple.com.", "Then install again."]}
    elif "register th" in m or "8220" in m:
        guide = {"title": "Apple wouldn't register this iPhone", "action": None, "steps": [
            "A team can register 100 devices a year.", "Try again later, or use another Apple ID."]}
    else:
        guide = None
    return Failure(str(e), guide)


def day(unix):
    return time.strftime("%Y-%m-%d", time.gmtime(unix))


def saved_team(home=""):
    """The team saved for the Apple ID in `home`: (id, name, free or None)."""
    lines = [l.strip() for l in state.read_text(os.path.join(home, "team")).splitlines()]
    if not lines or not lines[0]:
        return None
    kind = lines[2] if len(lines) > 2 else ""
    return lines[0], lines[1] if len(lines) > 1 else "", True if kind == "free" else False if kind == "paid" else None


def on_iphone(listed, entries, apps):
    """The sources' apps this iPhone has: {key: (bundle ID, version)}. Those
    siboot installed, and once Sideloaded apps or My apps was read, any other
    app too, however it got there. `listed`: sources.shown's."""
    out = {}
    for app in listed:
        its = [(e.bundle_id, e.version) for e in entries if e.original_id == app["bundle_id"]]
        its = [(a["bundle_id"], a["own_version"]) for a in apps or []
               if sources.is_from(a["bundle_id"], app["bundle_id"]) or any(a["bundle_id"] == b for b, _ in its)] or its
        if its:
            out[app["key"]] = its[0]
    return out


def sources_updates(listed, have, ignored=None):
    """Updates the sources offer for apps on this iPhone (`on_iphone`'s), on
    its iOS. One the user ignored (`ignored`: bundle ID -> version) is
    marked, not dropped: the Updates card leaves it out, the app's row
    keeps its Update tag, and a newer version is offered again."""
    out = []
    for app in listed:
        bundle_id, version = have.get(app["key"], (None, ""))
        newest = next((v for v in app["versions"] if not v["channel"] and not v["why"]), None)
        if bundle_id is None or newest is None:
            continue
        offered = catalog.version_numbers(newest["version"])
        if offered and offered > catalog.version_numbers(version):
            out.append({"bundle_id": bundle_id, "key": app["key"], "name": app["name"], "have": version,
                        "version": newest["version"], "url": newest["url"],
                        "ignored": (ignored or {}).get(app["key"]) == newest["version"]})
    return out


def package_updates(builds, releases, entries):
    """Install-list update prompts (Ann): each package's newest stable
    and nightly, and whether either is newer than the copy on the
    iPhone -- one prompt, whichever channel the new one is on.
    `entries` is siboot's install records -- their versions already
    brought up to date from the iPhone where it was read
    (`sync_recorded_versions`; Ann's combined LiveContainer 460, put
    there by SideStore over siboot's 459 record, showed both channels
    as updates until then) -- plus, once the iPhone's apps were read,
    a recordless entry per app siboot has no record of. `releases`:
    package key -> catalog.package_releases' answer."""
    out = {}
    for b in builds:
        latest = releases.get(b["key"]) or {}
        bundle_id = b.get("bundle_id") or ""
        matches = [e for e in entries if bundle_id and
                   (e.original_id == bundle_id or sources.is_from(e.bundle_id, bundle_id))]
        exact = next((e for e in matches if e.build == b["key"]), None)
        # LiveContainer alone and with SideStore share a bundle ID:
        # once a record says which of them is installed, the prompt is
        # that row's alone, never the other row's as well.
        have = exact or (None if b["key"] in (catalog.LIVECONTAINER, catalog.LIVECONTAINER_ONLY)
                         and any(e.build in (catalog.LIVECONTAINER, catalog.LIVECONTAINER_ONLY)
                                 for e in matches)
                         else matches[0] if matches else None)
        # The record's version is the iPhone's, written back when it
        # was read; its day is cleared then too if the version had
        # changed elsewhere, so a dateless nightly is only judged
        # against a day that copy really arrived.
        version = have.version if have is not None else ""
        installed_at = have.installed_at if have is not None else 0
        update_channels = []
        if have is not None:
            for channel, rel in latest.items():
                if catalog.newer_version(rel.get("version"), version) or \
                        not rel.get("version") and rel.get("date") and installed_at and \
                        rel["date"] > day(installed_at):
                    update_channels.append(channel)
        out[b["key"]] = {"latest": latest, "update": bool(update_channels),
                         "update_channels": update_channels,
                         "installed_version": version}
    return out


def percent_encode(text):
    safe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    return "".join(chr(b) if chr(b) in safe else "%%%02X" % b for b in text.encode())


def livecontainer_certificate_url(data, password):
    """LiveContainer's certificate import (its `livecontainer://certificate`
    link, SideStore's export callback): the .p12 and its password, which it
    keeps for its JIT-less mode."""
    return "livecontainer://certificate?cert=%s&password=%s" % (percent_encode(base64.b64encode(data).decode()),
                                                                percent_encode(password))


class App:
    def __init__(self):
        self.lock = threading.RLock()
        self.busy_lock = threading.Lock()
        self.session_lock = threading.Lock()
        self.apple_lock = threading.Lock()
        self.session = None
        self.apple_pair = None      # (GrandSlam, Account)
        self.answers = {}           # question id -> [Event, answer]
        self.job = 0                # which install or task runs: a cancelled one ends without a word
        self.current = None         # its Cancel (an Event), which its thread also has in `local`
        self.worker = None          # its thread's id: a Cancel ends the download it reads (http.hang_up)
        self.local = threading.local()
        self.hidden_at = 0.0        # when the page last went hidden (wall time): another app came in front
        self.awake = None           # lets go of what keeps a-Shell running for the install or task under way
        self.awake_again = False    # that's to be taken up once the page is in front (`seen`)
        self.on_updated = None      # set by main: siboot starts again into a new build
        self.on_restart = None      # set by main: siboot starts again as it is
        self.headless = False       # `siboot refresh` / `openjit` with no page to answer on (main)
        self.facts = None           # the iPhone's model and iOS (RSD's ProductType, OSVersion), once connected
        self.listed = None          # `listing`'s last answer, and what it was made from
        self.crashes = []           # crash logs read from the iPhone (report.crash)
        self.mobile = mobiledata.Mode(self, Cancelled)
        self._icon_fetching = set()     # user packages whose icon is being read a piece at a time
        # Install package -> newest stable/nightly (Ann's update
        # prompt), kept on disk with when the round last ran: a
        # restart inside the half hour shows the marks it had and
        # asks GitHub nothing again.
        self._package_releases, self._package_releases_at = self._load_package_releases()
        self._package_releases_running = False
        self._package_releases_pending = set()   # single checks queued behind a round
        self._versions_cache = {}       # "key|channel" -> (when, [Release]): the picker, half an hour
        self.pending_notes = []     # notes waiting for the task slot (note)
        self.pending_error_popups = []  # error popups waiting to be read
        self.developer = devportal.Developer(self)
        self.customizer = customize.Editor(self)
        self.location = location.Location(self)
        self.side = sidebyside.SideBySide(self)
        self.i = {
            "device": unpaired_device(),
            "mobile": {"on": False, "connecting": False, "note": False},
            "account": {"email": "", "team": "", "team_name": "", "free": None, "local": False},
            "choice": None, "custom": None, "run": self._run(catalog.SIDEINSTALLER), "task": None, "error_popup": None,
            "anisette_probe": None,
            "question": None, "next_id": 0, "pairing": None, "versions": None, "latest": None, "madeira_stable": None,
            "apps": None, "unused": [], "certs": None, "targets": None, "app_ids": None, "jit_apps": None, "jit_txm": False,
            "lc_apps": None, "portal": None, "quota": None, "update": None, "crashes": None,
            "catalog": sources.cached_catalog(), "sources": sources.sources(), "refreshing": False,
            "notify": {"permission": "not_asked", "next": None},
        }
        record = flow.load_record()
        if record is not None:
            self.i["device"] = device_of(record)
        self._show_accounts()
        self.developer.show_cached()
        try:
            os.remove(install.signed_path())
        except OSError:
            pass
        self.rescue_custom()
        if ashell.is_ashell():
            # On opening, once: apps deleted from the Home Screen are
            # forgotten and the reminders replanned without them (Ann).
            # Off the phone there is no center to ask.
            threading.Thread(target=self.opening_check, daemon=True,
                             name="notify").start()

    @staticmethod
    def _run(build):
        return {"build": "", "name": "", "running": False, "steps": steps_for(build), "status": "",
                "progress": None, "error": "", "guide": None, "done": None}

    # ------------------------------------------------------------ the page

    def this_ios(self):
        """(this iPhone's iOS, whether only its first number is sure): whole
        once siboot has connected to it, else as the kernel tells it."""
        with self.lock:
            ios = self.i["device"]["ios"]
        return (ios, False) if ios else (ashell.ios_text(), True)

    def listing(self):
        """(the sources' apps as the page lists them, a number for them): made
        again once they were fetched again or this iPhone's iOS is known."""
        with self.lock:
            apps, ios = self.i["catalog"], self.this_ios()
            if self.listed is None or self.listed[0] is not apps or self.listed[1] != ios:
                self.listed = apps, ios, sources.shown(apps, *ios), self.listed[3] + 1 if self.listed else 1
            return self.listed[2], self.listed[3]

    # ------------------------------------------------- refresh reminders

    def forget_gone(self, on_device, only=None):
        """Records of apps no longer on the iPhone, forgotten: deleted
        from the Home Screen or by another tool, they would otherwise
        stay in My apps and in the reminders' names and count. An empty
        `on_device` proves nothing and forgets nothing. `only` limits
        the forgetting to those bundle ids (a refresh of one app).
        Returns the forgotten bundle ids."""
        if not on_device:
            return []
        gone = [e.bundle_id for e in install.installed()
                if e.bundle_id not in on_device
                and (only is None or e.bundle_id in only)]
        if gone:
            log("apps: gone from the iPhone, so forgotten: %s" % ", ".join(gone))
            install.save([e for e in install.installed()
                          if e.bundle_id not in gone])
            for bundle_id in gone:
                customize.of_installed(bundle_id).forget()
                customize.forget_installed_icon(bundle_id)
            with self.lock:
                self.i["apps"] = None
        return gone

    def sync_recorded_versions(self, phone, only=None):
        """Write the versions read off the iPhone back to siboot's
        install records (`phone`: [(bundle ID, version)]). An app
        updated elsewhere (Ann's combined LiveContainer 460, put
        there by SideStore over the 459 siboot recorded) otherwise
        keeps prompting as an update on every opening until My apps
        happens to be read. The same identifier matches first; the
        same app signed for another team matches by its original
        identifier, where that names one record alone and the
        recorded copy itself isn't also on the iPhone. A version
        changed on the Customize page (`shown_version`) is what the
        iPhone says, not the app's own, and is left alone; any other
        version there replaces the record's, and the day siboot
        installed its copy no longer says when this one arrived, so
        it is cleared rather than judged against a dateless nightly.
        `only` limits the records touched (those recorded at
        opening). Returns whether anything changed."""
        entries = install.installed()
        on_phone = {bundle_id for bundle_id, _ in phone}
        changed = False
        for bundle_id, version in phone:
            if not bundle_id or not version:
                continue
            allowed = [e for e in entries if only is None or e.bundle_id in only]
            matches = [e for e in allowed if e.bundle_id == bundle_id] or \
                [e for e in allowed if e.original_id and e.bundle_id not in on_phone
                 and sources.is_from(bundle_id, e.original_id)]
            if len(matches) != 1:
                continue
            record = matches[0]
            if version == record.shown_version:
                continue
            if record.version != version:
                record.version, record.installed_at = version, 0
                changed = True
            if record.shown_version:
                record.shown_version = ""
                changed = True
        if changed:
            install.save(entries)
            log("apps: recorded versions brought up to date from the iPhone")
        return changed

    def opening_check(self):
        """Once on opening (Ann): are the recorded apps still on the
        iPhone? One deleted from the Home Screen is forgotten and the
        reminders replanned without its name. Quiet throughout -- no
        popup asks for a hotspot or Loopback for this; where the
        iPhone can't be reached as things are, the records stand and
        the reminders are replanned from them alone, as before."""
        try:
            recorded = {e.bundle_id for e in install.installed()}
            # Only where a tunnel can open as things are: dialling
            # otherwise can search a minute for an endpoint that isn't
            # there, holding the session lock against the user's task.
            if recorded and not self.busy() and (self.session is not None
                    or self.direct_ready() or self.backup_on()):
                self.local.quiet = True
                action = self.mobile.begin("Checking apps", quiet=True)
                try:
                    session = self.device_for_tool()
                    phone = [(_text(a, "CFBundleIdentifier"),
                              _text(a, "CFBundleShortVersionString"))
                             for a in services.installed_apps(session)]
                    # Only what was recorded at opening: an app being
                    # installed meanwhile isn't in the list just read.
                    self.forget_gone([bundle_id for bundle_id, _ in phone],
                                     only=recorded)
                    # And the version actually there, written back:
                    # updated elsewhere since siboot recorded it, the
                    # Install list would prompt for it forever.
                    self.sync_recorded_versions(phone, only=recorded)
                finally:
                    self.mobile.finish(action)
        except Exception as e:
            log("apps: the opening check couldn't read the iPhone (%s)" % e)
        self.notify_reschedule()

    def notify_reschedule(self, first_enable=False, ask=False):
        """Settings › Refresh reminders: the queued notifications are
        made to match the local records (installed.json's expiries, no
        refresh needed) and the picked lead times. Called on opening,
        after an install, refresh, delete or reload, and when the
        account, certificate, picks or language change. Never raises:
        a reminder failing must not fail the thing that triggered it."""
        try:
            settings = state.settings()
            permission = notify.request() if ask else notify.permission()
            if not settings["notify_expiry"] or permission != "allowed":
                if permission == "denied" and settings["notify_expiry"]:
                    state.save_settings({"notify_expiry": False})
                if ashell.is_ashell():
                    notify.sync([])
                with self.lock:
                    self.i["notify"] = {"permission": permission, "next": None}
                return permission
            items = notify.plan([(e.expires, e.name) for e in install.installed()],
                                settings["notify_leads"],
                                first_enable=first_enable, keep=notify.scheduled())
            queued = notify.sync(items) if ashell.is_ashell() else items
            nxt = next((i for i in queued if i["at"] > time.time()), None)
            with self.lock:
                self.i["notify"] = {"permission": permission,
                                    "next": ({"at": nxt["at"], "count": nxt["count"]}
                                             if nxt else None)}
            return permission
        except Exception as e:
            log("notify: replanning failed (%s)" % e)
            return "unavailable"

    def notify_set(self, on):
        """The expiry-reminder switch. Going on asks for permission the
        first time; refused, the switch goes back off and the page says
        the system has it off. Returns (ok, message)."""
        was = state.settings()["notify_expiry"]
        state.save_settings({"notify_expiry": bool(on)})
        permission = self.notify_reschedule(first_enable=bool(on) and not was,
                                            ask=bool(on))
        if on and permission == "denied":
            return False, ("Notifications are off for %s. Turn them on in Settings."
                           % ashell.app_name())
        if on and permission != "allowed":
            state.save_settings({"notify_expiry": False})
            return False, "Native notifications need a-Shell."
        return True, ""

    # The update check's memory (package-releases.json): the newest
    # stable/nightly per package and when the whole round last ran.
    def _load_package_releases(self):
        try:
            with open(state.path("package-releases.json"), "rb") as f:
                saved = json.load(f)
        except (OSError, ValueError):
            return {}, 0.0
        releases, at = {}, 0.0
        if isinstance(saved, dict):
            if isinstance(saved.get("at"), (int, float)) \
                    and saved["at"] <= time.time() + 1800:
                at = float(saved["at"])
            found = saved.get("releases")
            if isinstance(found, dict):
                for key, channels in found.items():
                    if not isinstance(key, str) or not isinstance(channels, dict):
                        continue
                    kept = {c: {"version": str(v.get("version") or ""),
                                "date": str(v.get("date") or "")}
                            for c, v in channels.items()
                            if c in (catalog.STABLE, catalog.NIGHTLY)
                            and isinstance(v, dict)}
                    if kept:
                        releases[key] = kept
        return releases, at

    def _save_package_releases(self):
        try:
            state.write_private(state.path("package-releases.json"), json.dumps(
                {"at": getattr(self, "_package_releases_at", 0.0),
                 "releases": getattr(self, "_package_releases", {})}))
        except OSError:
            pass

    def _refresh_package_releases(self, shown, force=False, only=()):
        """The Install list's newest stable/nightly per repository
        package, read in the background at most every half hour
        (Ann's update prompt), the result kept on disk so a restart
        inside the half hour asks nothing. `only` reads just those
        packages -- one added, pointed elsewhere, or dragged back
        above the divider -- and doesn't move the round's clock.
        A repository that doesn't answer keeps what was read before;
        GitHub's limit stops the round whole until it lifts, forced
        or not. Direct links have nothing to read."""
        if not ashell.is_ashell():
            return
        if getattr(self, "_package_releases_running", False):
            if only:            # not lost behind the round: read after it
                if not hasattr(self, "_package_releases_pending"):
                    self._package_releases_pending = set()
                self._package_releases_pending.update(only)
            return
        if not only and not force and time.time() - self._package_releases_at < 1800:
            return
        keys = [b["key"] for b in shown if b["key"] != catalog.CUSTOM and
                (b.get("repo") or b["key"] == catalog.ALTSTORE)
                and (not only or b["key"] in only)]
        if not keys:
            return
        self._package_releases_running = True
        ios = self.i["device"]["ios"] or "27.0"

        def load():
            found, limited_until = {}, 0.0
            try:
                # LiveContainer alone and combined are one repository
                # and one pair of versions; read it once. One at a
                # time, so the limit stops the round where it stands
                # instead of every package walking into it at once;
                # one repository behind two packages is one asking
                # anyway (catalog.api's ETag cache).
                read_keys = [k for k in keys if k != catalog.LIVECONTAINER_ONLY
                             or catalog.LIVECONTAINER not in keys]
                for key in read_keys:
                    try:
                        rel = catalog.package_releases(key, ios)
                    except catalog.RateLimited as e:
                        limited_until = e.reset_at
                        log("packages: GitHub's API limit is used up; "
                            "the update check stops until it lifts")
                        break
                    except Exception as e:
                        log("packages: no update check for %s (%s)" % (catalog.name_of(key), e))
                        continue
                    # A nightly whose release names no version
                    # (LiveContainer's doesn't): read the one its IPA
                    # says, a piece at a time as the version list
                    # does, so the prompt compares versions instead of
                    # falling back to dates -- a copy put there by
                    # another tool after the nightly's day is not an
                    # update (Ann's 460). Not reading it keeps the
                    # date fallback, never an error.
                    nightly = rel.get(catalog.NIGHTLY) or {}
                    if not nightly.get("version") and nightly.get("url"):
                        try:
                            with http.RangeFile(nightly["url"], catalog.client(20)) as remote:
                                nightly["version"] = customize.ipa_icon_and_version(remote)[1]
                        except Exception as e:
                            log("packages: no nightly version read for %s (%s)"
                                % (catalog.name_of(key), e))
                    for channel in rel.values():
                        channel.pop("url", None)
                    found[key] = rel
                if catalog.LIVECONTAINER in found and catalog.LIVECONTAINER_ONLY in keys:
                    found[catalog.LIVECONTAINER_ONLY] = found[catalog.LIVECONTAINER]
            finally:
                # A newer release drops the kept old package (Ann),
                # never under a running install or task.
                if found and not self.working():
                    for key, rel in found.items():
                        catalog.drop_stale_kept(key, rel)
                with self.lock:
                    self._package_releases.update(found)
                    if not only:
                        # Limited: the next round is due when the
                        # limit lifts, not half an hour after that.
                        self._package_releases_at = \
                            limited_until - 1800 if limited_until else time.time()
                    self._save_package_releases()
                    self._package_releases_running = False
                    pending = getattr(self, "_package_releases_pending", set())
                    self._package_releases_pending = set()
                if pending:
                    self._refresh_package_releases(catalog.packages(), only=pending)

        threading.Thread(target=load, daemon=True, name="package-updates").start()

    def snapshot(self):
        entries = install.installed()
        downloads = [{"file": os.path.basename(p), "name": k.get("name") or catalog.name_of(k["build"]),
                      "build": k.get("build"), "channel": k.get("channel"), "origin": k.get("origin") or "",
                      "version": k.get("version"), "size": k.get("size")} for p, k in catalog.all_kept()]
        if self.awake is not None and not state.settings()["keepalive"]:
            self._let_sleep()           # the Background keep-alive switch going off stops a hold at once
        with self.lock:
            i = self.i
            shown = catalog.packages(i["madeira_stable"] is True)
            choice = i["choice"]
            if choice is None or choice["build"] not in [b["key"] for b in shown]:
                first = shown[0]
                choice = {"build": first["key"], "channel": first["channels"][0], "version": None}
            self._refresh_package_releases(shown)
            # Apps read from the iPhone count too, not only siboot's own
            # install records: an update prompt is about what's on it.
            # Records come first and already carry the iPhone's version
            # (written back when it was read); these recordless entries
            # are for apps siboot never installed.
            on_phone = entries + [install.Installed(
                bundle_id=a.get("bundle_id") or "", original_id=a.get("original_id") or "",
                name=a.get("name") or "", version=a.get("own_version") or "")
                for a in (i["apps"] or []) if a.get("own_version")]
            updates = package_updates(shown, self._package_releases, on_phone)
            builds = [dict(b, icon=catalog.package_icon(b["key"]), **updates.get(b["key"], {}))
                      for b in shown]
            # Below the management list's divider (Ann): hidden from
            # the picker, no update mark, dragged back above it to
            # show again -- no restore button.
            hidden_builds = [dict(b, icon=catalog.package_icon(b["key"]))
                             for b in catalog.managed_packages(i["madeira_stable"] is True)
                             if b["hidden"]]
            versions = None
            if i["versions"] is not None:
                key, listed = i["versions"]
                versions = {"key": key, "list": [r.json() for r in listed]} if isinstance(listed, list) else \
                    {"key": key, "error": listed}
            # The current channel's newest version, for the Version choice
            # card's right side while it's folded (Ann, option C): read on
            # its own, so folding doesn't wait on the whole version list.
            latest = {"key": i["latest"][0], "version": i["latest"][1]} if i["latest"] is not None else None
            apps, apps_at = self.listing()
            have = on_iphone(apps, entries, i["apps"])
            # Each source app says its repository and which install-list
            # entry it already is, for Add to Install (Ann). The
            # repository is read from all its versions, not only the
            # newest ones the page lists.
            full = {a["key"]: a for a in i["catalog"]}
            catalog_out = []
            for a in apps:
                repo = next((r for v in (full.get(a["key"]) or a)["versions"]
                             if (r := catalog.repo_from_url(v.get("url") or ""))), "")
                entry = next((b for b in builds
                              if (a.get("bundle_id") and b.get("bundle_id") == a["bundle_id"])
                              or (repo and (b.get("repo") or "").lower() == repo.lower())), None)
                catalog_out.append(dict(a, repo=repo,
                                        install_key=entry["key"] if entry else ""))
            # The customize button shows only while the very package the
            # current choice would install from is kept here: that build,
            # that channel (and picked version), whole and really an IPA.
            # A kept copy of another channel or version doesn't count.
            customizable = []
            if choice["build"] != catalog.CUSTOM:
                picked = choice["version"].version if choice["version"] else None
                path = catalog.kept_path(choice["build"], choice["channel"], picked)
                k = catalog.kept(path)
                if k and k.get("build") == choice["build"] and k.get("channel") == choice["channel"] \
                        and catalog.is_zip(path):
                    customizable.append(choice["build"])
            if i["custom"] and os.path.isfile(i["custom"]["path"]):
                customizable.append(catalog.CUSTOM)
            return {
                "version": VERSION, "channel": BRANCH, "beta_push": BETA_PUSH, "app_name": ashell.app_name(), "boot": boot_id(), "device": dict(i["device"]),
                "account": dict(i["account"]), "accounts": i["accounts"],
                "choice": dict(choice, version=choice["version"].json() if choice["version"] else None),
                "builds": builds, "hidden_builds": hidden_builds,
                "custom": i["custom"], "customized": self.customizer.changed(),
                "customizable": customizable, "run": i["run"],
                "task": i["task"], "error_popup": i["error_popup"],
                "question": i["question"], "pairing": i["pairing"], "versions": versions, "latest": latest, "apps": i["apps"],
                "unused": i["unused"],
                "certs": i["certs"], "targets": i["targets"], "app_ids": i["app_ids"], "portal": i["portal"],
                "quota": i["quota"],
                "jit_apps": i["jit_apps"],
                "jit_txm": i["jit_txm"], "lc_apps": i["lc_apps"], "settings": state.settings(),
                "jit_on": [{"bundle_id": a.bundle_id, "name": a.name, "prepared": a.prepared} for a in jit.sessions()],
                "sources": i["sources"], "suggested": sources.suggested(i["sources"]), "catalog": catalog_out,
                "catalog_at": apps_at, "refreshing": i["refreshing"], "updates": sources_updates(apps, have, state.settings()["ignored_updates"]),
                "on_iphone": {k: version for k, (_, version) in have.items()},
                "installed": [e.json() for e in entries], "downloads": downloads,
                "signing": owncert.listed(i["device"]["udid"]),
                "anisette": anisette.chosen() or "", "anisette_servers": anisette.SERVERS,
                "anisette_probe": ({"checking": i["anisette_probe"]["checking"],
                                    "results": dict(i["anisette_probe"]["results"])}
                                   if i["anisette_probe"] else None),
                "anisette_fields": {k: [h, anisette.OWN.get(k, "")] for k, h in anisette.CLIENT_FIELDS.items()},
                "mobile": dict(i["mobile"]), "loopback": loopback.info(), "update": i["update"],
                "notify": dict(i["notify"]), "auto_start": autostart.status(),
                "self_pair": flow.can_self_pair(), "this_ios": ashell.ios_text(), "to_27": ashell.updates_to_27(),
                "crashes": i["crashes"], "location": self.location.shown(), "side": self.side.shown(),
            }

    # ------------------------------------------------------------ popups

    def ask(self, kind, title, message="", options=(), steps=(), notes=(), button="", email="", **extra):
        """Shows a popup and waits for its answer (None: closed or cancelled,
        and in a page's own load, which asks for nothing). `extra`: more for
        the page to draw it with."""
        if getattr(self.local, "quiet", False):
            log("page: not asked in its own load: %s" % title)
            return None
        event = threading.Event()
        with self.lock:
            if self.stopped():
                return None
            self.i["next_id"] += 1
            qid = self.i["next_id"]
            self.answers[qid] = [event, None]
            self.i["question"] = dict({"id": qid, "kind": kind, "title": title, "message": message,
                                       "options": list(options), "steps": list(steps), "notes": list(notes),
                                       "button": button, "email": email}, **extra)
        event.wait()
        with self.lock:
            answer = self.answers.pop(qid, [None, None])[1]
            if self.i["question"] and self.i["question"]["id"] == qid:
                self.i["question"] = None
        return answer

    def hold(self, fields, poll, cancelled, every=0.4):
        """Shows a popup `fields` (a question of kind "mobile" unless they
        say) until `poll()` says True: it closes by itself, as the user does
        what it says. A string `poll()` says is what it still waits for,
        shown under it; a dict, fields that change. AGAIN when its Try again
        was tapped. Its Cancel (or the run's or the task's) raises
        Cancelled(`cancelled`). Meanwhile an install's step under way shows
        as waiting for the user."""
        event = threading.Event()
        with self.lock:
            if self.stopped():
                raise Cancelled(cancelled)
            self.i["next_id"] += 1
            qid = self.i["next_id"]
            self.answers[qid] = [event, None]
            self.i["question"] = dict({"id": qid, "kind": "mobile", "title": "", "message": "", "options": [],
                                       "steps": [], "notes": [], "button": "", "email": "", "waiting": None},
                                      **fields)
        self._step_waits(True)
        try:
            while True:
                now = poll()
                if now is True:
                    return True
                with self.lock:
                    q = self.i["question"]
                    if q and q["id"] == qid:
                        q.update(now if isinstance(now, dict) else {"waiting": now})
                if event.wait(every) or self.stopped():
                    with self.lock:
                        said = self.answers.get(qid, [None, None])[1]
                    if said == AGAIN and not self.stopped():
                        return AGAIN
                    raise Cancelled(cancelled)
        finally:
            with self.lock:
                self.answers.pop(qid, None)
                if self.i["question"] and self.i["question"]["id"] == qid:
                    self.i["question"] = None
            self._step_waits(False)

    def _step_waits(self, waits):
        """The install's step under way, shown as waiting for the user while a
        popup asks for something, and under way again after it."""
        was, now = (ACTIVE, WAITING) if waits else (WAITING, ACTIVE)
        with self.lock:
            if self.i["run"]["running"]:
                for s in self.i["run"]["steps"]:
                    if s["state"] == was:
                        s["state"] = now

    def answer(self, qid, value):
        with self.lock:
            slot = self.answers.get(qid)
            if slot is None:
                return False
            slot[1] = value
            slot[0].set()
            return True

    def _close_questions(self):
        """Every waiting popup answered with None (a cancel)."""
        with self.lock:
            for slot in self.answers.values():
                slot[1] = None
                slot[0].set()
            self.i["question"] = None

    def choose(self, title, message, options):
        v = self.ask("choice", title, message, options)
        return v if isinstance(v, str) else None

    def confirm(self, title, message, button):
        return self.ask("confirm", title, message, button=button) is True

    def guide(self, title, steps, notes, button):
        return self.ask("guide", title, steps=steps, notes=notes, button=button) is True

    def reusable(self, sh, session):
        """The App IDs holding a place whose app isn't installed, for
        either App ID popup. What's installed is read from the iPhone
        itself; when it can't be read, siboot's records stand in, as
        on the App IDs page. No candidate, no read: the popup that
        asks about a place left then stands as it always has."""
        at = install.now()
        if not any(a.identifier and "*" not in a.identifier
                   and not (a.expires and a.expires <= at) for a in sh.app_ids):
            return []
        try:
            on = [_text(a, "CFBundleIdentifier") for a in services.installed_apps(session)]
        except Exception as e:
            log("install: 没能读手机应用名单判断可复用 App ID（%s），按安装记录判断" % e)
            on = [e.bundle_id for e in install.installed()]
        return install.reusable_app_ids(sh.app_ids, [i for i in on if i], at)

    @staticmethod
    def _reuse_list(free):
        return [{"name": a.name, "identifier": a.identifier, "expires": a.expires} for a in free]

    def reuse_pick(self, sh, session, frees):
        """Ann: the week's ten App IDs are used, so the popup lists the
        ones holding a place whose app isn't installed, each with a
        Reuse install button; the pick is that App ID's identifier, or
        None when the popup is closed."""
        free = self.reusable(sh, session)
        pick = self.ask("app_id", "Out of App IDs", reuse=self._reuse_list(free), full=True,
                        frees=day(frees) if frees else "")
        return pick if pick in [a.identifier for a in free] else None

    def app_id_pick(self, sh, session, name, new, left, nxt):
        """Ann: a place is left, and the question says so -- Install
        takes a new one, as it always has; where an App ID holds a
        place but its app isn't installed, the same popup folds those
        away under a row that opens the list, and a Reuse install
        there takes no new place. True: a new place; an identifier:
        reuse that one; None: cancelled. Nothing to reuse, the
        question stands exactly as it was."""
        when = " Another frees up on %s." % day(nxt) if nxt else ""
        message = "%s uses %d of your %d App IDs left this week.%s" % (name, new, left, when)
        free = self.reusable(sh, session)
        if not free:
            return True if self.confirm("Use an App ID?", message, "Install") else None
        pick = self.ask("app_id", "Use an App ID?", message, button="Install",
                        reuse=self._reuse_list(free), full=False)
        return pick if pick is True or pick in [a.identifier for a in free] else None

    # ------------------------------------------------------------ tasks

    def busy(self):
        if self.busy_lock.acquire(blocking=False):
            self.busy_lock.release()
            return False
        return True

    def working(self):
        """Whether an install or a task is under way. A cancelled one isn't,
        though its thread may still wait for an answer; what that brings is
        dropped (`_keep`)."""
        with self.lock:
            t = self.i["task"]
            return self.i["run"]["running"] or bool(t and t["running"])

    def note(self, tool, title, error="", result=""):
        """What a tool has to say with no task to show it in (SideStore's
        answer while siboot was busy, a route's end). Never over a
        running task or an error popup nobody has acknowledged yet
        (Ann: errors are popups, and a popup stays until it is read):
        it waits its turn instead of being dropped."""
        log("%s: %s" % (tool, error or result))
        said = {"tool": tool, "title": title, "status": "", "progress": None, "running": False,
                "error": error, "result": result, "file": None,
                "note": True}
        with self.lock:
            t = self.i["task"]
            if (t and (t["running"] or t.get("note"))) or self.i["error_popup"]:
                self.pending_notes.append(said)
            else:
                self.i["task"] = said

    def _stash_note(self):
        """An unread note back to the front of its queue, before a new
        task or install takes the slot: it is said after, not dropped.
        Caller holds the lock."""
        t = self.i["task"]
        if t and t.get("note"):
            self.pending_notes.insert(0, t)
            self.i["task"] = None

    def _promote_note(self):
        """The next waiting note into the task slot, once it's free.
        Caller holds the lock."""
        if self.i["task"] is None and not self.i["error_popup"] and self.pending_notes:
            self.i["task"] = self.pending_notes.pop(0)

    def stopped(self):
        """Whether the install or task of this thread was cancelled."""
        cancel = getattr(self.local, "cancel", None)
        return cancel is not None and cancel.is_set()

    def check_cancel(self):
        if self.stopped():
            raise Cancelled("Cancelled.")

    def _keep(self, **read):
        """Shows what a task read, unless it was cancelled: its Apple ID may
        be signed out by now, or the pairing forgotten."""
        with self.lock:
            self.check_cancel()
            self.i.update(read)

    def show(self, text):
        """The run's or task's status line, whatever happened to it."""
        with self.lock:
            if self.i["run"]["running"]:
                self.i["run"].update(status=text, progress=None)
            elif self.i["task"] is not None:
                self.i["task"].update(status=text, progress=None)

    def status(self, text):
        """The status line; a cancelled run's or task's thread stops here."""
        self.check_cancel()
        self.show(text)

    def progress(self, text, pct=None):
        """The status line, with how far it is in percent (None: not known)."""
        self.check_cancel()
        pct = None if pct is None else min(int(pct), 100)
        with self.lock:
            if self.i["run"]["running"]:
                self.i["run"].update(status=text, progress=pct)
            elif self.i["task"] is not None:
                self.i["task"].update(status=text, progress=pct)

    def downloading(self, what=""):
        """How far a download is (catalog.fetch), on the status line."""
        return lambda done, total: self.progress("Downloading %s%s" % (what, catalog.amount(done, total)),
                                                 done * 100 // total if total > 0 else None)

    def _start(self):
        """Takes the busy lock for a new install or task: (its number, its
        Cancel), or None while another runs."""
        if not self.busy_lock.acquire(blocking=False):
            return None
        self.developer.cancel_quota()   # what the user started goes first
        with self.lock:
            self.job += 1
            self.current, self.worker = threading.Event(), None
            return self.job, self.current

    def _stay_awake(self):
        """Has silent audio (awake.py) keep a-Shell running for the install or
        task under way, so it goes on when the user leaves a-Shell or locks
        the iPhone, as SideInstaller's does. From the tap on: iOS lets an app
        in front start its audio. Not for a command run without the page: a
        Shortcut's has its own time from iOS."""
        with self.lock:
            self.awake_again = False
            if self.awake is None and not self.headless and ashell.is_ashell() and state.settings()["keepalive"]:
                self.awake = awake.hold()

    def _let_sleep(self, again=False):
        """The end of `_stay_awake`: at the end, and (`again`) from pairing on
        until the page is back in front. The page's Picture in Picture keeps
        a-Shell running then, and nothing else is to take its audio."""
        with self.lock:
            release, self.awake, self.awake_again = self.awake, None, again
        if release is not None:
            release()

    def seen(self):
        """The page is in front."""
        with self.lock:
            if self.awake_again and self.i["pairing"] is None:
                self._stay_awake()

    def _stop(self):
        """Tells the install or task under way to stop, and ends the download
        it's reading."""
        if self.current is not None:
            self.current.set()
            http.hang_up(self.worker)

    def spawn_task(self, tool, title, job, quiet=False, alone=False):
        """Runs `job(app)` as the one tool task; its message or error ends it.
        False when siboot V is busy. `quiet`: the page's own load as a tool's
        page opens. Nobody asked for it, so it asks for nothing (a password,
        Mobile Data Mode), and when it fails only the log says so: the page
        keeps its button to load the list (SideInstaller 2.7.0). `alone`: a
        Shortcut's, with no one at the page: it asks for no connection."""
        started_job = self._start()
        if started_job is None:
            return False
        number, cancel = started_job
        # SideStore's certificate comes while the page's Picture in Picture keeps a-Shell running.
        if not quiet and tool != "certs":
            self._stay_awake()
        with self.lock:
            self._stash_note()
            self.i["task"] = {"tool": tool, "title": title, "status": "", "progress": None, "running": True,
                              "error": "", "result": "", "file": None}

        def run():
            started = time.time()
            self.local.cancel, self.worker = cancel, threading.get_ident()
            self.local.quiet = quiet
            self.local.tool, self.local.title = tool, title
            self.local.signin_error = None
            mobile = self.mobile.begin(title, quiet, alone=alone)
            try:
                log("task: %s" % title)
                result, error, error_title, silent = self._call(job)
                self.mobile.finish(mobile)
                hold = held.last()
                if error and hold and hold.at > started:
                    error = "%s iOS stopped %s for %d s meanwhile. %s" % (error, ashell.app_name(), hold.secs, held.WHY)
                with self.lock:
                    if self.job != number or cancel.is_set():
                        log("task: ended after its cancel: %s" % title)
                        return
                    if error and (quiet or silent):
                        log("task: not run on mobile data: %s" % title if mobile.skipped else
                            "task: %s: %s" % ("cancelled" if silent else
                                              "failed, and nobody asked for it", error))
                        self.i["task"] = None
                        self._promote_note()
                        return
                    t = self.i["task"] or {}
                    t.update(running=False, progress=None)
                    if error is None:
                        if isinstance(result, dict) and result.get("file"):
                            # An exported file (certificate, profile) goes
                            # to the page alone: the log keeps its name,
                            # never its contents, which a problem report
                            # would otherwise carry out whole.
                            t["file"] = result["file"]
                            result = result.get("result") or result["file"].get("name") or ""
                        log("task: done: %s" % (result or ""))
                        t["result"] = result if isinstance(result, str) else ""
                    else:
                        log("task: failed: %s" % error)
                        if error_title:
                            # A sign-in's error, and every account,
                            # portal, certificate, entitlement and
                            # app-refresh error, is a popup, not a box
                            # in a card (Ann). It has its own slot,
                            # queued behind one still unread: a new
                            # task, a note or leaving the page never
                            # overwrites it, and reading it clears
                            # nothing else. Progress is said where it
                            # was started, never a popup.
                            popup = {"title": error_title, "error": error}
                            if self.i["error_popup"]:
                                self.pending_error_popups.append(popup)
                            else:
                                self.i["error_popup"] = popup
                            self.i["task"] = None
                            return
                        t["error"] = error
                    self.i["task"] = t
            finally:
                self._let_sleep()
                self.busy_lock.release()

        threading.Thread(target=run, daemon=True, name="task").start()
        return True

    def _call(self, job):
        """(result, None, "", False), or (None, error in words, the error
        popup's title or "", whether the end is silent). A sign-in's own
        error and every account, portal, certificate, entitlement and
        app-refresh error belong in a popup (Ann), under "Sign-in
        failed" or the task's own title; cancelling one of those is
        silent, no popup and no box left behind."""
        try:
            try:
                return job(self), None, "", False
            except gsa.LocalFailed as e:
                if getattr(self.local, "tool", "") != "apps":
                    raise
                if not self._server_after_local(e):
                    raise Cancelled("Refresh cancelled.") from e
                return job(self), None, "", False
        except Cancelled as e:
            return None, words(e), "", getattr(self.local, "tool", "") in ("account", "portal", "certs", "entitlements", "apps")
        except Exception as e:
            if isinstance(e, Failure) and e.title:
                return None, words(e), e.title, False
            if getattr(self.local, "signin_error", None) is e:
                return None, words(e), "Sign-in failed", False
            if getattr(self.local, "tool", "") in ("account", "portal", "certs", "entitlements", "apps"):
                return None, words(e), getattr(self.local, "title", ""), False
            return None, words(e), "", False

    def cancel_task(self):
        """Stops the tool task that runs (a pairing waiting for Settings, JIT
        serving an app, a download), as Cancel stops an install."""
        with self.lock:
            t = self.i["task"]
            if t and t["running"]:
                log("task: cancelled: %s" % t["title"])
                if t["tool"] in ("account", "portal", "certs", "entitlements", "apps"):
                    self.i["task"] = None   # cancelling these is silent (Ann)
                    self._promote_note()
                else:
                    t.update(running=False, progress=None, error="Cancelled.")
                self._stop()
                if t["tool"] == "side":
                    self.side.again()
            if not self.i["run"]["running"]:
                self.i["pairing"] = None
        if not self.i["run"]["running"]:
            self._close_questions()

    def dismiss(self, what=None):
        """`what`: "task" (a task box read; the default), "error" (an
        error popup read) or "run" (the install's finished card).
        Reading one never clears another unread."""
        with self.lock:
            if what == "error":
                self.i["error_popup"] = self.pending_error_popups.pop(0) if self.pending_error_popups else None
                self._promote_note()
                return
            if what == "run":
                if not self.i["run"]["running"]:
                    self.i["run"]["done"] = self.i["run"]["error"] = None
                return
            if self.i["task"] and not self.i["task"]["running"]:
                self.i["task"] = None
                self._promote_note()

    # ------------------------------------------------------------ the device

    def set_device_ip(self, typed):
        """Settings' Device IP, for a LocalDevVPN whose addresses were
        changed; empty, or the default, for `session.LOOPBACK`."""
        ip = state.ipv4(typed)
        if typed.strip() and not ip:
            raise Failure("That isn't an IP address. Loopback's is %s." % session_mod.LOOPBACK)
        if ip and netinfo.is_own(ip):
            raise Failure(session_mod.OWN_ADDRESS % ip)
        state.save_settings({"device_ip": "" if ip == session_mod.LOOPBACK else ip})
        with self.lock:
            self.i["device"].update(vpn=None, via=None)

    def check_network(self, backup=False):
        """The header's dot: how this iPhone is reached (`reach_of`), looked at
        in the background, unless an install or a task is using it. While
        it's reached with no VPN the loopback isn't asked about, unless
        `backup` (its own steps are open): each miss takes a second or more
        and is logged."""
        if self.busy():
            return
        with self.lock:
            if getattr(self, "_looking", False):
                return      # one look at a time: the page asks every 3 s
            self._looking = True

        def look():
            try:
                if backup or not self.direct_ready():
                    self.note_route(session_mod.route())
            finally:
                with self.lock:
                    self._looking = False

        threading.Thread(target=look, daemon=True, name="route").start()

    def watch_network(self, backup=False):
        """Ann: pages that show the connection state ask this every second
        or two; pages without one don't ask at all. Only the interface
        list is read (netinfo.watch_key: no packets, no dialling) and the
        full check runs when it changes -- the hotspot bridge sleeping
        away flips the state in a second or two instead of at the
        30-second check, which stays as the backstop for what the list
        can't see (a tunnel that's there but doesn't answer). The first
        look, and one after a gap away from those pages, only sets the
        baseline: entering the page already checked in full."""
        if self.busy():
            return
        key = netinfo.watch_key()
        if key is None:
            return
        now = time.monotonic()
        with self.lock:
            was, at = getattr(self, "_watch_key", None), getattr(self, "_watch_at", 0)
            self._watch_key, self._watch_at = key, now
        if was is not None and key != was and now - at <= 10:
            self.check_network(backup=backup)

    def refresh_device(self, record=None):
        """The page's device again from `record` (the saved one by default),
        keeping what the network last said."""
        record = flow.load_record() if record is None else record
        with self.lock:
            was = self.i["device"]
            self.i["device"] = device_of(record, was)
        return record

    def verify_records(self, record):
        """Really connects with each record that can be reached now and keeps
        the verdicts (pairing/verify.py): Lockdown over Wi-Fi/hotspot,
        RemotePairing through Loopback when it's on. Returns the verdicts.
        A network that doesn't answer proves nothing and leaves a record
        still to verify, never another iPhone's."""
        verdicts = verify.states(record)
        if record is None:
            return verdicts
        if record.lockdown is not None and session_mod.direct_endpoints():
            state, udid = session_mod.verify_lockdown(record)
            if state != verify.PENDING or verdicts[verify.LOCKDOWN] == verify.PENDING:
                verify.mark(record, verify.LOCKDOWN, state, udid)
                verdicts[verify.LOCKDOWN] = state
            if state == verify.VERIFIED:
                session_mod.direct_ended(True)
        if record.host is not None and record.imported:
            state, udid = session_mod.verify_remote(record)
            if state != verify.PENDING or verdicts[verify.REMOTE] == verify.PENDING:
                verify.mark(record, verify.REMOTE, state, udid)
                verdicts[verify.REMOTE] = state
        self.refresh_device(record)
        return verdicts

    def check_connection(self):
        """设置页「检查设备连接」手动检查：免回环真连验本机（StartSession）、
        回环开着时远程记录 pair-verify，状态更新后页面刷回对应行，不报一句。
        Ann: 显示开发者模式入口并进来——没确认已开启时，连接验通顺带查
        开发者模式，没开启就把入口显示出来；已开启记住，后面点不再查。"""
        record = flow.load_record()
        with self.lock:
            backup = self.i["device"]["backup"]
        if backup:
            self.note_route(session_mod.route())
            with self.lock:
                on, via = self.i["device"]["vpn"], self.i["device"]["via"]
            loopback = "on" if on else "off"
        else:
            on, loopback, via = False, "unsupported", None
        verdicts = self.verify_records(record) if record is not None else verify.states(None)
        if record is None or record.lockdown is None:
            direct = "unsupported"
        elif verdicts[verify.LOCKDOWN] == verify.VERIFIED:
            direct = "ready" if session_mod.direct_endpoints() else "network"
        elif verdicts[verify.LOCKDOWN] == verify.REFUSED:
            direct = "refused"
        else:
            direct = "pending" if session_mod.direct_endpoints() else "network"
        self.note_reach(bool(on))
        with self.lock:
            devmode = self.i["device"]["devmode"]
        # Only on a route just proved: no route, no hotspot/loopback popup
        # from a check. Already on is remembered and never rechecked here.
        if devmode is not True and record is not None and (direct == "ready" or loopback == "on"):
            try:
                self.developer_mode(False)
            except Exception as e:
                log("检查设备连接：开发者模式没查成（%s）" % e)
            with self.lock:
                devmode = self.i["device"]["devmode"]
        log("检查设备连接：免回环 %s，本机回环 %s，开发者模式 %s" % (direct, loopback, devmode))
        return {"direct": direct, "loopback": loopback, "via": via, "verification": verdicts,
                "devmode": devmode}

    def direct_ready(self):
        """Whether this iPhone is reached with no VPN as things are, kept for
        the page when it is. Only a Lockdown record verified on this iPhone
        counts: one still to verify is dialled by the task itself, which is
        where it gets verified (Ann's priority-direct order)."""
        record = flow.load_record()
        if verify.state_of(record, verify.LOCKDOWN) != verify.VERIFIED:
            return False
        ways = session_mod.direct_endpoints()
        if not ways or session_mod.direct_failed(ways):
            return False
        with self.lock:
            self.i["device"].update(reach=DIRECT, mobile=False, direct_via=direct_via_of(ways))
        return True

    def note_route(self, why):
        """What a route check found, for the header and Tools: whether the
        loopback answers, and through which app (`via`). It answers on
        mobile data too, where only Mobile Data Mode opens a tunnel (not
        through WireGuard, which stops in Airplane Mode)."""
        up = why in (None, session_mod.MOBILE_DATA, session_mod.MOBILE_DATA_WIREGUARD)
        via = session_mod.loopback_kind() if up and not session_mod.override_endpoint() else None
        with self.lock:
            self.i["device"].update(vpn=up, via=via, mobile=why == session_mod.MOBILE_DATA)
        self.note_reach(why in (None, session_mod.MOBILE_DATA))
        return why

    def note_reach(self, carries):
        """Keeps how this iPhone is reached now, for the page (`reach_of`).
        `carries`: whether the loopback is on and carries a tunnel here."""
        with self.lock:
            opens, backup = self.i["device"]["direct"], self.i["device"]["backup"]
            verdict = (self.i["device"].get("verification") or {}).get(verify.LOCKDOWN)
        ways = session_mod.direct_endpoints() if opens else []
        links = netinfo.links()
        reach = reach_of(bool(ways), session_mod.direct_failed(ways), carries and backup,
                         links.wifi or not links.known, opens, verdict)
        with self.lock:
            self.i["device"].update(reach=reach,
                                    direct_via=direct_via_of(ways) if reach == DIRECT else None)
        return reach

    def backup_on(self, tries=1):
        """Whether the loopback is on and carries a tunnel here: not through
        WireGuard on mobile data alone, where iOS refuses the dial and
        Mobile Data Mode can't help (SideInstaller's backupWorksHere)."""
        if session_mod.override_endpoint():
            return True
        if not session_mod.vpn_up(tries=tries, quiet=True):
            return False
        return not (netinfo.links().mobile_only and session_mod.loopback_kind() == session_mod.WIREGUARD)

    def check_route(self):
        why = self.note_route(session_mod.route())
        if why:
            raise session_mod.NoRoute(session_mod.route_message(why) or why)

    def check_loopback(self):
        """Turn on Loopback's Check again: one quick try, then the whole
        route check when it answers. Why not, in words for the page's
        toast (never a route code: Ann saw raw "no_vpn" there), or ''."""
        if not session_mod.override_endpoint() and not session_mod.vpn_up(tries=1, quiet=True):
            why = self.note_route(session_mod.not_up_why())
        else:
            why = self.note_route(session_mod.route())
        if why == session_mod.NO_VPN:
            return "Loopback isn't on yet."
        return session_mod.route_message(why)

    def snapshot_device(self):
        with self.lock:
            return dict(self.i["device"])

    def wait_for_loopback(self, cancelled):
        """The Turn on Loopback popup (WireGuard) until the
        loopback answers: it closes by itself once the user turned it on and
        came back. Under it, what it still waits for. Its Cancel raises
        Cancelled(`cancelled`)."""
        log("device: Loopback isn't on; showing how to turn it on")
        started = time.monotonic()

        def poll():
            if session_mod.vpn_up(tries=1, quiet=True):
                log("device: Loopback answers, after %.0f s (%s)" % (time.monotonic() - started,
                                                                     session_mod.loopback_kind() or "an app siboot V can't tell"))
                self.set_network_title(False)
                return True
            why = session_mod.not_up_why()
            return WAITING_LOOPBACK if why == session_mod.NO_VPN else session_mod.route_message(why)

        self.hold(dict(kind="loopback", title="Turn on Loopback"), poll, cancelled)

    def wait_for_way(self, record, tried):
        """With a pairing file that needs no VPN, once no tunnel opened from
        `tried` (or there was nowhere to dial) and the backup connection isn't
        on: a popup says what to turn on, another network first, and closes
        by itself as soon as there's something new to try: an address siboot
        didn't just dial, or the backup. Its Try again dials the same ones.
        The addresses to dial then, [] when it's the backup that came on, or
        when Wi-Fi went off under it and it's mobile data alone now (the
        hotspot is _dial's next move then).
        Where nothing can be asked (a page's own load, `siboot refresh`
        without the page), NoRoute says it."""
        backup = ways_of(record)["backup"]
        reach = self.note_reach(False)
        if not self.mobile.can_ask():
            raise session_mod.NoRoute(session_mod.NO_NETWORK if reach == NETWORK else
                                      session_mod.NOT_REACHED_BACKUP if backup else session_mod.NOT_REACHED)
        log("device: %s; waiting for %s%s" % (
            "nothing to connect over (%s)" % netinfo.links().summary() if reach == NETWORK
            else "no connection opened with no VPN here",
            "Wi-Fi or Personal Hotspot" if reach == NETWORK else "another network",
            ", or for the backup connection" if backup else ""))
        started, found, bare = time.monotonic(), [], [None]

        def poll():
            now, waited = session_mod.direct_endpoints(), time.monotonic() - started
            new = [w for w in now if w not in tried]
            if new:
                log("device: on %s after %.0f s" % (netinfo.network_name(new[0].iface), waited))
                found.extend(new + [w for w in now if w in tried])
                self.set_network_title(True)
                return True
            if backup and self.backup_on():
                log("device: the backup connection is on after %.0f s" % waited)
                self.set_network_title(False)
                return True
            action = self.mobile.action()
            if not now and netinfo.links().mobile_only \
                    and not (action is not None and action.hotspot_declined):
                # Ann: Wi-Fi turned off under this popup, after its old
                # address was dialled in vain -- mobile data alone now, so
                # leave the wait and let _dial turn the hotspot on (or ask
                # for it) instead of waiting here for another network.
                log("device: mobile data alone now; the hotspot instead of waiting here")
                return True
            stage = FAILED_HERE if tried else NETWORK
            if not tried and not now and netinfo.links().wifi:
                # Joined, with no IPv4 address yet: a moment for one, then only the backup is left.
                bare[0] = bare[0] or time.monotonic()
                stage = FAILED_HERE if time.monotonic() - bare[0] > 8 or reach == FAILED_HERE else NETWORK
            said = WAITING_NETWORK if not now else WAITING_BACKUP if backup else WAITING_OTHER
            if backup and session_mod.not_up_why() == session_mod.WIREGUARD_TAKEN:
                said = session_mod.route_message(session_mod.WIREGUARD_TAKEN)
            return {"stage": stage, "waiting": said}

        again = self.hold(dict(kind="connection", stage=NETWORK if reach == NETWORK else FAILED_HERE, backup=backup),
                          poll, self.mobile.action().cancelled)
        return session_mod.direct_endpoints() if again == AGAIN else found

    def ensure_loopback(self):
        """Before a new tunnel, in what the user started: the Turn on
        Loopback popup while the loopback doesn't answer. A Shortcut's task
        gives it a few seconds instead (`_alone_waits`). Elsewhere (a page's
        own load, `siboot refresh` typed without the page) the route check
        says so at once."""
        if session_mod.override_endpoint() or self._alone_waits() is not None:
            return
        if not self.mobile.can_ask() or session_mod.vpn_up():
            return
        self.wait_for_loopback(self.mobile.action().cancelled)

    def _alone_waits(self):
        """A few seconds for the loopback in a Shortcut's task: its Set VPN
        turned it on just before. Whether it's on; None in any other task."""
        action = self.mobile.action()
        if action is None or not action.alone:
            return None
        until = time.monotonic() + SHORTCUT_LOOPBACK_WAIT
        while not session_mod.vpn_up(tries=1, quiet=True):
            if time.monotonic() >= until:
                return False
            self.status("Waiting for Loopback")
            time.sleep(0.5)
        return True

    def mark_connected(self, record, s):
        """A real tunnel opened: the record it opened with is this iPhone's."""
        route = getattr(getattr(s, "tunnel", None), "route", "")
        kind = verify.REMOTE if route == "RemotePairing" else verify.LOCKDOWN
        if record is not None and (record.host if kind == verify.REMOTE else record.lockdown) is not None:
            verify.mark(record, kind, verify.VERIFIED, getattr(s, "udid", "") or "")
        verify.remember_device(getattr(s, "udid", "") or "")
        self.refresh_device(record)

    def stop_not_this_iphone(self, record):
        """Ann: a record proved another iPhone's stops the task here, before
        any signing, with the one popup: import this iPhone's file, or
        I understand. No Pair again -- that makes no Lockdown record."""
        self.refresh_device(record)
        self.note_reach(False)
        if self.mobile.can_ask():
            self.ask("pairing_refused", NOT_THIS_IPHONE, NOT_THIS_IPHONE_WHY,
                     button="Import this iPhone's pairing file")
            raise Cancelled(NOT_THIS_IPHONE)
        raise Failure(NOT_THIS_IPHONE, {"title": "Import this iPhone's pairing file",
                                        "action": ["Open Tools › Pairing", "#tools/pairing"],
                                        "steps": [NOT_THIS_IPHONE_WHY]})

    def device(self):
        """A live session (reused while it answers), or why there's none. On
        mobile data alone, a new one asks for Mobile Data Mode first."""
        with self.session_lock:
            s = self.session
            kept = False
            if s is not None:
                if getattr(s, "direct", None) is not None and not session_mod.direct_endpoints() \
                        and netinfo.links().mobile_only:
                    # Ann: Wi-Fi turned off under a kept direct tunnel -- its
                    # address is gone, so don't spend the probe's 10 seconds
                    # asking it; close it and go straight to the hotspot.
                    log("device: mobile data alone and no direct address; closing the kept direct tunnel")
                    s.close()
                    self.session = None
                    kept = True
                else:
                    try:
                        dm = bounded(lambda: services.developer_mode(s), 10, session_mod.NO_ROUTE)
                        with self.lock:
                            self.i["device"]["devmode"] = dm
                        self.set_network_title(getattr(s, "direct", None) is not None)
                        return s
                    except Exception:
                        log("device: the kept tunnel doesn't answer; opening a new one")
                        s.close()
                        self.session = None
                        kept = True
            record = flow.load_record()
            if record is None:
                raise NotPairedYet(not_paired())
            s = self._dial(record, kept)
            self.mark_connected(record, s)
            self.set_network_title(getattr(s, "direct", None) is not None)
            try:
                values = services.device_values(s)
            except Exception:
                values = {}
            try:
                dm = services.developer_mode(s)
            except Exception:
                dm = None

            def field(k, rsd):
                for v in (values.get(k), s.properties.get(rsd)):
                    if isinstance(v, str) and v:
                        return v
                return ""

            with self.lock:
                d = self.i["device"]
                d.update(devmode=dm, paired=True,
                         udid=field("UniqueDeviceID", "UniqueDeviceID") or s.udid or verify.known_udid(record),
                         name=field("DeviceName", "DeviceName") or record.peer.name,
                         model=field("ProductType", "ProductType") or record.peer.model,
                         ios=field("ProductVersion", "OSVersion"), imported=record.imported or "",
                         **ways_of(record))
            # What JIT's choice needs (TXM or not): the model and iOS, as RSD says them.
            self.facts = {k: s.properties.get(k) for k in ("ProductType", "OSVersion")}
            devicekind.remember(self.facts.get("ProductType") or record.peer.model)
            self.session = s
            return s

    def _dial(self, record, kept=False):
        """A new tunnel. With a pairing file that holds a lockdown record it
        opens with no VPN, on Wi-Fi or Personal Hotspot (`_open_direct`), and
        the loopback is only the backup, where it takes the file: used when
        that doesn't open, and first where it didn't the last time. On mobile
        data alone with no hotspot bridge yet, Ann's order is direct first:
        Personal Hotspot is turned on (or asked for) before the backup, even
        while the loopback is on; cancelling that leaves the backup and its
        Mobile Data Mode offer. While neither is there, a popup asks for one
        (`wait_for_way`). Any other file opens it through the loopback alone
        (`_dial_loopback`). A JIT session's own tunnel is dialled the same
        way (jit.enable). `kept`: the tunnel siboot kept has closed."""
        if not flow.opens_directly(record) or session_mod.override_endpoint():
            return self._dial_loopback(record, kept)
        if verify.state_of(record, verify.LOCKDOWN) == verify.REFUSED:
            # Proved another iPhone's: never dialled again. Its RemotePairing
            # record may still be this iPhone's; without one, stop and say so.
            if record.host is not None and verify.state_of(record, verify.REMOTE) != verify.REFUSED:
                return self._dial_loopback(record, kept)
            self.stop_not_this_iphone(record)
        backup, ways, said = ways_of(record)["backup"], session_mod.direct_endpoints(), None
        if backup and session_mod.direct_failed(ways) and self.backup_on():
            log("device: no connection opened with no VPN on this network before, and the backup connection is on: "
                "using that first")
            try:
                return self._dial_loopback(record, kept)
            except session_mod.OpenError as e:
                log("device: the backup connection didn't open (%s); trying with no VPN" % e)
                said = e
        while True:
            try:
                s = self._open_direct(record, ways)
            except session_mod.NotPaired:
                # StartSession refused the record (InvalidHostID): not this
                # iPhone's. Ann: the task stops with the not-this-iPhone
                # popup; it doesn't quietly carry on signing over Loopback.
                verify.mark(record, verify.LOCKDOWN, verify.REFUSED)
                self.stop_not_this_iphone(record)
            if s is not None:
                return s
            if said is not None:
                raise said
            if ways and self.mobile.can_ask() and not session_mod.direct_endpoints() \
                    and netinfo.links().mobile_only:
                # Ann: Wi-Fi turned off while its old address was being
                # dialled -- that address is gone and it's mobile data
                # alone now, so the hotspot below, not a wait for another
                # network that would never turn it on.
                ways = []
            if not ways and netinfo.links().mobile_only and self.mobile.can_ask():
                # Ann: direct first. Mobile data alone and nowhere to dial
                # from, the loopback on or not: Personal Hotspot's bridge is
                # what's missing (her popup, or turning it on automatically),
                # and the loopback is only the backup -- cancelling the
                # hotspot leaves it, Mobile Data Mode offer and all, instead
                # of it jumping ahead of the hotspot. Quiet and Shortcut
                # tasks can't ask (`can_ask`), so they keep the order below.
                hot = self._wait_hotspot()
                if hot is None:
                    if backup:
                        self.mobile.hotspot_declined()
                        return self._dial_loopback(record, kept)
                elif hot:
                    ways = hot
                    continue
            if backup and (self.backup_on(tries=2) or (self._alone_waits() and self.backup_on())):
                log("device: using the backup connection")
                return self._dial_loopback(record, kept)
            ways = self.wait_for_way(record, ways)

    def _auto_hotspot(self):
        """Turn Personal Hotspot on automatically, on mobile data alone
        with no bridge yet: at once, no countdown and no popup (Ann:
        the old flow, minus its countdown window; no hotspot step in
        the install steps either). (Those
        addresses, False), or ([], True) when it failed -- shortcut
        missing, or no bridge in time -- so the manual popup that
        follows can say the shortcut is missing. Open only, never
        closed again: iOS lets an idle hotspot sleep by itself."""
        log("device: mobile data alone, no hotspot bridge; turning Personal Hotspot on automatically")
        ways = self._hotspot_shortcut()
        if ways:
            return ways, False
        log("device: no hotspot bridge after turning it on automatically; the manual popup instead")
        return [], True

    def _hotspot_shortcut(self, tries=None):
        """Run the Control Hotspot shortcut and wait for a bridge
        address to dial from: those addresses, or [] when none came.
        openurl can report not opened while the shortcut still ran and
        the hotspot came on (seen on device, and the page switching
        away and back too fast to catch): an address appearing is the
        proof, not the report. Check every half second (Ann: once a
        second felt slow to notice). Automatically, wait 30 seconds
        when it opened, only 5 when it reports not opened, so a truly
        missing shortcut falls back sooner (Ann: 10 felt sluggish).
        The card's button passes its own count instead (Ann: six
        checks, three seconds, then the page says the shortcut is
        missing)."""
        opened = self.open_app("shortcuts://run-shortcut?name=%E6%8E%A7%E5%88%B6%E7%83%AD%E7%82%B9")
        for _ in range(tries if tries is not None else 60 if opened else 10):
            self.check_cancel()
            ways = session_mod.direct_endpoints()
            if ways:
                log("device: %s is there now; connecting with no VPN" % netinfo.network_name(ways[0].iface))
                return ways
            time.sleep(0.5)
        return []

    def turn_on_hotspot(self):
        """The hotspot card's button, by hand: the same shortcut as
        turning it on automatically, no countdown, but a shorter
        wait (Ann: check every half second, six checks over three
        seconds). Whether a bridge address came -- the page says
        the shortcut is missing only when none did."""
        if session_mod.direct_endpoints():
            self.check_network(backup=True)
            return True
        log("device: turning Personal Hotspot on from the hotspot card")
        ways = self._hotspot_shortcut(tries=6)
        if ways:
            self.check_network(backup=True)
            return True
        log("device: no hotspot bridge after turning it on from the card")
        return False

    def _wait_hotspot(self):
        """On mobile data alone with no hotspot bridge yet: turning it on
        automatically first when its switch is on; else (or when that
        brought no bridge) the popup that has the user wake it by hand
        (Settings › Personal Hotspot, "Allow Others to Join" off and on
        again), waiting as long as it takes -- an address appearing, or
        Wi-Fi coming on, closes it by itself. The addresses to dial
        from, or None when its Cancel was tapped: the backup connection
        then, as if direct hadn't been tried. Cancelling the whole run
        still raises Cancelled."""
        # Ann: the header still said Wi-Fi direct here -- it isn't refreshed
        # while a task runs, so say what this check found: hotspot needed.
        self.note_reach(False)
        action = self.mobile.action()
        if action is not None and action.hotspot_declined:
            return None
        missing = False
        if state.settings()["auto_hotspot"]:
            ways, missing = self._auto_hotspot()
            if ways:
                return ways
        log("device: mobile data alone, no hotspot bridge; asking for Personal Hotspot")
        found = []

        def poll():
            ways = session_mod.direct_endpoints()
            if ways:
                found.extend(ways)
                log("device: %s is there now; connecting with no VPN" % netinfo.network_name(ways[0].iface))
                return True
            return "Waiting for Personal Hotspot…"

        try:
            self.hold(dict(stage="hotspot", title="Turn on Personal Hotspot", center=True,
                           shortcut_missing=missing,
                           message="On mobile data alone, connecting with no VPN needs Personal Hotspot's "
                                   "bridge, and it isn't there.",
                           steps=["Open Settings › Personal Hotspot.",
                                  "Turn “Allow Others to Join” off, then on again.",
                                  "Come back to %s. siboot V carries on by itself; no hurry." % ashell.app_name()],
                           notes=["Tap Cancel if you'd rather not: siboot V uses the backup connection instead."]),
                      poll, self.mobile.action().cancelled, every=1.0)
        except Cancelled:
            if self.stopped():
                raise
            log("device: the hotspot popup was cancelled; the backup connection instead")
            self.mobile.hotspot_declined()
            return None
        return found

    def _open_direct(self, record, ways):
        """A tunnel with no VPN: this iPhone's own lockdownd at each of its
        addresses `ways` in turn. None when it opens at none of them (kept,
        for what's dialled first the next time and what the page says).
        Raises NotPaired when lockdownd doesn't know the file's record:
        another network wouldn't change that."""
        for way in ways:
            self.check_cancel()
            network = netinfo.network_name(way.iface)
            try:
                s = bounded(lambda way=way: session_mod.Session(record, way), DIRECT_BOUND, "no answer")
            except session_mod.NotPaired:
                raise
            except session_mod.OpenError as e:
                log("device: no connection over %s (%s) with no VPN: %s" % (network, way.iface, e))
                continue
            session_mod.direct_ended(True, [way])
            verify.mark(record, verify.LOCKDOWN, verify.VERIFIED, getattr(s, "udid", "") or "")
            self.refresh_device(record)
            self.mobile.leave("Connected over %s with no VPN" % network)
            with self.lock:
                self.i["device"].update(reach=DIRECT, mobile=False, direct_via=direct_via_of([way]))
            return s
        if ways:
            session_mod.direct_ended(False, ways)
        return None

    def _dial_loopback(self, record, kept=False):
        """A new tunnel through the loopback, turned on first
        (`ensure_loopback`), and through Mobile Data Mode on mobile data
        alone: it asks for Airplane Mode first (`mobile.prepare`), and once
        more when mobile data came back between the route check and the dial.
        `kept`: the tunnel kept from Airplane Mode has closed."""
        self.set_network_title(False)
        for attempt in (1, 2):
            self.ensure_loopback()
            self.mobile.prepare(again=kept and attempt == 1 and self.mobile.on)
            try:
                self.check_route()
                s = self._open_session(record)
            except session_mod.RefusedOnMobileData:
                # Mobile data came back between the check and the dial.
                self.mobile.dial_ended(False)
                if attempt == 2 or not self.mobile.on or not self.mobile.can_ask():
                    raise
                log("Mobile Data Mode: the dial was refused on mobile data; asking for Airplane Mode again")
                continue
            except BaseException:
                self.mobile.dial_ended(False)
                raise
            self.mobile.dial_ended(True)
            break
        return s

    def _open_session(self, record):
        """A new tunnel through the loopback. Looking for the pairing service can take
        a minute or more (session.endpoint: the saved port, 49152, mDNS, then
        every dynamic port): the install or task shows how far, and can be
        cancelled, so that isn't bounded; the tunnel then has 45 s. A bound
        on both said to join Wi-Fi when the search ran long (siboot X)."""
        def searching(pct):
            self.progress(session_mod.SEARCHING % pct, pct)

        # An imported file may open two ways (flow.routes): the likeliest
        # first, then the other; what the first said is what's reported,
        # unless the loopback itself doesn't carry it (NoRoute), which the
        # other wouldn't change.
        verdicts = verify.states(record)
        ways = [w for w in flow.routes(record)
                if verdicts[verify.LOCKDOWN if w == flow.LOCKDOWN else verify.REMOTE] != verify.REFUSED]
        if not ways:
            if record.imported:
                self.stop_not_this_iphone(record)
            raise session_mod.NotPaired()
        first = None
        for at, way in enumerate(ways):
            kind = verify.LOCKDOWN if way == flow.LOCKDOWN else verify.REMOTE
            where = session_mod.lockdown_endpoint() if way == flow.LOCKDOWN else session_mod.endpoint(searching)
            try:
                s = bounded(lambda: session_mod.Session(record, where), 45, session_mod.NO_ANSWER)
            except session_mod.NoRoute:
                raise
            except session_mod.NotPaired as e:
                verify.mark(record, kind, verify.REFUSED)
                first = first or e
                if at + 1 < len(ways):
                    log("device: this iPhone doesn't know the %s record; trying %s" % (way, ways[at + 1]))
                    continue
                if record.imported:
                    self.stop_not_this_iphone(record)
                raise
            except session_mod.OpenError as e:
                first = first or e
                if at + 1 < len(ways):
                    log("device: the %s route didn't open (%s); trying %s" % (way, e, ways[at + 1]))
            else:
                verify.mark(record, kind, verify.VERIFIED, getattr(s, "udid", "") or "")
                self.refresh_device(record)
                return s
        raise first or session_mod.OpenError("this pairing file holds no record siboot V can use")

    def drop_session(self):
        with self.session_lock:
            if self.session is not None:
                self.session.close()
            self.session = None

    def device_for_tool(self):
        """The device for a tool: a pairing is needed already."""
        try:
            return self.device()
        except session_mod.NotPaired:
            record = flow.load_record()
            raise Failure(IMPORTED_REFUSED % record.imported if record is not None and record.imported else
                          not_paired())

    def pairing_network(self):
        """Pairing needs Wi-Fi, mobile data or not: siboot announces itself to
        Settings at the Wi-Fi address. A stand-in iPhone (SIBOOT_DEVICE)
        passes, as it passes the route check."""
        if session_mod.override_endpoint():
            return
        links = netinfo.links()
        if links.known and not links.wifi:
            log("pairing: not on Wi-Fi (%s)" % links.summary())
            raise Failure(PAIRING_NEEDS_WIFI, {"title": "Pairing needs Wi-Fi", "action": None, "steps": [
                "Join Wi-Fi and keep Loopback on.", "Try again. siboot V pairs this iPhone once; after that, "
                "Mobile Data Mode (beta) works on mobile data."]})

    def pair_now(self):
        """A new pairing: announced to Settings, the code shown when it asks
        (on the page, and in the Picture in Picture that keeps a-Shell
        running behind Settings). Below iOS 27 Settings has no Pair with
        siboot: a pairing file is imported instead."""
        if not flow.can_self_pair():
            raise Failure(NEEDS_PAIRING_FILE % ashell.ios_text(), IMPORT_GUIDE)
        self.pairing_network()
        go = self.ask("pairing", "Pair this iPhone", button="Start pairing", steps=[
            "Tap Start pairing, then open Settings › Privacy & Security › Developer Mode.",
            "Tap Pair with siboot V at the bottom.",
            "Enter your passcode, then siboot V's code.",
            "Come back to %s." % ashell.app_name()], notes=[
            "No Developer Mode in Settings? It appears once pairing starts.",
            "A Picture in Picture keeps siboot V running while you're in Settings, and shows the code."]) is True
        if not go:
            raise Cancelled("Pairing cancelled.")
        # The tap on Start pairing, a-Shell still in front: ask iOS for Local
        # Network access now, not only at startup (which a pairing already
        # on file skips). Refused before, iOS asks no more and the announcer
        # below says where to allow it.
        ask_local = getattr(flow, "ask_local_network", None)
        if ask_local is not None:
            ask_local()

        def on_event(kind, value):
            # Called from the announcer's threads: shown, never raised from.
            if kind == "waiting":
                with self.lock:
                    self.i["pairing"] = {"code": None}
                self.show("Waiting for Settings")
            elif kind == "code":
                code, attempt = value
                with self.lock:
                    self.i["pairing"] = {"code": code}
                self.show("Enter the new code in Settings" if attempt > 1 else "Enter the code in Settings")
            elif kind == "wrong":
                with self.lock:
                    self.i["pairing"] = {"code": None, "left": value}
                self.show("That code didn't match")
            elif kind == "suspended":
                # The Picture in Picture was closed (or never played): the page says why Settings showed nothing.
                with self.lock:
                    if self.i["pairing"] is not None:
                        self.i["pairing"] = dict(self.i["pairing"], stopped=value)
            elif kind == "paired":
                self.show("Paired with %s" % value)

        with self.lock:
            self.i["pairing"] = {"code": None}
        self._let_sleep(again=self.awake is not None)
        try:
            record = flow.run(on_event, getattr(self.local, "cancel", None))
        except flow.Failed as e:
            raise Cancelled(str(e)) if str(e) == flow.CANCELLED else Failure(str(e))
        finally:
            with self.lock:
                self.i["pairing"] = None
        self.drop_session()
        self.refresh_device(record)
        with self.lock:
            self.i["targets"] = None
        return record

    # ------------------------------------------------------------ Apple

    def _show_accounts(self):
        """The saved Apple IDs as the page shows them, `account` the one in
        use. With the lock."""
        used, listed = accounts.in_use(), []
        for a in accounts.saved():
            team = saved_team(a.home) or ("", "", None)
            route = gsa.saved_route(a.home)
            listed.append({"email": a.email, "team": team[0], "team_name": team[1], "free": team[2],
                           # The switch list's badge (Ann): local only when the
                           # saved route says so; no route (an old account)
                           # reads remote, as resume treats it.
                           "local": bool(route and route[0] == "local")})
        self.i["accounts"] = listed
        self.i["account"] = next((dict(a) for a in listed if used and a["email"] == used.email),
                                 {"email": "", "team": "", "team_name": "", "free": None})

    def apple(self, account=None):
        """The signed-in Apple ID: the one in use, or `account` (a refresh's).
        Kept while its token lasts, the saved one renewed without a password,
        else a sign-in popup."""
        self.mobile.require_internet("apple")
        with self.apple_lock:
            saved = account or accounts.in_use()
            if self.apple_pair and self.apple_pair[1].token_fresh() and (
                    saved is None or self.apple_pair[1].home == saved.home):
                return self.apple_pair
            if saved is not None:
                # A token that still lasts resumes with no request at
                # all, so nothing is said: the status line only speaks
                # when Apple is actually being asked to renew it.
                stale = not saved.token_fresh()
                if stale:
                    self.status("Signing in with the saved sign-in")
                try:
                    return self._signed_in(gsa.resume(
                        self._save_account, saved.home,
                        progress=lambda stage: self.local_progress(stage) if stage
                        else (self.status("Signing in with the saved sign-in")
                              if stale else None),
                        cancel=getattr(self.local, "cancel", None)))
                except Cancelled:
                    raise
                except Exception as e:
                    kind = self._answer_failure(e)
                    if kind == "local":
                        # Generation itself failed: the user picks a
                        # server, never a silent switch (the sign-in
                        # then asks for the password).
                        if not self._retry_with_server(e):
                            raise Cancelled("Sign-in cancelled.") from e
                        return self._sign_in(saved.email, account is not None, local=False)
                    log("apple: the saved sign-in didn't work (%s); asking for the password" % e)
                    return self._sign_in(saved.email, account is not None, expired=True)
            return self._sign_in(saved.email if saved else "", account is not None)

    def _answer_failure(self, e):
        """The one answer to a sign-in failure, whichever route it took
        (`gsa.failure_kind`): temporary, wait and locked end the task
        here, in Ann's settled words, with the saved sign-in kept and
        neither a password nor a server asked for -- a whole sign-in
        is the step that draws codes, limits and refusals. The other
        kinds come back for the caller: "expired" asks for the
        password, "local" asks about a server."""
        kind = gsa.failure_kind(e)
        if kind == "cancelled":
            raise Cancelled("Sign-in cancelled.") from e
        if kind in ("temporary", "wait", "locked"):
            log("apple: sign-in failed for now (%s); not asking for the password" % e)
            raise self._sign_in_failure(kind) from e
        return kind

    def _sign_in_failure(self, kind):
        """A sign-in failure that ends the task, in the words Ann
        settled; the saved sign-in stays as it was. Locked is its
        own words: waiting never unlocks an account."""
        if kind == "locked":
            return Failure("This Apple ID has been locked. Please unlock it on Apple's website "
                           "and try again.",
                           title="Account locked")
        if kind == "wait":
            return Failure("Apple has temporarily limited sign-in attempts. Please try again later.",
                           title="Too many sign-in attempts")
        return Failure("Temporarily unable to connect. Please try again later.",
                       title="Connection failed")

    def _sign_in(self, email, only=False, local=None, expired=False):
        """Asks for a password and signs in: as `email` alone with `only`,
        else as whichever Apple ID is typed, which is the one in use from
        then on. `expired`: the saved sign-in is really gone, and the
        popup says so. With `apple_lock`."""
        if expired:
            answer = self.ask("signin", "Sign-in has expired",
                              "The saved sign-in has expired. Please sign in again.",
                              email=email, only=only)
        else:
            answer = self.ask("signin", "Sign in again" if only else "Sign in with your Apple ID",
                              "Your password goes only to Apple and is never saved.", email=email, only=only)
        if not isinstance(answer, dict):
            raise Cancelled("Sign-in cancelled.")
        if not only:
            email = str(answer.get("email") or "").strip().lower()
        password = str(answer.get("password") or "")
        if not email or not password:
            raise Cancelled("Sign-in cancelled.")

        gs, account = self.login(email, password, accounts.home_for(email), local=local)
        try:
            self._save_account(account)
            if not only:
                accounts.use(email)
        except OSError as e:
            raise Failure("Signed in, but the sign-in couldn't be kept: %s" % e)
        return self._signed_in((gs, account))

    def ask_code(self, prompt):
        """The verification-code popup, one question that changes in place
        (`gsa.CodePrompt`): "choose" and "input" wait for the tap or the
        digits; "sending" is shown first, then its work() sends the code
        under it and the same popup becomes the input prompt work()
        returns. Cancelling while sending stops after the send finishes
        (the code may already be on its way; nothing more is sent). A
        prompt with no phase (upstream's) is the input prompt."""
        if getattr(self.local, "quiet", False):
            log("page: not asked in its own load: verification code")
            return None

        def fields(p):
            return {"kind": "code", "title": "Verification code", "message": p.message,
                    "options": ["%s\t%s" % (value, label) for value, label in p.options],
                    "steps": [], "notes": [], "button": "", "email": "",
                    "phase": getattr(p, "phase", "input"), "retry": bool(getattr(p, "retry", False))}

        event = threading.Event()
        with self.lock:
            if self.stopped():
                return None
            self.i["next_id"] += 1
            qid = self.i["next_id"]
            self.answers[qid] = [event, None]
            self.i["question"] = dict(fields(prompt), id=qid)
        try:
            work = getattr(prompt, "work", None)
            if getattr(prompt, "phase", "") == "sending" and work is not None:
                nxt = work()                 # sends the code under the popup
                with self.lock:
                    if event.is_set() or self.stopped():
                        return None          # cancelled while sending
                    if self.i["question"] and self.i["question"]["id"] == qid:
                        self.i["question"] = dict(fields(nxt), id=qid)
            event.wait()
            with self.lock:
                answer = self.answers.get(qid, [None, None])[1]
            return answer if isinstance(answer, str) else None
        finally:
            with self.lock:
                self.answers.pop(qid, None)
                if self.i["question"] and self.i["question"]["id"] == qid:
                    self.i["question"] = None

    def local_progress(self, stage):
        """Local anisette's stages, on the task's status line alone
        (Ann: the stage is said in the button it was started from --
        Settings' sign-in button, the portal's refresh button -- and
        a popup is for errors and questions only). "" (generation
        done) falls back to the plain signing-in stage while a
        sign-in is still under way."""
        if getattr(self.local, "tool", "") == "quota":
            return                   # the quiet check says nothing anywhere
        if stage:
            self.show(stage)
        elif getattr(self.local, "signing_in", False):
            self.show("Signing in to Apple")

    def login(self, email, password, home, local=None):
        """(GrandSlam, Account): signs in with Apple, from the folder `home`,
        asking for a verification code when Apple does. Nothing of it is
        saved here. The stage is on the task's status line from the
        start, whichever anisette route, said in the button it was
        started from; a code question is a popup while it waits. A
        failure (not the user's cancel) is remembered on this thread,
        so the task it ends is shown as an error popup instead of its
        task box (`_call`)."""
        self.local.signing_in = True
        self.local.signin_error = None
        self.show("Signing in to Apple")
        try:
            return self._login(email, password, home, local=local)
        except Cancelled:
            raise
        except Exception as e:
            self.local.signin_error = e
            raise
        finally:
            self.local.signing_in = False

    def _retry_with_server(self, e):
        """The local route failed: ask, never fall back silently. The
        popup says what failed in plain words; detail in the log.
        Generation itself and Apple refusing the identity it made are
        the two failures a server can get past."""
        if isinstance(getattr(e, "cause", None), gsa.IdentityRefused):
            log("anisette: Apple refused the local identity: %s" % e)
            title = "Apple refused the sign-in identity"
            where = "Apple did not accept the identity generated on this iPhone. " \
                    "You can retry with a server."
        else:
            log("anisette: local generation failed at %s: %s" % (e.stage or "sign-in", e))
            title = "Generating anisette on this iPhone failed"
            where = {"Downloading Apple's program": "It stopped while downloading Apple's program.",
                     "Provisioning on this iPhone": "It stopped while provisioning the identity on this iPhone.",
                     "Generating sign-in data": "It stopped while generating the sign-in data."}.get(
                         e.stage, "It stopped before Apple was asked.")
        return self.choose(title, where, ["Retry with a server"]) == "Retry with a server"

    def _server_after_local(self, e):
        """The local route failed mid-work -- a fresh token let the
        account in, and installing or refreshing was the first to need
        anisette data. Temporary, wait and locked end here (`_answer_failure`);
        generation itself asks about a server (never a silent switch),
        and a sign-in really gone asks for the password again. On
        either yes the caller runs its work again. False when the user
        says no to a server."""
        kind = self._answer_failure(e)
        if kind == "local" and not self._retry_with_server(e):
            return False
        with self.apple_lock:
            pair, used = self.apple_pair, accounts.in_use()
            email = pair[1].email if pair else (used.email if used else "")
            self.apple_pair = None
            self._sign_in(email, only=True,
                          local=False if kind == "local" else None,
                          expired=kind == "expired")
        return True

    def _login(self, email, password, home, local=None):
        route, asked = local, False
        while True:
            try:
                return gsa.login(email, password, self.ask_code, self.status,
                                 sources.client(), home, local=route,
                                 progress=self.local_progress,
                                 cancel=getattr(self.local, "cancel", None))
            except gsa.Cancelled:
                raise Cancelled("Sign-in cancelled.")
            except (gsa.LocalFailed, gsa.Offline, gsa.Unreachable, gsa.Stop) as e:
                # Temporary, wait and locked end here in the settled
                # words, on either route. Generation itself asks about
                # a server once, and so does Apple refusing the identity
                # this iPhone made -- a whole sign-in is the one place
                # switching route can still get in, and only when asked.
                # (Resume and mid-work keep their own answers: expired
                # there asks for the password, never a server.)
                kind = self._answer_failure(e)
                identity = isinstance(e, gsa.LocalFailed) and \
                    isinstance(e.cause, gsa.IdentityRefused)
                if asked or not (kind == "local" or identity):
                    raise
                asked = True
                if not self._retry_with_server(e):
                    raise Cancelled("Sign-in cancelled.") from e
                self.show("Signing in to Apple")
                route = False

    def add_account(self):
        """Settings › Apple ID › Add an Apple ID. Its team is asked for now:
        a refresh finds the Apple ID an app was signed with by it."""
        self.mobile.require_internet("apple")
        with self.apple_lock:
            pair = self._sign_in("")
        self.team(pair)
        return "Signed in as %s." % masked_email(pair[1].email)

    def check_quota(self):
        """The App ID quota behind Install, checked against Apple quietly
        (devportal): not while an imported certificate signs."""
        return self.developer.check_quota(lambda: not owncert.chosen())

    def use_account(self, email):
        """Settings › Apple ID: what installs and the tools sign in with.
        True when its team isn't saved yet, so the page reads it now
        (`read_team`) and the row shows it without opening the portal."""
        with self.lock:
            if self.working():
                raise Failure(BUSY)
            account = accounts.find(email)
            if account is None:
                raise Failure("That Apple ID is signed out.")
            self.developer.cancel_quota()   # the old account's check is dropped whole
            accounts.use(email)
            self._show_accounts()
            self._apple_changed()
            saved = saved_team(account.home)
        self.notify_reschedule()
        needs_team = not (saved and saved[2] is not None)
        if not needs_team:
            self.check_quota()   # its remembered number shows; Apple is asked behind it
        return needs_team

    def read_team(self):
        """The Apple ID in use's team, read from Apple and saved, for its
        row in Settings. Nothing to say when it's done: the row says it."""
        self.mobile.require_internet("apple")
        self.team(self.apple())
        self.check_quota()   # the team is saved now: the quota may be asked after
        return ""

    def _save_account(self, account):
        """Saves a sign-in, unless it was cancelled meanwhile: its Apple ID
        may be signed out by now, and would be back."""
        with self.lock:
            self.check_cancel()
            account.save()

    def _signed_in(self, pair):
        with self.lock:
            self.check_cancel()
            self.apple_pair, before = pair, self.i["account"]["email"]
            self._show_accounts()
            if self.i["account"]["email"] != before:
                self._apple_changed()
        return pair

    def portal(self, apple):
        return portal_mod.Portal(apple[0], apple[1])

    def team(self, apple, again=False):
        """The team that signs: saved, or asked once when Apple lists several.
        `again` (Change team) asks even with one saved, and only the pick is
        saved: cancelling, or Apple not answering, keeps the saved team."""
        saved = saved_team(apple[1].home)
        if saved and saved[2] is not None and not again:
            return portal_mod.Team(saved[0], saved[1], "", saved[2])
        self.status("Reading your developer teams")
        teams = self.portal(apple).teams()
        if not teams:
            raise Failure("This Apple ID has no developer team.")
        team = teams[0]
        if len(teams) > 1:
            labels = ["%s · %s (%s)%s" % ("Free" if t.free else "Paid", t.name, masked_team(t.id),
                                           " ✓" if saved and t.id == saved[0] else "") for t in teams]
            pick = self.choose("Which team signs?", "Free teams' apps last 7 days, paid teams' a year.", labels)
            if pick not in labels:
                raise Cancelled("Cancelled.")
            team = teams[labels.index(pick)]
        with self.lock:
            self.check_cancel()
            try:
                state.write_private(apple[1].path("team"), "%s\n%s\n%s" % (team.id, team.name,
                                                                           "free" if team.free else "paid"))
            except OSError:
                pass
            self._show_accounts()
            if again:
                # Another team's lists aren't this one's: the new team's
                # cached ones show, and are read again as their page opens.
                self._apple_changed()
        # The count just read is the portal's: opening it needn't ask
        # Apple again for how many teams there are.
        self.developer.note_teams(apple[1], team.id, len(teams))
        return team

    def change_team(self, refresh_portal=False):
        """Settings › Apple ID and the portal's Change team: asked now, and
        the pick signs from then on. Cancelling keeps the team there was.
        From the portal, its lists are read again for the new team."""
        self.mobile.require_internet("apple")
        try:
            self.team(self.apple(), again=True)
        except Cancelled:
            return ""
        if refresh_portal:
            # The App IDs for the team picked; its team count was read
            # on the way to picking it.
            return self.developer.load(teams=False)
        self.check_quota()   # another team's quota, remembered or asked after
        return ""

    def sign_in_handoff(self, apple, team, cert):
        """What SideStore and Madeira take over with a sign-in."""
        gs, account = apple
        with gs.anisette_lock:
            a = gs.anisette
            identifier, adi_pb, server, serial = a.keychain_id, a.adi_pb, a.server, a.serial
        if not adi_pb or server == "local":
            # A locally minted identity cannot travel to SideStore; never
            # write it into the handoff. It signs in itself there.
            return None
        servers = anisette.same_kind(server)
        try:
            data = p12.pkcs12(cert.der, cert.key, cert.machine_id, "siboot")
        except Exception as e:
            log("handoff: no .p12 for the sign-in: %s" % e)
            return None
        return handoff.SignIn(account.email, account.adsid, team.id, account.xcode_token,
                              account.xcode_expiry_ms // 1000, data, cert.machine_id, identifier, adi_pb, servers,
                              serial)

    def context(self, apple, team, whose="this", udid=None, name=None):
        with self.lock:
            udid = udid or self.i["device"]["udid"]
            name = name or self.i["device"]["name"] or "iPhone"
        note = spend = fail = None
        if apple and team and team.free:
            account = apple[1]
            note = lambda left, ids: self.developer.note_quota(account, team, left, ids)
            spend = lambda app_id: self.developer.spend_quota(account, team, app_id)
            fail = lambda: self.developer.note_quota_failure(account, team)
        return install.Context(self.portal(apple) if apple else None, team, udid, name, self.choose, self.status,
                               self.progress, whose=whose, quota_note=note, quota_spend=spend, quota_fail=fail)

    # ------------------------------------------------------------ Signing with a certificate of the user's own

    def own_certificate(self, build=None):
        """The imported certificate installs sign with (Tools › Certificates), or
        None for the Apple ID; Failure when it can't sign for this iPhone, or
        can't sign `build`."""
        try:
            own = owncert.in_use(self.snapshot_device()["udid"])
        except owncert.CertificateError as e:
            raise Failure(str(e), SIGNING_GUIDE)
        if own is not None and build == catalog.SIDESTORE and not own.signs_sidestore():
            log("signing: the profile “%s” grants no app group SideStore accepts" % own.profile_name)
            raise Failure(SIDESTORE_NEEDS_GROUP, dict(SIGNING_GUIDE, steps=[
                "In Tools › Certificates, pick your Apple ID.", "Then tap Install again."]))
        return own

    def import_signing(self, files, password):
        """Tools › Certificates › Import certificate. `files`: [(name, bytes)],
        what's been picked so far. What's still to pick ({"needs": …}), that
        it takes a password ({"password": why}), or {} once it's imported."""
        try:
            archive, profile, passwords = owncert.sort_files(files)
            if archive is None or profile is None:
                return {"needs": "certificate" if archive is None else "profile"}
            pair = owncert.inspect(archive, [password] if password else passwords + [""], profile)
        except owncert.WrongPassword as e:
            return {"password": str(e) if password else ""}
        except owncert.CertificateError as e:
            log("signing: not imported: %s" % e)
            raise Failure(str(e))
        return self._sign_as(pair)

    def _sign_as(self, pair):
        owncert.keep(pair)
        self.signing_changed()
        return {}

    def signing_changed(self):
        """The install's steps say what signs. An imported certificate has
        no App ID quota to ask after; back to the Apple ID, it is checked
        behind Install again."""
        with self.lock:
            if not self.i["run"]["running"]:
                self.i["run"] = self._run((self.i["choice"] or {}).get("build") or catalog.SIDEINSTALLER)
        if owncert.chosen():
            self.developer.cancel_quota()
        else:
            self.check_quota()

    # ------------------------------------------------------------ Install

    def choose_build(self, build, channel):
        if build not in [b["key"] for b in catalog.packages()]:
            build = catalog.packages()[0]["key"]
        with self.lock:
            offered = catalog.channels(build, self.i["madeira_stable"] is True)
            # Picking another app starts on its latest stable (Ann);
            # the nightly is picked on the version card itself.
            if (self.i["choice"] or {}).get("build") != build and catalog.STABLE in offered:
                channel = catalog.STABLE
            channel = channel if channel in offered else offered[0]
            self.i["choice"] = {"build": build, "channel": channel, "version": None}
            self.i["versions"] = None
            self.i["latest"] = None
            if not self.i["run"]["running"]:
                self.i["run"] = self._run(build)
        if build == catalog.MADEIRA:
            def ask_github():
                released = catalog.madeira_stable_released()
                with self.lock:
                    self.i["madeira_stable"] = released
            threading.Thread(target=ask_github, daemon=True).start()

    def _packages_changed(self, check=()):
        """After the install list changed: a choice that's gone falls
        back to the first one shown, and the steps say its name.
        Reordering, hiding, deleting and renaming change no version,
        so they ask GitHub nothing; `check` names the packages whose
        newest version is suddenly unknown -- pointed elsewhere, or
        dragged back above the divider -- and only those are read."""
        shown = catalog.packages()
        with self.lock:
            choice = self.i["choice"]
            if choice is None or choice["build"] not in [b["key"] for b in shown]:
                first = shown[0]
                self.i["choice"] = {"build": first["key"], "channel": first["channels"][0], "version": None}
            self.i["versions"] = None
            self.i["latest"] = None
            if not self.i["run"]["running"]:
                self.i["run"] = self._run(self.i["choice"]["build"])
        if check:
            self._refresh_package_releases(shown, only=set(check))

    def add_package(self, name, kind, address):
        """Install › Edit install packages › Add: checked where it comes
        from, added, and picked."""
        try:
            entry = catalog.add_package(name, kind, address)
        except catalog.CatalogError as e:
            raise Failure(str(e))
        with self.lock:
            self.i["choice"] = {"build": entry["key"], "channel": entry["channels"][0], "version": None}
            self.i["versions"] = None
            self.i["latest"] = None
            if not self.i["run"]["running"]:
                self.i["run"] = self._run(entry["key"])
        self.fetch_package_icons([entry["key"]])
        self._refresh_package_releases(catalog.packages(), only={entry["key"]})
        return "Added %s." % entry["name"]

    def edit_package(self, key, name, kind, address):
        """Install › Edit install packages › a package edited, built-in
        or the user's: checked again where it now comes from, and a
        pick of it whose channel is gone falls back to the first one
        it still has."""
        before = catalog.package(key) or {}
        try:
            entry = catalog.edit_package(key, name, kind, address)
        except catalog.CatalogError as e:
            raise Failure(str(e))
        with self.lock:
            choice = self.i["choice"]
            if choice and choice["build"] == key and choice["channel"] not in entry["channels"]:
                choice["channel"] = entry["channels"][0]
                choice["version"] = None
        # A rename asks GitHub nothing; pointed somewhere else, the
        # versions remembered are another package's -- forget them
        # and read this one alone.
        moved = (before.get("kind"), before.get("repo"), before.get("url")) != \
            (entry.get("kind"), entry.get("repo"), entry.get("url"))
        if moved:
            self._forget_package_versions(key)
        self._packages_changed(check=(key,) if moved else ())
        self.fetch_package_icons([key])
        return "Saved %s." % entry["name"]

    def _forget_package_versions(self, key):
        with self.lock:
            self._package_releases.pop(key, None)
            for cached in [k for k in getattr(self, "_versions_cache", {})
                           if k.startswith(key + "|")]:
                del self._versions_cache[cached]
            self._save_package_releases()

    def remove_package(self, key):
        catalog.remove_package(key)
        self._forget_package_versions(key)
        self._packages_changed()

    def reorder_packages(self, keys, hidden=()):
        was_hidden = {b["key"] for b in catalog.managed_packages() if b["hidden"]}
        try:
            catalog.reorder_packages(keys, hidden)
        except catalog.CatalogError as e:
            raise Failure(str(e))
        # Dragged back above the divider, a package's newest version
        # is asked after again -- that one alone. The rest of the
        # dragging (order, hiding) changes no version.
        shown_again = was_hidden - {b["key"] for b in catalog.managed_packages()
                                    if b["hidden"]}
        self._packages_changed(check=tuple(shown_again))

    def choose_version(self, index):
        with self.lock:
            picked = None
            if index is not None and self.i["versions"] and isinstance(self.i["versions"][1], list):
                listed = self.i["versions"][1]
                picked = listed[index] if 0 <= index < len(listed) else None
            if self.i["choice"]:
                self.i["choice"]["version"] = picked

    def _choice(self):
        with self.lock:
            if self.i["choice"] is not None:
                return dict(self.i["choice"])
            first = catalog.packages()[0]
            return {"build": first["key"], "channel": first["channels"][0], "version": None}

    def load_versions(self):
        c = self._choice()
        key = "%s|%s" % (c["build"], c["channel"])
        with self.lock:
            ios = self.i["device"]["ios"] or "27.0"
            # Asked within the half hour: the same list again, no
            # second asking for switching away and back (Ann).
            cached = getattr(self, "_versions_cache", {}).get(key)
            if cached and time.time() - cached[0] < 1800:
                self.i["versions"] = (key, cached[1])
                return
            self.i["versions"] = None

        def load():
            try:
                listed = catalog.versions(c["build"], c["channel"], ios)
            except catalog.CatalogError as e:
                listed = str(e)
            # A nightly whose release names no version (LiveContainer's
            # doesn't): read the one its IPA says, a piece at a time
            # as a link package's is read, so its row shows a version
            # beside its date (Ann). Not reading it leaves the row
            # saying Latest, never an error.
            if c["channel"] == catalog.NIGHTLY and isinstance(listed, list) and listed \
                    and not listed[0].version:
                try:
                    with http.RangeFile(listed[0].url, catalog.client(20)) as remote:
                        listed[0].version = customize.ipa_icon_and_version(remote)[1]
                except Exception as e:
                    log("versions: no version read for %s nightly (%s)"
                        % (catalog.name_of(c["build"]), e))
            with self.lock:
                self.i["versions"] = (key, listed)
                if isinstance(listed, list) and listed:
                    if not hasattr(self, "_versions_cache"):
                        self._versions_cache = {}
                    self._versions_cache[key] = (time.time(), listed)

        threading.Thread(target=load, daemon=True, name="versions").start()

    def load_latest(self):
        """The newest version on the picked channel, for the folded
        Version choice card. A version picked by hand needs no reading,
        and one that can't be read is simply not shown."""
        c = self._choice()
        if c["build"] == catalog.CUSTOM or c["version"] is not None:
            return
        key = "%s|%s" % (c["build"], c["channel"])
        with self.lock:
            if self.i["latest"] is not None and self.i["latest"][0] == key:
                return
            # The background round already read it: say that, and
            # ask GitHub nothing for the folded card.
            known = ((self._package_releases.get(c["build"]) or {})
                     .get(c["channel"]) or {}).get("version")
            if known:
                self.i["latest"] = (key, known)
                return
            ios = self.i["device"]["ios"] or "27.0"

        def load():
            try:
                version = catalog.latest(c["build"], c["channel"], ios).version
            except catalog.CatalogError:
                version = None
            with self.lock:
                self.i["latest"] = (key, version)

        threading.Thread(target=load, daemon=True, name="latest").start()

    def set_custom(self, path, origin=None):
        """Keeps an IPA as Custom. One that just came in (downloads/Custom.part)
        is read for what it is first, and takes the last import's place only
        when it's an app: anything else leaves that one where it is."""
        arrived = os.path.basename(path) == CUSTOM_PART
        try:
            peek = bundle.peek(path)
            names = bundle.names(path)
        except Exception:
            if arrived:
                os.remove(path)
            raise
        if arrived:
            self.rescue_custom()    # the last import, kept under its own name
            part, path = path, os.path.join(os.path.dirname(path), "Custom.ipa")
            os.replace(part, path)
        sidestore_inside = any("/Frameworks/SideStoreApp.framework/" in n or "/Frameworks/SideStore.framework/" in n
                               for n in names)
        if origin is None:
            origin = (catalog.kept(path) or {}).get("origin") or "custom"
        custom = {"path": path, "name": peek.name, "bundle_id": peek.id, "version": peek.version,
                  "minimum_os": peek.minimum_os, "origin": origin,
                  "size": os.path.getsize(path), "recognized": catalog.recognize(peek.id, sidestore_inside)}
        with self.lock:
            self.i["custom"] = custom
            self.i["choice"] = {"build": catalog.CUSTOM, "channel": catalog.STABLE, "version": None}
        return custom

    def _downloaded_custom(self, url, sha256="", origin="custom"):
        """`url` downloaded, checked to be an IPA (and against `sha256` when
        given), and kept as Custom (`set_custom`)."""
        self.mobile.require_internet("download")
        d = catalog.downloads_dir()
        os.makedirs(d, exist_ok=True)
        part = os.path.join(d, CUSTOM_PART)
        _, sha = catalog.fetch(url, part, self.downloading())
        if sha256 and sha256.lower() != sha:
            os.remove(part)
            raise Failure("The download doesn't match its source's checksum.")
        if not catalog.is_zip(part):
            os.remove(part)
            raise Failure("That link isn't an IPA.")
        return self.set_custom(part, origin)

    def clear_custom(self):
        """取消已选包：回到 IPA文件安装、没选包状态。只取消选择，
        已下载文件留在原地，下次还能从已下载安装。"""
        with self.lock:
            self.i["custom"] = None
            self.i["choice"] = {"build": catalog.CUSTOM, "channel": catalog.STABLE, "version": None}
            if not self.i["run"]["running"]:
                self.i["run"] = self._run(catalog.CUSTOM)

    def custom_kept(self, filename):
        """A kept download picked again (Install › Choose an IPA › From
        downloads): set up as Custom, its origin kept for its label."""
        path = os.path.join(catalog.downloads_dir(), os.path.basename(filename))
        if not os.path.isfile(path):
            raise Failure("That download is no longer there.")
        return self.set_custom(path)

    def custom_from_link(self, url):
        if not url.startswith(("https://", "http://")):
            raise Failure("Paste the IPA's full https:// link.")
        custom = self._downloaded_custom(url)
        return "%s is ready to install." % (custom["name"] or "The IPA")

    def custom_from_file(self, path):
        """An IPA a command names: a copy of it, and that file stays."""
        if not catalog.is_zip(path):
            raise Failure("That file isn't an IPA.")
        os.makedirs(catalog.downloads_dir(), exist_ok=True)
        part = os.path.join(catalog.downloads_dir(), CUSTOM_PART)
        with open(path, "rb") as f, open(part, "wb") as to:
            while True:
                self.check_cancel()
                piece = f.read(4 << 20)
                if not piece:
                    break
                to.write(piece)
        return "%s is ready to install." % (self.set_custom(part)["name"] or "The IPA")

    def rescue_custom(self):
        """A Custom.ipa left uninstalled (siboot quit, or a new download is
        about to take its place): kept under its own name and listed with
        the downloads, so it isn't lost. One that can't be read is removed."""
        src = os.path.join(catalog.downloads_dir(), "Custom.ipa")
        if not os.path.isfile(src) or os.path.islink(src):
            return
        try:
            peek = bundle.peek(src)
        except Exception:
            try:
                os.remove(src)
            except OSError:
                pass
            return
        dest = os.path.join(catalog.downloads_dir(),
                            "Custom (%s).ipa" % peek.id.replace("/", "-"))
        try:
            os.replace(src, dest)
        except OSError as e:
            log("下载：%s 仍留在 %s（%s）" % (peek.name, src, e))
            return
        with self.lock:
            origin = self.i["custom"].get("origin", "") if self.i["custom"] and self.i["custom"]["path"] == src else ""
        catalog.keep_info(dest, {"build": catalog.CUSTOM, "channel": catalog.STABLE,
                                 "version": peek.version, "key": "", "origin": origin,
                                 "size": os.path.getsize(dest), "sha256": "",
                                 "name": peek.name})
        with self.lock:
            if self.i["custom"] and self.i["custom"]["path"] == src:
                self.i["custom"]["path"] = dest
        log("下载：%s 未安装，已保留到已下载" % peek.name)

    def keep_custom(self, prepared):
        """A custom IPA once installed, kept under a name of its own: the next
        one picked would take downloads/Custom.ipa's place, and a refresh that
        signs the app again needs this one. Listed with the other downloads."""
        with self.lock:
            src = self.i["custom"]["path"] if self.i["custom"] else ""
            origin = self.i["custom"].get("origin", "") if self.i["custom"] and self.i["custom"]["path"] == src else ""
        dest = os.path.join(catalog.downloads_dir(), "Custom (%s).ipa" % prepared.original_id.replace("/", "-"))
        if not src or not os.path.isfile(src):
            return src
        if os.path.abspath(src) != os.path.abspath(dest):
            try:
                os.replace(src, dest)
            except OSError as e:
                log("install: %s stays at %s (%s)" % (prepared.name, src, e))
                return src
            with self.lock:
                if self.i["custom"] and self.i["custom"]["path"] == src:
                    self.i["custom"]["path"] = dest
        catalog.keep_info(dest, {"build": catalog.CUSTOM, "channel": catalog.STABLE, "version": prepared.version,
                                 "key": "", "origin": origin, "size": os.path.getsize(dest), "sha256": "",
                                 "name": prepared.name})
        return dest

    def set_network_title(self, direct):
        """Step 1's title for the route found: connecting with no VPN when
        direct, the VPN on the loopback. Set as soon as a check finds
        which one it is (Ann: during the run, not only at its end or
        after Cancel), and again if the dial falls back to the other.
        Only while an install runs, so a tool's dial doesn't rewrite a
        finished run's steps."""
        with self.lock:
            if not self.i["run"]["running"]:
                return
            for s in self.i["run"]["steps"]:
                if s["key"] == "network":
                    s["title"] = "Connect with no VPN" if direct else "Connect the VPN"

    def set_step(self, key, st):
        with self.lock:
            # Only a running install moves its steps. After Cancel the
            # worker can still finish a dial it was in the middle of;
            # without this it marked pair/connect done behind the
            # cancelled card (Ann: four checkmarks after cancelling
            # while the hotspot was still opening).
            if not self.i["run"]["running"]:
                return
            for s in self.i["run"]["steps"]:
                if s["key"] == key:
                    s["state"] = st

    def start_install(self):
        c = self._choice()
        with self.lock:
            custom = self.i["custom"]
        if c["build"] == catalog.CUSTOM and custom is None:
            raise Failure("Choose an IPA first.")
        started_job = self._start()
        if started_job is None:
            raise Failure(BUSY)
        number, cancel = started_job
        self._stay_awake()
        name = custom["name"] if c["build"] == catalog.CUSTOM else catalog.short_of(c["build"])
        with self.lock:
            self.i["run"] = dict(self._run(c["build"]), build=c["build"], name=name, running=True)
            self._stash_note()
            self.i["task"] = None

        def run():
            self.local.cancel, self.worker = cancel, threading.get_ident()
            mobile = self.mobile.begin("Install", cancelled="Install cancelled.")
            try:
                try:
                    try:
                        done, error, guide = self.install_run(c, custom), None, None
                    except gsa.LocalFailed as e:
                        if not self._server_after_local(e):
                            raise Cancelled("Install cancelled.") from e
                        done, error, guide = self.install_run(c, custom), None, None
                except Failure as e:
                    done, error, guide = None, str(e), e.guide
                except Exception as e:
                    done, error, guide = None, words(e), None
                self.mobile.finish(mobile)
                with self.lock:
                    if self.job != number or cancel.is_set():
                        log("install: ended after its cancel")
                        return
                    r = self.i["run"]
                    r.update(running=False, progress=None)
                    if error is None:
                        log("install: done: %s" % done["title"])
                        r["done"] = done
                    else:
                        log("install: stopped: %s" % error)
                        # A cancel (a popup closed) isn't a failure: the step is left undone.
                        st = PENDING if error.endswith("cancelled.") else FAILED
                        for s in r["steps"]:
                            if s["state"] in (ACTIVE, WAITING):
                                s["state"] = st
                                break
                        r["error"], r["guide"] = error, guide
                    self.i["question"], self.i["pairing"] = None, None
                    self._promote_note()
            finally:
                self._let_sleep()
                self.busy_lock.release()

        threading.Thread(target=run, daemon=True, name="install").start()

    def cancel_install(self):
        with self.lock:
            r = self.i["run"]
            if r["running"]:
                r.update(running=False, progress=None, error="Install cancelled.")
                for s in r["steps"]:
                    if s["state"] in (ACTIVE, WAITING):
                        s["state"] = PENDING
                self._stop()
            self.i["pairing"] = None
            self._promote_note()
        self._close_questions()
        log("install: cancelled")

    def get_build(self, build, c, ios, blocked=""):
        """The IPA of one of SideInstaller's builds: the newest (or the version
        picked under Advanced), downloaded unless it's kept already. When the
        newest can't be asked for (GitHub blocked, or no internet), the copy
        kept from an earlier install is installed. `blocked`: what to do where
        GitHub is, when it isn't what an install here takes. (path, Release or
        None)"""
        self.mobile.require_internet("download")
        ios = ios or "27.0"
        self.status("Finding the newest %s" % catalog.name_of(build))
        release = c["version"]
        if release is None:
            try:
                release = catalog.latest(build, c["channel"], ios)
            except catalog.CatalogError as e:
                kept = catalog.kept_path(build, c["channel"])
                k = catalog.kept(kept)
                if k:
                    log("install: %s; installing the kept %s %s" % (e, catalog.name_of(build), k.get("version")))
                    return kept, None
                if catalog.BETA and build == catalog.SIDEINSTALLER:
                    raise Failure(str(e))
                entry = catalog.package(build)
                if entry is not None and entry["kind"] == "link":
                    raise Failure(str(e))
                raise Failure("%s Where GitHub is blocked: %s" % (e, blocked or (
                    # Its own connection takes no VPN, or the install waits for the user's: that one stays on.
                    "connect the VPN that reaches GitHub, and tap Install again."
                    if self.snapshot_device()["direct"] or self.pauses_for_vpn()
                    else "turn Loopback off, connect the VPN that reaches GitHub, and tap Install. siboot V gets %s "
                         "first, then asks for Loopback." % catalog.short_of(build))))
        dest = catalog.kept_path(build, c["channel"], c["version"].version if c["version"] else None)
        name = catalog.short_of(build)
        path = catalog.download(build, c["channel"], release, dest, self.downloading("%s · " % name))
        if catalog.is_own(build):
            self._package_icon(build, path)
        return path, release

    def _package_icon(self, build, ipa):
        """An own package's icon, from its IPA once downloaded, kept for
        the picker; none when the IPA holds no loose PNG icon. A link
        package's version is read out of the same IPA with it."""
        try:
            data, version = customize.ipa_icon_and_version(ipa)
            if data:
                state.write_private(catalog.package_icon_path(build), data)
            catalog.set_package_version(build, version)
        except Exception as e:
            log("install: no icon for %s (%s)" % (catalog.name_of(build), e))

    def fetch_package_icons(self, keys=None):
        """Icons for own packages that have none yet, read out
        of their IPA a piece at a time in the background (Ann): adding
        one, editing one onto a new source, and each start for the ones
        added before this existed. A link package's version rides along
        in the same reading, so one with an icon but no version yet is
        read too. The whole IPA is never downloaded for this; a failure
        leaves the placeholder, and the icon a later download extracts
        replaces whatever this found."""
        if keys is None:
            keys = [p["key"] for p in catalog.packages() if p["own"]]
        with self.lock:
            todo = [k for k in keys if k not in self._icon_fetching
                    and catalog.is_own(k) and self._package_needs_reading(k)]
            self._icon_fetching.update(todo)
        if not todo:
            return

        def fetch():
            for key in todo:
                try:
                    self._fetch_package_icon(key)
                finally:
                    with self.lock:
                        self._icon_fetching.discard(key)

        threading.Thread(target=fetch, daemon=True, name="package-icons").start()

    def _package_needs_reading(self, key):
        entry = catalog.package(key)
        return entry is not None and entry["own"] and \
            (not catalog.package_icon(key)
             or (entry["kind"] == "link" and not entry.get("version")))

    def _fetch_package_icon(self, key):
        tried = None
        while True:
            entry = catalog.package(key)
            if entry is None or not self._package_needs_reading(key):
                return
            source = (entry["kind"], entry["repo"], entry["url"],
                      entry["asset"], entry["nightly_asset"])
            if source == tried:
                return          # this source already failed; no retrying it
            tried = source
            try:
                release = catalog.latest(key, entry["channels"][0], self.this_ios()[0])
                with http.RangeFile(release.url, catalog.client(20)) as remote:
                    data, version = customize.ipa_icon_and_version(remote)
            except Exception as e:
                log("packages: no icon for %s (%s)" % (entry["name"], e))
                continue
            if not data and not version:
                log("packages: no icon for %s (no loose PNG icon in its IPA)" % entry["name"])
                continue
            if not data:
                log("packages: no icon for %s (no loose PNG icon in its IPA)" % entry["name"])
            # Only while it's still the same package from the same
            # source: an edit or a download that landed meanwhile wins
            # (an icon already there is never overwritten here).
            now = catalog.package(key)
            if now is not None and \
                    (now["kind"], now["repo"], now["url"], now["asset"], now["nightly_asset"]) == source:
                if data and not catalog.package_icon(key):
                    try:
                        state.write_private(catalog.package_icon_path(key), data)
                    except OSError as e:
                        log("packages: no icon for %s (%s)" % (entry["name"], e))
                catalog.set_package_version(key, version)

    def pauses_for_vpn(self):
        """Whether an install over Loopback waits for the user to switch VPNs
        (Settings › iPhone › Pause to switch VPNs). Not on mobile data alone,
        where Mobile Data Mode has its own steps, nor with an imported
        certificate, which needs nothing from Apple."""
        return (state.settings()["pause_for_vpn"] and not owncert.chosen() and not self.mobile.on and
                not netinfo.links().mobile_only)

    def wait_for_own_vpn(self):
        """For where Apple is only reached through another VPN: iOS runs one at
        a time, so an install that has what it needs from the iPhone for now
        waits here until the user turned theirs on in Loopback's place.
        Loopback is asked for again once there's a signed app to install
        (`_dial`). SideInstaller 2.7.0's (Engine.waitForOwnVPN)."""
        log("install: Pause to switch VPNs: done with this iPhone for now; waiting for Continue")
        self.set_step("signin", WAITING)
        back = "Come back to %s and tap Continue." % ashell.app_name()
        if not self.snapshot_device()["direct"]:
            back += " siboot V asks for Loopback again when it's time to install."
        if self.ask("guide", "Switch to your VPN",
                    "siboot V has what it needs from this iPhone for now. Next it signs in to Apple, downloads the app "
                    "and has Apple sign it.",
                    steps=["Turn on the VPN you reach Apple with. iOS turns Loopback off by itself.", back],
                    button="Continue") is not True:
            raise Cancelled("Install cancelled.")
        log("install: Pause to switch VPNs: going on with the sign-in, download and signing")
        self.set_step("signin", ACTIVE)

    def connection_first(self, record):
        """An install's first step with a pairing file that needs no VPN: Wi-Fi
        or Personal Hotspot on, or else the backup connection; its popup
        waits for one of them. Whether it opens is step 3's (`_dial`).
        On mobile data alone this step neither turns the hotspot on nor
        waits for Wi-Fi (Ann: opening it the moment Install is tapped is
        too early): the pairing file is local, so the hotspot -- turned
        on automatically, or asked for -- belongs to step 3, Open the
        device link, the first step that actually dials. `_dial` there
        asks, and cancelling it leaves the backup (or, with no backup,
        the Connect Wi-Fi wait) at that step instead. Ann: step 1's
        title becomes the connection this check found as soon as it
        finds it, not only once the run ends or is cancelled."""
        if session_mod.override_endpoint():
            self.set_network_title(False)
            return
        if self.direct_ready() or session_mod.direct_endpoints():
            self.set_network_title(True)
            return
        if netinfo.links().mobile_only and self.mobile.can_ask():
            # Ann: the header still said Wi-Fi direct after Wi-Fi was
            # turned off -- a running install doesn't refresh it, so this
            # check updates it: hotspot needed, until the bridge dials.
            self.note_reach(False)
            self.set_network_title(True)
            return
        backup = ways_of(record)["backup"]
        if backup and self.backup_on(tries=2):
            self.set_network_title(False)
            return
        ways = self.wait_for_way(record, [])
        # [] with mobile data alone: Wi-Fi went off under the popup, and
        # step 3 turns the hotspot on -- still the no-VPN route.
        self.set_network_title(bool(ways) or netinfo.links().mobile_only)

    def loopback_first(self, build, c):
        """An install's first step with any other pairing file, or before this
        iPhone paired with itself: Loopback on (WireGuard, or LocalDevVPN
        where it's still installed), and Wi-Fi with it. Where GitHub is
        blocked it's reached only through another VPN, and iOS runs one VPN
        at a time: while Loopback isn't on, the IPA is got first (step 5,
        early), then Loopback is asked for. That IPA, or None. Not where the
        install pauses to switch VPNs, which has its own time for it."""
        asked, early = False, None
        while True:
            why = self.note_route(session_mod.route())
            # On mobile data alone, step 3 asks whether to use Mobile Data Mode.
            if why is None or why == session_mod.MOBILE_DATA:
                self.set_network_title(False)
                return early
            if why in (session_mod.NO_VPN, session_mod.WIREGUARD_TAKEN) and not asked:
                asked = True
                if build != catalog.CUSTOM and not self.pauses_for_vpn():
                    # The IPA first, Loopback after: while it downloads
                    # that step spins and this one waits -- never two
                    # spinners (Ann).
                    self.set_step("network", WAITING)
                    self.set_step("download", ACTIVE)
                    with self.lock:
                        ios = self.i["device"]["ios"]
                    try:
                        early = self.get_build(build, c, ios)
                        self.set_step("download", DONE)
                    except Cancelled:
                        raise
                    except Exception as e:
                        # Tried again at step 5, once Loopback is on.
                        log("install: no download before Loopback: %s" % words(e))
                        self.set_step("download", PENDING)
                # Already waiting when the IPA came early; waiting for
                # the user either way once Loopback is asked for.
                self.set_step("network", WAITING)
                self.wait_for_loopback("Install cancelled.")
                self.set_step("network", ACTIVE)
                continue
            raise Failure(session_mod.route_message(why) or why, route_guide(why))

    def install_run(self, c, custom):
        build = c["build"]
        kept = self.customizer.kept(build)
        choices = kept.choices()
        if build == catalog.CUSTOM:
            made_for = custom["name"] or "The app", choices["minimum_os"] or custom.get("minimum_os") or ""
        else:
            made_for = catalog.name_of(build), str(catalog.minimum_ios(build) or "")
        # Until it's connected only the kernel tells this iPhone's iOS, sure in its first number alone.
        why = catalog.ios_problem(made_for[0], ashell.ios_text(), made_for[1], major=True)
        if why:
            raise Failure(why)
        # A package of the user's is known by what its IPA turns out to
        # be (read after the download, below), not by its list entry:
        # one that is SideStore gets SideStore's setup, any other is
        # signed as an imported IPA is.
        own = self.own_certificate(custom["recognized"] if build == catalog.CUSTOM else
                                   None if catalog.is_own(build) else build)
        known = custom["recognized"] if build == catalog.CUSTOM else \
            None if catalog.is_own(build) else build
        if own is None and anisette.local_enabled() and known in (
                catalog.SIDESTORE, catalog.LIVECONTAINER, catalog.MADEIRA):
            # A locally minted identity cannot travel (sign_in_handoff):
            # say so before anything is signed or installed, not after.
            if not self.confirm(
                    "Sign-in won't carry over",
                    "%s will ask you to sign in itself: anisette generated "
                    "on this iPhone can't be handed to it."
                    % catalog.NAMES[known], "Install"):
                raise Cancelled("Install cancelled.")
        record = flow.load_record()
        if record is None and not flow.can_self_pair():
            # Before anything about a network: which one it takes depends on the file.
            self.set_step("pair", ACTIVE)
            raise Failure(NEEDS_PAIRING_FILE % ashell.ios_text(), IMPORT_GUIDE)

        # 1 · Check the connection.
        self.set_step("network", ACTIVE)
        self.status("Checking the connection")
        early = None
        if flow.opens_directly(record) and verify.state_of(record, verify.LOCKDOWN) != verify.REFUSED:
            self.connection_first(record)
        elif record is not None and record.imported and not ways_of(record)["backup"] \
                and verify.REFUSED in verify.states(record).values():
            self.stop_not_this_iphone(record)
        else:
            early = self.loopback_first(build, c)
        self.set_step("network", DONE)

        # 2 · Get pairing file, 3 · Open the device link.
        paired_now = False
        while True:
            if flow.load_record() is None:
                if not flow.can_self_pair():
                    raise Failure(NEEDS_PAIRING_FILE % ashell.ios_text(), IMPORT_GUIDE)
                self.set_step("pair", WAITING)
                self.pair_now()
                paired_now = True
            self.set_step("pair", DONE)
            self.set_step("connect", ACTIVE)
            self.status("Opening the device link")
            # An iPhone paired just now starts its pairing service then: looked for again a few times.
            last = None
            for attempt in range(3 if paired_now else 1):
                if attempt:
                    time.sleep(3)
                    self.check_cancel()
                try:
                    s = self.device()
                    last = None
                    break
                except (session_mod.OpenError, NotPairedYet) as e:
                    last = e
            if last is None:
                session = s
                break
            if isinstance(last, session_mod.NotPaired) and not paired_now:
                record = flow.load_record()
                if record is not None and record.imported:
                    # Only an iPhone that pairs with itself gets past a refused file. One that
                    # needed no VPN isn't swapped for a pairing that does without a word.
                    if not flow.can_self_pair():
                        raise Failure(IMPORTED_REFUSED % record.imported, IMPORT_GUIDE)
                    if flow.opens_directly(record):
                        raise Failure(IMPORTED_REFUSED % record.imported, NEW_FILE_GUIDE)
                    log("install: the iPhone doesn't take the imported pairing file; pairing it with itself")
                    imported.clear()
                else:
                    log("install: the iPhone no longer takes the saved pairing; pairing again")
                    try:
                        os.remove(flow.record_path())
                    except OSError:
                        pass
                self.set_step("connect", PENDING)
                continue
            if isinstance(last, session_mod.LockdownClosed):
                raise Failure(str(last), IMPORT_GUIDE)
            if isinstance(last, (session_mod.NoRoute, session_mod.NoService)):
                raise Failure(str(last))
            raise Failure("Couldn't reach this iPhone (%s). %s" % (
                last, session_mod.OTHER_NETWORK if self.snapshot_device()["direct"] else
                "Check Loopback and try again."))
        with self.lock:
            devmode, ios = self.i["device"]["devmode"], self.i["device"]["ios"]
        if devmode is False:
            raise Failure(DEVMODE_OFF, {"title": "Turn on Developer Mode", "action": [
                "Show the Developer Mode entry", "devmode_show"], "steps": [
                "Turn on Settings › Privacy & Security › Developer Mode.",
                "The iPhone restarts. Unlock it and tap Turn On.",
                "Type sibootv in %s and install again." % ashell.app_name()]})
        why = catalog.ios_problem(made_for[0], ios, made_for[1])
        if why:
            raise Failure(why)
        if own is not None:
            own = self.own_certificate()        # now that it's known which iPhone this is
        self.set_step("connect", DONE)

        # 4 · Sign in to Apple ID.
        self.set_step("signin", ACTIVE)
        switched, apple, team = False, None, None
        if own is not None:
            log("install: signing with an imported certificate: no Apple ID sign-in")
        elif self.pauses_for_vpn():
            if getattr(session, "direct", None):
                log("install: Pause to switch VPNs: not needed, as this iPhone was reached with no VPN")
            else:
                self.wait_for_own_vpn()
                switched = True
        if own is None:
            self.mobile.require_internet("install")
            apple = self.apple()
            team = self.team(apple)
        self.set_step("signin", DONE)

        # 5 · Download (done already when it came before Loopback).
        self.set_step("download", ACTIVE)
        if build == catalog.CUSTOM:
            ipa, release = custom["path"], None
        elif early is not None:
            ipa, release = early
        else:
            ipa, release = self.get_build(build, c, ios)
        self.set_step("download", DONE)
        if catalog.is_own(build):
            peek = bundle.peek(ipa)
            names = bundle.names(ipa)
            known = catalog.recognize(peek.id, any(
                "/Frameworks/SideStoreApp.framework/" in n or "/Frameworks/SideStore.framework/" in n
                for n in names))
            why = catalog.ios_problem(peek.name, ios, choices["minimum_os"] or peek.minimum_os or "")
            if why:
                raise Failure(why)
            if own is not None and known == catalog.SIDESTORE and not own.signs_sidestore():
                raise Failure(SIDESTORE_NEEDS_GROUP, dict(SIGNING_GUIDE, steps=[
                    "In Tools › Certificates, pick your Apple ID.", "Then tap Install again."]))
            if own is None and anisette.local_enabled() and known in (
                    catalog.SIDESTORE, catalog.LIVECONTAINER, catalog.MADEIRA):
                if not self.confirm(
                        "Sign-in won't carry over",
                        "%s will ask you to sign in itself: anisette generated "
                        "on this iPhone can't be handed to it."
                        % catalog.NAMES[known], "Install"):
                    raise Cancelled("Install cancelled.")

        # 6 · Sign the app.
        self.set_step("sign", ACTIVE)
        record = flow.load_record()
        ctx = self.context(apple, team)
        try:
            sh = install.shared(ctx) if own is None else None
        except (install.InstallError, portal_mod.PortalError) as e:
            raise sign_failure(e)
        if build == catalog.CUSTOM:
            known = (custom or {}).get("recognized")
        # An app installed before under a reused App ID keeps that
        # identifier: signing it under its own again would take a new
        # place, or stop at the full ten, and land as a second app.
        reuse = ""
        if own is None and not choices["bundle_id"]:
            try:
                peek = bundle.peek(ipa)
            except Exception:
                peek = None     # signing reads it again and says what's wrong
            if peek is not None:
                reuse = next((e.bundle_id for e in install.installed()
                              if e.reused and e.original_id == peek.id and e.team == team.id
                              and any(a.identifier == e.bundle_id for a in sh.app_ids)), "")
        if known is None and own is None and not reuse:
            peek = bundle.peek(ipa)
            cost = install.app_id_cost(sh, choices["bundle_id"] or peek.id, team)
            # None left: no question here; signing stops at the full
            # ten and the reuse popup is the question (Ann).
            if cost and cost[1]:
                new, left, nxt = cost
                self.set_step("sign", WAITING)
                # Install takes a new place; a folded list under it
                # offers the uninstalled ones to reuse instead (Ann).
                pick = self.app_id_pick(sh, session, peek.name, new, left, nxt)
                if not pick:
                    raise Cancelled("Install cancelled.")
                if isinstance(pick, str):
                    reuse = pick
                self.set_step("sign", ACTIVE)
        try:
            prepared = install.sign(ctx, sh, ipa, known, record, kept, own, reuse)
        except install.OutOfAppIds as e:
            # Ann: no Report a problem and no Try again on this popup;
            # the list is in it, and Close ends the install.
            self.set_step("sign", WAITING)
            pick = self.reuse_pick(sh, session, e.frees)
            if not pick:
                raise Cancelled("Install cancelled.")
            self.set_step("sign", ACTIVE)
            try:
                prepared = install.sign(ctx, sh, ipa, known, record, kept, own, pick)
            except (install.InstallError, portal_mod.PortalError, bundle.BundleError, p12.P12Error) as e2:
                raise sign_failure(e2)
        except (install.InstallError, portal_mod.PortalError, bundle.BundleError, p12.P12Error) as e:
            raise sign_failure(e)
        self.set_step("sign", DONE)

        # 7 · Install.
        self.set_step("install", ACTIVE)
        try:
            self.check_cancel()
            if switched:
                log("install: Pause to switch VPNs: Apple's part is done; on to the install")
                self.status("Opening the device link")
                if not session_mod.vpn_up(tries=1, quiet=True):
                    self.drop_session()     # it went with Loopback
            # The tunnel may have closed since step 3 (another Wi-Fi, a-Shell stopped):
            # reused while it answers, else opened again, waiting for a connection if need be.
            try:
                session = self.device()
            except session_mod.OpenError as e:
                raise Failure("The connection to this iPhone was lost before installing: %s" % e)
            try:
                install.install(session, prepared, lambda stage, pct: self.progress(
                    "%s %d%%" % ("Uploading" if stage == "Uploading" else "Installing", pct), pct))
            except install.TooManyApps as e:
                raise Failure(str(e), TOO_MANY_APPS)
            except install.InstallError as e:
                raise Failure(str(e))
        finally:
            install.discard_signed()
        self.set_step("install", DONE)

        # 8 · Finish setup.
        self.set_step("finish", ACTIVE)
        self.status("Handing over the pairing")
        notes = []
        if prepared.build and record is not None:
            if own is not None:
                sign_in = None      # there's none to hand over
            elif prepared.build == catalog.SIDEINSTALLER:
                # SideInstaller takes the certificate alone, which needs no
                # anisette identity.
                sign_in = certificate_only(team.id, sh.cert)
            else:
                sign_in = self.sign_in_handoff(apple, team, sh.cert) if prepared.build in (
                    catalog.SIDESTORE, catalog.LIVECONTAINER, catalog.MADEIRA) else None
            signed = handoff.Signed(prepared.info, prepared.source,
                                    prepared.sidestore_executable or prepared.executable)
            try:
                if verify.REFUSED in verify.states(record).values():
                    raise Failure(NOT_THIS_IPHONE)
                notes += handoff.hand_over(session, prepared.build, prepared.bundle_id, record, signed,
                                           sign_in).notes
            except Exception as e:
                if prepared.build in (catalog.SIDESTORE, catalog.LIVECONTAINER):
                    raise Failure("%s is installed, but couldn't be given the pairing file (%s). Write it from "
                                  "Tools › Pairing." % (prepared.name, e))
                notes.append("Couldn't give %s the pairing file (%s)." % (prepared.name, e))
        if prepared.watch_apps:
            notes.append("Its Apple Watch app was left out: a sideloaded app can't put one on the Watch.")
        if build == catalog.CUSTOM:
            ipa = self.keep_custom(prepared)
        signed_by = own.id if own is not None else ""
        trust = all((e.team, e.signed_by) != (own.team if own else team.id, signed_by) for e in install.installed())
        if own is not None:
            # iOS checks a paid account's certificate by itself.
            trust = trust and own.needs_trust() and (own.developer() if own.kind == owncert.ENTERPRISE else True)
        install.remember(install.Installed(
            bundle_id=prepared.bundle_id, original_id=prepared.original_id, name=prepared.name,
            version=prepared.version, build=prepared.build or "",
            shown_version=prepared.shown_version if prepared.shown_version != prepared.version else "",
            channel=c["channel"], ipa=ipa, team=own.team if own else team.id, cert_serial=prepared.cert_serial,
            signed_by=signed_by, expires=prepared.expires, installed_at=install.now(),
            reused=prepared.reused))
        if catalog.is_own(build):
            catalog.set_package_bundle_id(build, prepared.original_id)
        try:
            kept.copy_to(customize.of_installed(prepared.bundle_id))
        except OSError as e:
            log("install: what was customized isn't kept for a refresh: %s" % e)
        with self.lock:
            self.i["apps"] = self.i["targets"] = self.i["jit_apps"] = None
            self._apple_changed()
        self.set_step("finish", DONE)
        if release is not None:
            log("install: %s %s installed as %s" % (catalog.name_of(build), release.version, prepared.bundle_id))
        lc_certificate = None
        if prepared.build in (catalog.LIVECONTAINER, catalog.LIVECONTAINER_ONLY) or prepared.original_id == "com.kdt.livecontainer":
            try:
                password = os.urandom(16).hex() if own else sh.cert.machine_id
                signer = (own.cert, own.key) if own else (sh.cert.der, sh.cert.key)
                lc_certificate = livecontainer_certificate_url(p12.pkcs12(*signer, password, "siboot"), password)
            except Exception as e:
                log("install: no certificate link for LiveContainer: %s" % e)
        self.notify_reschedule()
        return {"title": "%s is installed" % prepared.name, "notes": notes, "trust": trust,
                "open": catalog.URL_SCHEMES.get(prepared.build) if prepared.build else None,
                "lc_certificate": lc_certificate}

    # ------------------------------------------------------------ Tools

    def load_apps(self):
        """Tools › Sideloaded apps: apps installed with a profile, each with its
        profiles, the one that expires last first, and the profiles no app
        here runs on (`unused`). My apps shows the ones siboot installed
        (`by_siboot`), which can all be refreshed: a new profile needs no IPA,
        and signing again uses the one siboot kept."""
        s = self.device_for_tool()
        self.status("Reading the iPhone's apps and profiles")
        apps = services.installed_apps(s)
        try:
            profiles = [profile_facts(p) for p in install.profiles_on(s)]
        except Exception as e:
            log("apps: no profiles (%s)" % e)
            profiles = []
        profiles.sort(key=lambda p: -p["expires"])
        kept = install.installed()
        listed, used = [], []
        for a in apps:
            if a.get("ProfileValidated") is not True or _text(a, "SignerIdentity") == \
                    "Apple iPhone OS Application Signing":
                continue
            bid = _text(a, "CFBundleIdentifier")
            app_id = _text(a.get("Entitlements"), "application-identifier")
            own_profiles = [p for p in profiles if p["app_id"] and (
                p["app_id"] == app_id or p["app_id"].endswith("." + bid) or
                (p["app_id"].endswith("*") and app_id.startswith(p["app_id"][:-1])))]
            used += own_profiles
            expires = own_profiles[0]["expires"] if own_profiles else 0
            record = next((e for e in kept if e.bundle_id == bid), None)
            if record and record.signed_by and record.expires:
                expires = min(expires, record.expires)      # its certificate may run out before its profile
            version = _text(a, "CFBundleShortVersionString")
            # One changed on the Customize page isn't the version updates are compared with.
            own = record.version if record and record.shown_version == version else version
            rights = a.get("Entitlements") if isinstance(a.get("Entitlements"), dict) else {}
            source = "siboot" if record is not None else own_profiles[0]["source"] if own_profiles else \
                "testflight" if rights.get("beta-reports-active") is True else ""
            listed.append({"bundle_id": bid, "name": display_name(a), "version": version, "own_version": own,
                           "app_id": app_id, "expires": expires, "refreshable": record is not None,
                           "by_siboot": record is not None, "source": source,
                           "build": record.build if record else "",
                           "original_id": record.original_id if record else "",
                           "icon": customize.installed_icon(bid, record.ipa) if record else "",
                           "profiles": own_profiles})
        # An app deleted from the Home Screen is forgotten here too,
        # so its record leaves My apps and the reminders below.
        self.forget_gone([_text(a, "CFBundleIdentifier") for a in apps])
        kept = install.installed()
        listed.sort(key=lambda a: (a["expires"], a["name"]))
        # The device's own expiry is the true one (refreshed elsewhere,
        # say): write it back to the record the reminders read.
        changed = False
        for a in listed:
            record = next((e for e in kept if e.bundle_id == a["bundle_id"]), None)
            if record is not None and a["expires"] and record.expires != a["expires"]:
                record.expires, changed = a["expires"], True
        if changed:
            install.save(kept)
        # The version actually there likewise (updated elsewhere):
        # written back after the expiry save above, which would
        # otherwise overwrite it with the record as first read.
        self.sync_recorded_versions(
            [(_text(a, "CFBundleIdentifier"),
              _text(a, "CFBundleShortVersionString")) for a in apps])
        self._keep(apps=listed, unused=[p for p in profiles if p not in used])
        self.notify_reschedule()
        return ""

    def refresh(self, only=None):
        try:
            return self._refresh_all(only)
        finally:
            self.notify_reschedule()

    def _refresh_all(self, only=None):
        """Refreshes apps siboot installed: a new profile when it's signed with
        the certificate siboot signs with, else signed and installed again
        from the IPA it was installed from. Each with what signed it, an
        Apple ID or an imported certificate: its identifier depends on it. Only
        the Apple IDs' need Apple."""
        entries = [e for e in install.installed() if only is None or e.bundle_id == only]
        if not entries:
            raise Failure("siboot V didn't install this app, so it has no IPA to sign it again from." if only else
                          "siboot V hasn't installed an app yet: there's nothing to refresh.")
        session = self.device_for_tool()
        try:
            on_device = [_text(a, "CFBundleIdentifier") for a in services.installed_apps(session)]
        except Exception:
            on_device = []
        gone = self.forget_gone(on_device,
                                only={e.bundle_id for e in entries})
        if gone:
            entries = [e for e in entries if e.bundle_id not in gone]
        done, failed, resigned = [], [], []
        groups = self.signers(entries)
        for account, group in groups:
            try:
                if not self._refresh(account, group, done, failed, resigned):
                    break           # no connection to Apple, which the others need too
            except Cancelled:
                raise
            except gsa.LocalFailed:
                raise
            except Exception as why:
                if len(groups) == 1:
                    raise
                failed.append("%s: %s" % (", ".join(e.name for e in group), why))
        with self.lock:
            self._apple_changed()
        # Read again, so the list shows the new days.
        if not self.headless:
            try:
                self.load_apps()
            except Exception:
                with self.lock:
                    self.i["apps"] = None
        if not failed:
            if not done:
                return "Refreshed nothing."
            # Ann: say only which way it went, no names or reasons.
            return "Full refresh done." if resigned else "Quick refresh done."
        raise Failure("Refreshed %d of %d. %s" % (len(done), len(entries), " ".join(failed)))

    def signers(self, entries):
        """`entries` by what refreshes them, [(account, entries)]: an imported
        certificate (None), the Apple ID whose team signed the app, or the one
        in use when no saved one's did (SideInstaller has only that one)."""
        used, by_team = accounts.in_use(), {}
        for a in accounts.saved():
            team = saved_team(a.home)
            if team and (team[0] not in by_team or a.email == used.email):
                by_team[team[0]] = a
        groups = {}
        for e in entries:
            a = None if e.signed_by else by_team.get(e.team, used)
            groups.setdefault((not e.signed_by, a.home if a else ""), (a, []))[1].append(e)
        return [groups[k] for k in sorted(groups)]

    def _refresh(self, account, entries, done, failed, resigned):
        """Refreshes `entries`, which one Apple ID signed (or imported
        certificates did): the names of those that worked into `done`, those
        signed again (not just a new profile) into `resigned`, what became
        of the others into `failed`. False when Apple can't be reached
        any more."""
        ctx, sh = self.context(None, None), None
        if not entries[0].signed_by:
            self.mobile.require_internet("refresh")
            apple = self.apple(account)
            ctx = self.context(apple, self.team(apple))
            sh = install.shared(ctx)
        # As before an install's last steps: the tunnel may have closed meanwhile.
        session, record = self.device_for_tool(), flow.load_record()
        for entry in entries:
            self.status("Refreshing %s" % entry.name)
            try:
                own = self.signer_of(entry, ctx.udid) if entry.signed_by else None
                if own is None and entry.team not in ("", ctx.team.id):
                    # Signed for this one it would be another app, and take one of its App IDs.
                    raise Failure("it's signed for team %s. Add that team's Apple ID in Settings to refresh it, or "
                                  "install it again from the Install tab." % masked_team(entry.team))
                try:
                    expires = install.refresh_profile(ctx, session, sh, entry, own)
                except install.InstallError as why:
                    log("refresh: %s needs signing again: %s" % (entry.name, why))
                    if not os.path.isfile(entry.ipa):
                        raise Failure("%s: its IPA is gone; install it again from the Install tab" % entry.name)
                    try:
                        prepared = install.sign(ctx, sh, entry.ipa, catalog.from_key(entry.build), record,
                                                customize.of_installed(entry.bundle_id), own,
                                                entry.bundle_id if entry.reused and own is None else "")
                        if prepared.bundle_id != entry.bundle_id:
                            raise Failure("what signs it now would install it as another app (%s). Install it again "
                                          "from the Install tab" % prepared.bundle_id)
                        install.install(session, prepared, lambda stage, pct: self.progress(
                            "%s %d%%" % (stage, pct), pct))
                    finally:
                        install.discard_signed()
                    entry.cert_serial, entry.signed_by = prepared.cert_serial, own.id if own else ""
                    expires = prepared.expires
                    resigned.append(entry.name)
                entry.expires = expires
                done.append(entry.name)
                install.remember(entry)
            except Cancelled:
                raise
            except gsa.LocalFailed:
                raise           # the caller's popup asks about a server
            except portal_mod.Lost as e:
                failed.append(e.words(" while refreshing %s" % entry.name))
                return False
            except Exception as e:
                failed.append("%s: %s" % (entry.name, e))
        return True

    def signer_of(self, entry, udid):
        """The imported certificate that refreshes `entry`: the one it's signed
        with or, once that has run out or is gone, the one chosen in
        Settings."""
        try:
            return owncert.usable(entry.signed_by, udid)
        except owncert.CertificateError as e:
            other = owncert.chosen()
            if other in ("", entry.signed_by):
                raise
            log("refresh: %s: %s Signing it with the certificate chosen in Tools › Certificates" % (entry.name, e))
            return owncert.usable(other, udid)

    def delete_app(self, bundle_id):
        s = self.device_for_tool()
        self.status("Deleting the app")
        services.uninstall(s, bundle_id)
        install.save([e for e in install.installed() if e.bundle_id != bundle_id])
        customize.of_installed(bundle_id).forget()
        customize.forget_installed_icon(bundle_id)
        with self.lock:
            self.i["apps"] = None
        self.notify_reschedule()
        return "Deleted."

    def load_certs(self):
        """Tools › Certificates, by hand: the same list the portal
        counts, read and kept the same way, so opening either page
        quietly within five minutes doesn't ask Apple again."""
        apple = self.apple()
        team = self.team(apple)
        self.developer.read("certs", self.portal(apple), team, apple[1])
        return ""

    def use_certificate(self, data, password):
        """Tools › Certificates › Use SideStore's certificate: SideStore's
        answer (the .p12 it keeps) checked against the team's certificates,
        then signed with from now on once the user says yes, so on a free
        Apple ID siboot and SideStore stop revoking each other's."""
        key, refused = None, None
        try:
            key = p12.open_p12_trying(data, list(dict.fromkeys([password, ""])))[1]
        except p12.WrongPassword as e:
            refused = e
        apple = self.apple()
        team = self.team(apple)
        if key is None:
            key = self.sidestore_key(data, {password, ""}, apple, team, refused)
        self.status("Checking the certificate")
        cert = self.portal(apple).certificate_with_key(team.id, key)
        if cert is None:
            raise Failure("That certificate isn't on this Apple ID. It may be revoked, or SideStore may use another "
                          "Apple ID.")
        if not portal_mod.signs_with(key, apple[1].home) and not self.confirm(
                "Use SideStore's certificate?", "siboot V will sign with “%s” (…%s). Nothing is revoked."
                % (cert.name, cert.serial[-6:]), "Use it"):
            raise Failure("Nothing changed.")
        return self._sign_with(cert, key, apple[1].home)

    def open_certificate(self, data, password):
        """The key in a .p12 picked on the Certificates page (`data` in
        base64). Opened before Apple is asked anything, so a mistyped
        password is said while its popup is still there. With no password an
        export has the empty one, which is tried too."""
        try:
            raw = base64.b64decode(data or "", validate=True)
        except (ValueError, TypeError):
            raise Failure("The file wasn't received whole.")
        try:
            return p12.open_p12_trying(raw, list(dict.fromkeys([password, ""])))[1]
        except p12.WrongPassword:
            log("certs: the picked .p12 (%d bytes): wrong password" % len(raw))
            raise Failure("Wrong password. Nothing was changed.")
        except Exception as e:
            log("certs: the picked file (%d bytes): %s" % (len(raw), e))
            raise Failure(str(e) if isinstance(e, p12.P12Error) and str(e) != p12.NOT_P12 else
                          "That file isn't a .p12 certificate. Nothing was changed.")

    def import_certificate(self, key):
        """Tools › Certificates › Import certificate: signs with a .p12's
        certificate from now on, one exported on another iPhone or iPad say,
        once Apple lists it for this Apple ID. On a free one, neither device
        then has to revoke the other's (SideInstaller 2.7.0, its #222)."""
        apple = self.apple()
        team = self.team(apple)
        self.status("Checking the certificate")
        cert = self.portal(apple).certificate_with_key(team.id, key)
        if cert is None:
            raise Failure("That certificate isn't one of this Apple ID's: it has been revoked, or it belongs to "
                          "another Apple ID. Nothing was changed.")
        return self._sign_with(cert, key, apple[1].home)

    def _sign_with(self, cert, key, home):
        """Signs with `key`, Apple's `cert`, from now on, for the Apple ID in
        `home`. Nothing is revoked."""
        if portal_mod.signs_with(key, home):
            return "siboot V already uses “%s”." % cert.name
        self.check_cancel()
        portal_mod.use_key(key, home)
        log("certs: signing with %s (%s) from now on" % (cert.name, cert.serial))
        try:
            self.load_certs()
        except Exception:
            pass
        return "siboot V now signs with “%s”." % cert.name

    def sidestore_key(self, data, tried, apple, team, refused):
        """The key in SideStore's .p12 when neither the password SideStore
        sent nor the empty one opens it: SideStore 0.6.4 sends a certificate
        kept from 0.5.x with its machine identifier, while AltSign wrote it
        with the empty password, and other builds used the certificate's
        machine identifier or serial number. So each of the team's
        certificates' is tried, as SideStore does with its own archive
        (SideInstaller #130). The passwords never reach the log."""
        self.status("Opening SideStore's certificate")
        more = []
        for c in self.portal(apple).certificates(team.id):
            for k in ("machineId", "serialNumber", "serialNum"):
                v = c.get(k)
                if isinstance(v, str) and v and v not in tried:
                    tried.add(v)
                    more.append(v)
        try:
            _, key, _ = p12.open_p12_trying(data, more)
        except p12.WrongPassword:
            log("certs: SideStore's .p12 opened with none of %d passwords (%s)" % (len(tried), refused))
            raise Failure("SideStore's certificate didn't open: neither the password SideStore sent, nor the "
                          "empty one, nor any of this Apple ID's certificate IDs is its password.")
        log("certs: SideStore's .p12 opened with one of the team's certificate IDs")
        return key

    def revoke(self, serial):
        apple = self.apple()
        team = self.team(apple)
        self.status("Revoking")
        self.portal(apple).revoke(team.id, serial)
        log("certs: revoked …%s" % serial[-6:])
        try:
            self.load_certs()
        except Cancelled:
            raise
        except Exception as e:
            # Apple has revoked it: a list that can't be read again doesn't change that.
            log("certs: the list couldn't be read again after the revoke: %s" % e)
            with self.lock:
                if self.i["certs"] is not None:
                    self.i["certs"] = [c for c in self.i["certs"] if c["serial"] != serial]
            self.developer.remember()
        return "Revoked."

    def export_certificate(self, password):
        """The certificate siboot signs with, as a .p12 for another signer."""
        apple = self.apple()
        team = self.team(apple)
        cert = self.portal(apple).own_certificate(team.id)
        if cert is None:
            raise Failure("siboot V has no certificate on this Apple ID yet: install an app first, which makes it.")
        data = p12.pkcs12(cert.der, cert.key, password, "siboot")
        return {"name": "siboot %s.p12" % team.id, "data": base64.b64encode(data).decode(),
                "type": "application/x-pkcs12"}

    def load_targets(self):
        """Tools › Pairing: the installed apps that read a pairing file."""
        s = self.device_for_tool()
        self.status("Scanning the apps")
        # A LiveContainer siboot V installed on its own (no SideStore
        # inside) is left out: the table's LiveContainer entry writes into
        # the built-in SideStore's folder, which it hasn't got.
        standalone = {e.bundle_id for e in install.installed()
                      if e.build == catalog.LIVECONTAINER_ONLY}
        found = [(t, bid, shown) for t, bid, shown in handoff.match_targets(services.installed_apps(s))
                 if bid not in standalone]
        listed = [{"target": t.name, "bundle_id": bid, "name": shown, "copies": handoff.copies(shown, found) > 1}
                  for t, bid, shown in found]
        self._keep(targets=listed)
        return ""

    def write_pairing(self, only=None):
        s = self.device_for_tool()
        record = flow.load_record()
        if record is None:
            raise Failure(not_paired())
        if verify.REFUSED in verify.states(record).values():
            raise Failure(NOT_THIS_IPHONE)
        found = handoff.match_targets(services.installed_apps(s))
        written, failed = [], []
        for target, bid, shown in found:
            if only is not None and bid != only:
                continue
            # Installed more than once, each copy has its own container: its bundle ID tells it apart.
            title = "%s (%s)" % (shown, bid) if handoff.copies(shown, found) > 1 else shown
            self.status("Writing the pairing into %s" % title)
            try:
                handoff.write_into(s, target, bid, record)
                written.append(title)
            except Cancelled:
                raise
            except Exception as e:
                # The others get it all the same.
                log("pairing: couldn't write into %s: %s" % (title, words(e)))
                failed.append("%s: %s" % (title, words(e).rstrip(".")))
        if failed:
            raise Failure("Couldn't write into %s.%s" % (
                "; ".join(failed), " The pairing file went into %s." % ", ".join(written) if written else ""))
        if not written:
            raise Failure("None of your apps uses a pairing file.")
        return "Written to %s. Reopen %s to use it." % (", ".join(written), "it" if len(written) == 1 else "them")

    def export_pairing(self):
        """The pairing file as apps get it: siboot's own RemotePairing record,
        or the file imported, under its own name (as a .plist, which Files
        opens and siboot saves)."""
        record = flow.load_record()
        if record is None:
            raise Failure(not_paired())
        if verify.REFUSED in verify.states(record).values():
            raise Failure(NOT_THIS_IPHONE)
        name = "rp_pairing_file.plist"
        if record.imported:
            stem = os.path.splitext(os.path.basename(record.imported))[0] or "pairing_file"
            name = stem + ".plist"
        udid = verify.known_udid(record)
        return {"name": name, "type": "application/x-plist",
                "data": base64.b64encode(record.handed_over(udid)).decode()}

    def pop_import_notice(self):
        """What the page must pop up about the import just done, once."""
        notice, self.import_notice = getattr(self, "import_notice", None), None
        return notice

    def import_pairing(self, filename, data):
        """A pairing file picked in Files (the page sends it whole, in base64):
        checked against this iPhone before it replaces anything (Ann). A file
        whose UDID isn't this iPhone's is refused on the spot and the old
        pairing stays. Any other file is saved still to verify, then really
        connected with where the network allows: verified here, proved
        another iPhone's (the old pairing put back when there was one), or
        left still to verify when nothing could be proved. Its words for
        the page; `import_notice` says what to pop up."""
        if self.busy():
            raise Failure(BUSY)
        self.import_notice = None
        try:
            raw = base64.b64decode(data or "", validate=True)
        except (ValueError, TypeError):
            raise Failure("The file wasn't received whole.")
        try:
            candidate = imported.record_of(raw, filename)
        except Exception:
            candidate = None
        if candidate is None:
            log("pairing: %s isn't a pairing file (%d bytes)" % (os.path.basename(filename or ""), len(raw)))
            raise Failure(imported.not_a_pairing_file(os.path.basename(filename or "") or "配对文件"))
        k = imported.kind_of(raw)
        old = flow.load_record()
        known = verify.known_udid(old) or self.snapshot_device().get("udid") or ""
        norm = lambda u: re.sub(r"[^0-9A-Za-z]", "", u or "").upper()
        if known and k.udid and norm(k.udid) != norm(known):
            log("pairing: %s carries another iPhone's UDID; not imported" % candidate.imported)
            self.import_notice = {"kind": "not_this_iphone"}
            return NOT_THIS_IPHONE
        # The old pairing whole, to put back if this file proves another's.
        kept = {}
        for path in (flow.record_path(), imported.path(), imported.name_path()):
            try:
                with open(path, "rb") as f:
                    kept[path] = f.read()
            except OSError:
                kept[path] = None
        kept_verdicts = verify.raw()
        try:
            flow.import_file(raw, filename)
        except ValueError as e:
            raise Failure(str(e))
        record = flow.load_record()
        self.drop_session()
        session_mod.direct_ended(True)      # what didn't open with another file may with this one
        with self.lock:
            self.i["targets"] = self.i["apps"] = self.i["jit_apps"] = self.i["lc_apps"] = None
        self.refresh_device(record)
        # An imported file skips the pairing that has iOS ask for the local
        # network, which blocks a connection to this iPhone's own address
        # without it: ask now, in front, before verifying.
        try:
            flow.ask_local_network()
        except Exception:
            pass
        verdicts = self.verify_records(record)
        self.note_reach(bool(self.snapshot_device().get("vpn")))
        present = [v for v in verdicts.values() if v is not None]
        if verify.REFUSED in present and verify.VERIFIED not in present and old is not None:
            for path, data_kept in kept.items():
                if data_kept is None:
                    try:
                        os.remove(path)
                    except OSError:
                        pass
                else:
                    state.write_private(path, data_kept)
            verify.restore(kept_verdicts)
            self.refresh_device(old)
            self.note_reach(bool(self.snapshot_device().get("vpn")))
            self.import_notice = {"kind": "not_this_iphone"}
            said = NOT_THIS_IPHONE + " (the pairing before it is back)"
        elif verify.REFUSED in present:
            self.import_notice = {"kind": "not_this_iphone"}
            said = NOT_THIS_IPHONE
        else:
            said = None
        if said is not None:
            log("pairing: imported %s (%d bytes, %s record%s), lockdown=%s remote=%s, said: %s" % (
                record.imported, len(raw), k.records(),
                "s" if k.remote and k.lockdown else "",
                verdicts.get(verify.LOCKDOWN) or "none",
                verdicts.get(verify.REMOTE) or "none", said))
            return NOT_THIS_IPHONE
        # Ann: the toast only names what still needs doing, short, no
        # filename. A verified Lockdown record is enough: RemotePairing
        # still to verify is not mentioned (it verifies when Loopback
        # is really used).
        lockdown, remote = verdicts.get(verify.LOCKDOWN), verdicts.get(verify.REMOTE)
        if lockdown == verify.VERIFIED or (present and all(v == verify.VERIFIED for v in present)):
            said = "Pairing file verified and imported"
        elif lockdown == verify.PENDING and remote == verify.PENDING:
            said = "Pairing file imported, waiting to verify"
        elif lockdown == verify.PENDING and (remote == verify.VERIFIED
                                              or not session_mod.direct_endpoints()):
            said = "Lockdown needs Wi-Fi or Personal Hotspot to verify"
        elif lockdown == verify.PENDING:
            said = "Verification failed, try again later"
        else:
            said = "RemotePairing needs Loopback on to verify"
        # Ann: the log says what was imported, how each record verified,
        # and which toast the page showed -- one line, so a log alone
        # answers "did the reminder show".
        log("pairing: imported %s (%d bytes, %s record%s), lockdown=%s remote=%s, said: %s" % (
            record.imported, len(raw), k.records(),
            "s" if k.remote and k.lockdown else "",
            lockdown or "none", remote or "none", said))
        return said

    def pair_again(self):
        if not flow.can_self_pair():
            raise Failure(NEEDS_PAIRING_FILE % ashell.ios_text(), IMPORT_GUIDE)
        self.pairing_network()
        self.check_route()
        record = self.pair_now()
        return "Paired with %s." % record.peer.name

    def load_app_ids(self):
        """Tools › Entitlements: the team's App IDs."""
        try:
            apple = self.apple()
            team = self.team(apple)
        except Exception:
            target = self.developer._quota_target()
            if target is not None:
                self.developer.note_quota_failure(*target)
            raise
        self.developer.read("app_ids", self.portal(apple), team, apple[1])
        return ""

    def add_capabilities(self, app_id, capabilities):
        apple = self.apple()
        team = self.team(apple)
        p = self.portal(apple)
        try:
            listed, left = p.app_ids_and_room(team.id)
        except Exception:
            self.developer.note_quota_failure(apple[1], team)
            raise
        if team.free and left is None:
            left = max(portal_mod.FREE_APP_IDS - sum(
                1 for a in listed if not a.expires or a.expires > install.now()), 0)
        self.developer.note_quota(apple[1], team, left, listed)
        app = next((a for a in listed if a.id == app_id), None)
        if app is None:
            raise Failure("That App ID is gone.")
        ok, refused = [], []
        for cap in capabilities:
            self.status("Asking Apple for %s" % cap)
            try:
                p.add_capability(team.id, app, cap)
                ok.append(cap)
            except portal_mod.PortalError as e:
                refused.append(str(e))
        msg = "" if not ok else ("%s on for %s. The app gets it once it's signed and installed again (My apps › "
                                 "Refresh, or install it again)." % (", ".join(ok), app.identifier))
        if refused:
            msg = (msg + " " + " ".join(refused)).strip()
        if not ok:
            raise Failure(msg)
        with self.lock:
            self.i["portal"] = None
        return msg

    def _apple_changed(self):
        """What's listed from Apple isn't so any more (an install registers an
        App ID, another team has others): the last lists read for this Apple
        ID and team are shown meanwhile, and read again as their page opens.
        With the lock."""
        self.i["certs"] = self.i["app_ids"] = self.i["portal"] = self.i["quota"] = None
        self.developer.show_cached(stale=True)

    def load_jit_apps(self):
        """Tools › JIT: the apps that can be debugged (get-task-allow), with
        the script Auto picks for each."""
        s = self.device_for_tool()
        self.status("Reading the apps")
        listed = sorted(({"bundle_id": _text(a, "CFBundleIdentifier"), "name": display_name(a),
                          "jit_auto": jit.choose(display_name(a), _text(a, "CFBundleIdentifier"),
                                                 jit_requests_of(_text(a, "CFBundleIdentifier")), self.facts)}
                         for a in services.installed_apps(s)
                         if isinstance(a.get("Entitlements"), dict) and a["Entitlements"].get("get-task-allow") is True),
                        key=lambda a: a["name"])
        self._keep(jit_apps=listed, jit_txm=jit.has_txm(self.facts or {}))
        return ""

    def enable_jit(self, bundle_id, name, script=None):
        """JIT for an app: the developer disk image (once), then the app started
        under the debugger and served as StikDebug serves it (device/jit.py).
        `script`: the user's choice (`siboot openjit APP script`), else the
        one saved for the app (Tools › JIT), else Auto (`jit.choose`)."""
        chosen = script or state.settings()["jit_scripts"].get(bundle_id) or None
        s = self.jit_device()
        e = next((x for x in install.installed() if x.bundle_id == bundle_id), None)
        if e is not None and not e.jit_read and not chosen and os.path.isfile(e.ipa):
            # What Auto goes by when StikDebug's lists don't name the app: its code, read once.
            self.status("Reading %s" % name)
            try:
                found = sorted(bundle.jit_requests(e.ipa))
            except bundle.BundleError as err:
                log("jit: %s's code not read: %s" % (name, err))
            else:
                log("jit: %s asks for JIT as %s" % (name, " and ".join(found) or "no script"))
                saved = install.installed()
                for x in saved:
                    if x.bundle_id == bundle_id:
                        x.jit_requests, x.jit_read = found, True
                install.save(saved)
        script = jit.choose(name, bundle_id, jit_requests_of(bundle_id), self.facts, chosen)
        record = flow.load_record()
        # A served app's own tunnel goes through Mobile Data Mode too: on mobile
        # data alone, Airplane Mode is asked for again before it opens.
        return jit.enable(s, lambda: self._dial(record), bundle_id, name, self.status, script)

    def quit_jit(self, bundle_id):
        """Quits an app siboot serves, on that app's own tunnel: whatever task
        runs goes on."""
        for a in jit.sessions():
            if a.bundle_id == bundle_id:
                try:
                    a.quit()
                except Exception as e:
                    log("jit: couldn't quit %s: %s" % (a.name, e))
                    raise Failure("siboot V couldn't quit %s. Close it in the App Switcher." % a.name)

    def jit_device(self):
        return self.developer_device("JIT")

    def developer_device(self, what):
        """The iPhone's services with the developer disk image on it, which
        `what` needs (downloaded once, asked first)."""
        s, size = self.device_for_tool(), 0
        if not jit.ddi_installed(s):
            # iOS 26.4 and later take a cryptex; iOS 17 to 26.3 (an imported
            # pairing file) the personalized image (jit.uses_cryptex).
            kept = jit.ddi_kept(s)      # before the size is looked up, which keeps the manifest
            try:
                size = jit.ddi_download_size(sources.client(), s)
            except Exception:
                pass
            # Part of it may be missing: a download that was cancelled.
            if size > 0 or not kept:
                mb = " (%d MB)" % max(size // 1000000, 1) if size > 0 else ""
                if not self.confirm("Download the Developer Disk Image?", "%s needs it on this iPhone. siboot V "
                                    "downloads it once%s." % (what, mb), "Download"):
                    raise Cancelled("%s cancelled." % what)
            # Downloaded or not, Apple signs it for this iPhone.
            self.mobile.require_internet("disk image")
        if jit.ensure_ddi(s, sources.client(), self.progress, size):
            # debugserver appears with the image: RSD is asked again.
            s = self.services_again(s)
        return s

    def hand_over(self, s):
        """`s` is kept by another from here on (a location that's held): the
        next task opens a tunnel of its own."""
        with self.session_lock:
            if self.session is s:
                self.session = None

    def lc_id(self, s):
        """LiveContainer's identifier on the iPhone (the first one: its copies
        share its apps), else the one siboot installed."""
        ids = [_text(a, "CFBundleIdentifier") for a in services.installed_apps(s)]
        lc = next((i for i in ids if i.lower().startswith("com.kdt.livecontainer")), None) or next(
            (e.bundle_id for e in install.installed()
             if e.build in (catalog.LIVECONTAINER, catalog.LIVECONTAINER_ONLY)
             or e.original_id.lower().startswith("com.kdt.livecontainer")), None)
        if lc is None:
            raise Failure("LiveContainer isn't on this iPhone: install it from the Install tab first.")
        return lc

    def load_lc_apps(self):
        """Tools › JIT › In LiveContainer: LiveContainer's apps, read in its
        own Documents (lcapps.py), kept for `siboot openjit lc`."""
        s = self.device_for_tool()
        lc = self.lc_id(s)
        self.status("Reading LiveContainer")
        afc = services.app_container(s, lc, False)
        try:
            apps = lcapps.read(afc)
        finally:
            afc.close()
        lcapps.save(lc, apps)
        self._keep(lc_apps=apps, jit_txm=jit.has_txm(self.facts or {}))
        log("livecontainer: %d app(s) in %s" % (len(apps), lc))
        return ""

    def enable_jit_lc(self, bundle_id, script=None):
        """JIT for an app inside LiveContainer, in one tap: LiveContainer
        started under the debugger with the app as its `selected` one, as its
        own JIT launch does (lcapps.py), served as StikDebug serves it.
        `script`: the user's choice (`siboot openjit lc APP script`), else the
        one saved for the app (Tools › JIT: "lc:" and its identifier), else
        LiveContainer's (Universal: its apps ask through its process)."""
        s = self.jit_device()
        lc = self.lc_id(s)
        before = (lcapps.saved() or {"apps": []})["apps"]
        self.status("Reading LiveContainer")
        afc = services.app_container(s, lc, False)
        try:
            a = lcapps.find(afc, bundle_id, before)
            if a is not None:
                lcapps.give_container(afc, a["folder"], a["bundle_id"])
        finally:
            afc.close()
        if a is None:
            raise Failure("LiveContainer doesn't have %s, or hides or locks it." % bundle_id.strip())
        chosen = script or state.settings()["jit_scripts"].get(lcapps.PREFIX + a["bundle_id"]) or None
        script = jit.choose(a["name"], lc, [], self.facts, chosen)
        record = flow.load_record()
        return jit.enable(s, lambda: self._dial(record), lc, a["name"], self.status, script,
                          ["-selected", a["folder"]])

    def services_again(self, s):
        """The device's services once the disk image is on. In Mobile Data
        Mode RSD is asked through the tunnel open, since a new tunnel needs
        Airplane Mode again; otherwise, or when that doesn't list
        debugserver, a new session is opened."""
        if self.mobile.on:
            try:
                s.discover()
                if jit.DEBUG_PROXY in s.services:
                    log("jit: RSD asked again through the open tunnel")
                    return s
                log("jit: RSD asked again lists no debugserver; opening a new tunnel")
            except session_mod.OpenError as e:
                log("jit: RSD asked again through the open tunnel: %s; opening a new tunnel" % e)
        self.drop_session()
        return self.device_for_tool()

    def refresh_catalog(self):
        with self.lock:
            if self.i["refreshing"]:
                return
            self.i["refreshing"] = True

        def fetch():
            try:
                listed, kept = sources.refresh()
            except Exception as e:
                log("sources: the refresh failed: %s" % e)
                listed, kept = self.i["catalog"], sources.sources()
            with self.lock:
                self.i["catalog"], self.i["sources"], self.i["refreshing"] = listed, kept, False

        threading.Thread(target=fetch, daemon=True, name="sources").start()

    def ignore_update(self, key, version):
        """Tools > Sources: this version's update card goes away; the app's
        row keeps its Update tag and a newer version is offered again."""
        if key and version:
            ignored = dict(state.settings()["ignored_updates"])
            ignored[key] = version
            state.save_settings({"ignored_updates": ignored})

    def add_source(self, url):
        url = sources.link_of(url)
        if url is None:
            raise Failure("That isn't a source link. Paste the whole https:// address of the source.")
        listed = sources.sources()
        if any(s["url"] == url for s in listed):
            raise Failure("You already have that source.")
        listed.append({"url": url, "name": catalog.host_of(url), "error": ""})
        sources.save_sources(listed)
        with self.lock:
            self.i["sources"] = sources.sources()
        self.refresh_catalog()

    def remove_source(self, url):
        sources.save_sources([s for s in sources.sources() if s["url"] != url])
        with self.lock:
            self.i["sources"] = sources.sources()
        self.refresh_catalog()

    def _source_app(self, key):
        with self.lock:
            app = next((a for a in self.i["catalog"] if a["key"] == key), None)
        if app is None:
            raise Failure("That app is no longer listed.")
        return app

    def add_source_to_install(self, key):
        """Tools › Sources › an app › Add to Install (Ann): its GitHub
        repository joins the install list at once, stable and nightly
        found there; already there, it is simply picked."""
        app = self._source_app(key)
        try:
            found = catalog.add_from_source(
                app["name"], app["bundle_id"], [v.get("url") for v in app["versions"]])
        except catalog.CatalogError as e:
            raise Failure(str(e))
        if found is None:
            raise Failure("This app's source doesn't say its GitHub repository, "
                          "so it can't be added as a repository.")
        entry, added = found
        with self.lock:
            self.i["choice"] = {"build": entry["key"],
                                "channel": catalog.STABLE if catalog.STABLE in entry["channels"]
                                else entry["channels"][0], "version": None}
            self.i["versions"] = None
            self.i["latest"] = None
            if not self.i["run"]["running"]:
                self.i["run"] = self._run(entry["key"])
        if entry["own"]:
            self.fetch_package_icons([entry["key"]])
        if added:
            self._refresh_package_releases(catalog.packages(), only={entry["key"]})
        return ("Added %s to Install." if added else "%s is already on Install.") % entry["name"]

    def source_history(self, key):
        """An app's versions but the ones offered, and what's new in each, for
        its page."""
        return sources.history(self._source_app(key), *self.this_ios())

    def source_download(self, key, url):
        """Downloads a source's version, then sets it up as Custom for the
        Install tab, as SideInstaller installs a source's app. Not one this
        iPhone's iOS can't run."""
        app = self._source_app(key)
        v = next((v for v in app["versions"] if v["url"] == url), None)
        if v is None:
            raise Failure("That version is no longer listed.")
        ios, major = self.this_ios()
        why = catalog.ios_problem("%s %s" % (app["name"], v["version"]), ios, v.get("min_os"), v.get("max_os"), major)
        if why:
            raise Failure(why)
        self._downloaded_custom(v["url"], v.get("sha256") or "", origin="source")
        return "%s %s is ready to install." % (app["name"], v["version"])

    # ------------------------------------------------------------ Settings

    def sign_out(self, email=""):
        """The Apple ID in use, or another saved one. Not while something
        works with it. What a cancelled task still brings is dropped (`_keep`,
        `_signed_in`)."""
        with self.lock:
            if self.working():
                raise Failure(BUSY)
            account = accounts.find(email) if email else accounts.in_use()
            self.developer.cancel_quota()
            self.apple_pair = None
            accounts.forget(account.home if account else "")
            self._show_accounts()
            self._apple_changed()
        self.check_quota()   # whoever is in use now, if anyone

    def set_anisette_client(self, fields):
        """Settings › Anisette server › Client config. As another device to
        Apple, siboot has to sign in again: the saved sign-in is the last
        one's."""
        with self.lock:
            if self.working():
                raise Failure(BUSY)
            another = anisette.configure(fields)
            self.apple_pair = None
            again = another and any(a.signed_in() for a in accounts.saved())
            for a in accounts.saved() if another else ():
                gsa.forget_session(a.home)
        return "Saved. siboot V signs in again with it, so it asks for your password next time." if again else "Saved."

    # Unfolding Settings › Anisette server asks each server whether it
    # answers (anisette.probe), all at once; unfolding again within five
    # minutes shows that answer instead of asking again (Ann). "Check
    # again" asks at once. While anisette is generated on this iPhone
    # nothing is asked and no state is shown.
    ANI_PROBE_EVERY = 300

    def probe_anisette(self, force=False):
        if anisette.local_enabled():
            return
        picked = anisette.chosen()
        servers = list(anisette.SERVERS) + ([picked] if picked and picked not in anisette.SERVERS else [])
        with self.lock:
            cur = self.i["anisette_probe"]
            if cur and cur["checking"]:
                return
            if (cur and not force and cur["servers"] == servers
                    and time.monotonic() - cur["at"] < self.ANI_PROBE_EVERY):
                return
            run = {"checking": True, "results": {}, "servers": servers, "at": 0}
            self.i["anisette_probe"] = run

        def ask(server):
            ms = anisette.probe(server)
            with self.lock:
                if self.i["anisette_probe"] is run:
                    run["results"][server] = ms

        def all_asked():
            threads = [threading.Thread(target=ask, args=(s,), daemon=True, name="ani-probe")
                       for s in servers]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            with self.lock:
                if self.i["anisette_probe"] is run:
                    run["checking"] = False
                    run["at"] = time.monotonic()

        threading.Thread(target=all_asked, daemon=True, name="ani-probes").start()

    def anisette_server_info(self):
        """What the anisette server says it is, for the client config: the one
        picked, else the one siboot signed in through, else Auto's first that
        answers."""
        used = accounts.in_use()
        picked, route = anisette.chosen(), gsa.saved_route(used.home if used else "")
        servers = [picked] if picked else list(dict.fromkeys(([route[0]] if route else []) + anisette.SERVERS))[:3]
        for server in servers:
            try:
                info = anisette.advertised(gsa.http_client(), server)
            except anisette.AnisetteError as e:
                log("anisette: %s" % e)
                failed = e
                continue
            return {"server": gsa.host_of(server), "fields": {"clientInfo": info["client_info"].strip(),
                                                              "userAgent": info["user_agent"].strip()}}
        raise Failure("The anisette server didn't say: %s" % failed)

    def forget_pairing(self):
        self.drop_session()
        flow.forget()
        session_mod.direct_ended(True)
        try:
            os.remove(state.path(lcapps.SAVED))
        except OSError:
            pass
        with self.lock:
            self.i["device"] = device_of(None)
            self.i["targets"] = self.i["apps"] = self.i["jit_apps"] = self.i["lc_apps"] = None
        self.check_network()

    def developer_mode(self, turn_on):
        s = self.device_for_tool()
        dm = services.developer_mode(s)
        if isinstance(dm, bool):
            with self.lock:
                self.i["device"]["devmode"] = dm
        if dm is True:
            return "Developer Mode is already on."
        try:
            services.developer_mode_request(s, services.TURN_ON_DEVELOPER_MODE if turn_on
                                            else services.SHOW_DEVELOPER_MODE)
        except services.ServiceError as e:
            if turn_on:
                raise Failure("iOS only allows this without a passcode (%s). Show it in Settings instead." % e)
            raise
        if turn_on:
            return ""
        return "Developer Mode is now in Settings › Privacy & Security."

    def find_crashes(self):
        """Settings › Report a problem: the newest crash logs of the apps
        siboot installs, and of a-Shell."""
        s = self.device_for_tool()
        self.status("Looking for crash logs")
        found = [report.crash(path, data) for path, data in services.crash_reports(s, report.pick)]
        log("report: %d crash log(s) on this iPhone from the last %d days" % (len(found), report.DAYS))
        self.crashes = found
        self._keep(crashes=[{k: c[k] for k in ("name", "app", "date")} for c in found])
        return "" if found else "No crash logs from the last %d days." % report.DAYS

    def report(self, description, without=()):
        """The report as it stands, with the crash logs not in `without`."""
        return report.Report(self, description, [c for c in self.crashes if c["name"] not in without])

    def look_for_update(self):
        """The Install tab's banner, when a newer siboot is published
        (SideInstaller's UpdateChecker): looked for at each start."""
        def look():
            found = update.newer()
            if found:
                log("update: siboot V %s is published" % found)
                with self.lock:
                    self.i["update"] = found

        threading.Thread(target=look, daemon=True, name="update").start()

    def dismiss_update(self):
        with self.lock:
            self.i["update"] = None

    def update_siboot(self):
        """About › Check for updates: the published build in place of this
        one, then siboot starts again into it at the same address (the page
        reloads by itself)."""
        version = update.run(self.status)
        if version is None:
            return "siboot V %s is the newest." % VERSION

        def restart():
            time.sleep(1.5)     # time for the page to see the task's end
            log("update: %s is in place; starting it" % version)
            if self.on_updated:
                self.on_updated()

        threading.Thread(target=restart, daemon=True).start()
        return "Updated to %s. siboot V starts again; this page reloads by itself." % version

    def restart_siboot(self):
        """The quit popup's Restart: siboot starts again as it is, the way
        it does into a new build after an update (main.RESTART)."""
        if self.working():
            raise Failure(BUSY)
        if not self.on_restart:
            raise Failure("siboot V can't restart from here.")
        log("restart from the page")
        threading.Thread(target=lambda: (time.sleep(0.3), self.on_restart()), daemon=True).start()

    def open_app(self, url):
        """Hands an app's URL to iOS (a-Shell's `openurl`): whether it opened."""
        opened = ashell.open_url(url, lambda: self.hidden_at)
        log("open: %s %s" % (url.split("?")[0], "opened" if opened else "not opened"))
        return opened

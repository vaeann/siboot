"""Tools › Side by Side: an app for someone else's iPhone on the same Wi-Fi
network, SideInstaller's (SideBySideView.swift): SideInstaller, SideStore,
LiveContainer + SideStore, AltStore or an IPA of the user's, paired, signed,
installed and set up from this one.

1. Pair. At their iPhone's address, when it's known, its lockdownd shows the
   Trust prompt a computer gets (pairing/trust.py). iOS 27's pairs over USB
   alone, so that iPhone pairs from its own Settings instead, as this one does
   with itself: siboot shows itself to it (flow.run_theirs), it types the code
   shown here, and it's reached at the address it paired from. With no address
   that's the one way.
2. Sign in, download, sign and install, as an install here does, for their
   iPhone's UDID and through a tunnel over the network, with no VPN.
3. The app gets the pairing file (handoff.py), so it opens ready to use.

Nothing of theirs stays. The pairing is in memory alone, and someone else's
Apple ID signs in from a folder of its own, with a signing key and an anisette
identity made for it there. All of it is kept while a run that stopped may be
tried again, and forgotten once the app is on their iPhone, or with Clear. A
folder left by a siboot that was closed meanwhile goes at the next start
(`sweep`). An Apple ID saved in siboot signs as it always does; its
certificate, private key included, isn't handed to the app on their iPhone.

Never run between two iPhones yet, nor was SideInstaller's."""

import os
import threading
import time

from . import app as app_mod, ashell, catalog, handoff, install, state
from .apple import accounts, portal as portal_mod
from .device import lockdown, services, session as session_mod
from .log import line as log
from .pairing import flow, netinfo, trust
from .sign import bundle, p12

TITLE = "Side by Side"
APPS = (catalog.SIDEINSTALLER, catalog.SIDESTORE, catalog.LIVECONTAINER, catalog.ALTSTORE, catalog.CUSTOM)


def apps():
    """What can go on their iPhone: the built-in ones Side by Side sets
    up, packages of the user's, and an IPA of theirs -- the visible
    install list, without LiveContainer alone or Madeira."""
    return [b["key"] for b in catalog.visible_packages()
            if b["key"] in APPS or not b["builtin"]]
STEPS = ("pair", "signin", "download", "sign", "install", "finish")
FOLDER = "side-by-side"
# The name apps show a handed-over pairing file under, as SideInstaller's does.
RECORD_NAME = "SideBySide.plist"
# What their iPhone has to do now: pair from its Settings, or tap Trust.
SETTINGS, TRUST, LOCKED = "settings", "trust", "locked"
# An iPhone paired just now starts its pairing service then: looked for again.
TRIES, BETWEEN = 3, 3
# With no address, an iPhone that hasn't connected after this long likely doesn't see siboot (ways.THEIRS): the page
# says to type its address.
UNSEEN = 45

WIFI_OFF = "Wi-Fi is off. Both iPhones have to be on the same Wi-Fi network for this to work."
NOT_AN_ADDRESS = "“%s” isn't an IPv4 address. It should look like 192.168.1.42."
OWN_ADDRESS = ("%s is an address this iPhone already holds. Side by Side installs onto someone else's iPhone, so use "
               "theirs. To install on this one, use the Install tab.")
THIS_ONE = ("The iPhone that paired was this one. Pair from their iPhone's Settings instead. To install on this "
            "iPhone, use the Install tab.")
DECLINED = "They tapped “Don't Trust” on their iPhone. Start again, and have them tap Trust."
UNREACHABLE = ("Couldn't reach their iPhone at %s. Check that both iPhones are on the same Wi-Fi network, and that Local "
               "Network is on for %s in this iPhone's Settings. Guest and public networks often keep devices from "
               "reaching each other.")
UNREACHABLE_TYPED = ("Couldn't reach their iPhone at %s. Check the address (Settings › Wi-Fi › ⓘ on their iPhone), that "
                     "both iPhones are on the same Wi-Fi network, and that Local Network is on for %s in this iPhone's "
                     "Settings. Guest and public networks often keep devices from reaching each other.")
REFUSED = ("Their iPhone at %s refused the connection. It only accepts one while Developer Mode is on, and iOS asks to "
           "confirm Developer Mode again after every restart: on their iPhone, turn it on under Settings › Privacy & "
           "Security › Developer Mode, then try again.")
NO_LINK = "The link to their iPhone didn't come up: %s"
DEVMODE_OFF = ("Developer Mode is off on their iPhone, and the app won't open without it. Turn it on under Settings › "
               "Privacy & Security › Developer Mode, then try again.")
NOT_FOR_IT = ("Their iPhone runs iOS %s. From iOS 26.4 on, %s can't use the pairing their iPhone gives over Wi-Fi. iOS "
              "27 pairs from its own Settings instead, which works: update their iPhone, then try again.")
THREE_APPS = ("Their iPhone already has three apps signed with a free Apple ID, the most iOS allows, counting expired "
              "ones. They need to delete one, then you can try again.")
NOT_SET_UP = ("%s is on their iPhone, but its pairing file couldn't be added (%s). Run Side by Side again, or import a "
              "pairing file in %s.")

LOOPBACK = ("Get WireGuard from the App Store and add Loopback from sideinstaller.net/loopback. In SideStore's settings, "
            "turn on EMProxy (WireGuard) Server: SideStore works through it.")


class SideError(Exception):
    pass


def sweep():
    """The folders of other people's sign-ins a closed siboot left."""
    state.remove_tree(state.path(FOLDER))


def titles(build):
    name = catalog.name_of(build)
    return {"pair": "Pair with their iPhone", "signin": "Sign in to Apple ID",
            "download": "Use your imported IPA" if build == catalog.CUSTOM else "Download %s" % name,
            "sign": "Sign the app", "install": "Install on their iPhone", "finish": "Finish setup"}


def finish_steps(known, name, left_out, pairs_itself, loopback):
    """What's left on their iPhone: trusting the Apple ID, then what the app
    needs before it's ready. `known`: which of siboot's builds it is, or
    None; `loopback`: SideInstaller got a pairing that opens through it
    alone."""
    out = ["On their iPhone: Settings › General › VPN & Device Management.",
           "Tap the Apple ID under “Developer App”, then tap Trust."]
    if known == catalog.SIDEINSTALLER and left_out:
        return out + ["Open SideInstaller and import a pairing file made on a computer."]
    if known == catalog.SIDEINSTALLER:
        return out + ["Get WireGuard from the App Store and add Loopback from sideinstaller.net/loopback: SideInstaller "
                      "connects through it." if loopback else
                      "Keep their iPhone on Wi-Fi: SideInstaller works over it.",
                      "Open SideInstaller. Its pairing file is already in place."]
    if known == catalog.SIDESTORE:
        return out + [LOOPBACK, "Open SideStore and sign in with the same Apple ID. Its pairing file is already in place."]
    if known == catalog.LIVECONTAINER:
        return out + [LOOPBACK, "Open LiveContainer, go to its Settings tab, and tap “Import Certificate From SideStore”."]
    if known == catalog.ALTSTORE:
        return out + ["Open AltStore and sign in with the same Apple ID.",
                      "To install and refresh apps without a computer, tap “Set up Remote AltServer” in AltStore's "
                      "Settings" + (" and follow its steps." if pairs_itself else
                                    ". Its pairing file is already in place, so the setup skips pairing.")]
    return out + ["Open %s." % name]


class SideBySide:
    def __init__(self, app):
        self.app = app
        saved = state.settings()["side_app"]
        self.build = saved if saved in apps() and saved != catalog.CUSTOM else apps()[0]
        self.channel = catalog.STABLE
        self.by_ip, self.ip = True, ""
        self.own_account = False        # signed with the Apple ID in use here, not theirs
        self.run = self._fresh()
        # What a run that stopped leaves for the next one, until it's forgotten (`_forget`).
        self.record, self.address = None, ""    # the pairing with their iPhone, and where that was reached
        self.apple, self.home = None, ""        # someone else's sign-in: (GrandSlam, Account), and its folder

    # ------------------------------------------------------------ the page

    @staticmethod
    def _fresh(build="", name="", known=None):
        steps = [k for k in STEPS if known or catalog.is_user(build) or k != "finish"] if build else []
        return {"app": build, "name": name, "steps": [{"key": k, "title": titles(build)[k], "state": app_mod.PENDING}
                                                      for k in steps],
                "their": "", "asks": "", "code": None, "left": None, "unseen": False, "error": "", "advice": [],
                "done": None}

    def shown(self):
        """What the page shows of it, with the app's lock."""
        return {"app": self.build if self.build in apps() else apps()[0], "apps": apps(),
                "channel": self.channel, "by_ip": self.by_ip, "ip": self.ip,
                "own_account": self.own_account,
                "run": dict(self.run, steps=[dict(s) for s in self.run["steps"]]),
                "paired": self.record is not None, "signed_in": self.apple[1].email if self.apple is not None else ""}

    def choose(self, r):
        """What was picked on the page: the keys it sends."""
        with self.app.lock:
            if r.get("app") in apps():
                self.build = r["app"]
                if self.build != catalog.CUSTOM:        # that IPA may be gone by the next start
                    state.save_settings({"side_app": self.build})
            if r.get("channel") in (catalog.STABLE, catalog.NIGHTLY):
                self.channel = r["channel"]
            for k in ("by_ip", "own_account"):
                if isinstance(r.get(k), bool):
                    setattr(self, k, r[k])
            if isinstance(r.get("ip"), str):
                self.ip = r["ip"].strip()[:40]

    def look(self):
        """What the page says of the network as it opens."""
        links = netinfo.links()
        ways = [a for iface, a in netinfo.direct_addresses() if not iface.startswith("bridge")]
        return {"wifi": links.wifi or not links.known, "here": ways[0] if ways else ""}

    def again(self):
        """Back to the choices: they stay, and so does what a stopped run
        left for the next."""
        with self.app.lock:
            self.run = self._fresh()
            t = self.app.i["task"]
            if t and t["tool"] == "side" and not t["running"]:
                self.app.i["task"] = None

    def clear(self):
        """Clear their details."""
        if self.app.busy():         # a cancelled run that hasn't stopped yet too: it may still sign in
            raise SideError(app_mod.BUSY)
        self._forget()
        with self.app.lock:
            self.by_ip, self.own_account = True, False
        self.again()
        return "Cleared."

    def start(self, r):
        """Starts a run with what the page shows (`choose`), once what can be
        checked before it is."""
        self.choose(r)
        with self.app.lock:
            build, custom = self.build if self.build in apps() else apps()[0], self.app.i["custom"]
            channel = self.channel if self.channel in catalog.channels(build) else catalog.channels(build)[0]
            typed = state.ipv4(self.ip) if self.by_ip else ""
            if build == catalog.CUSTOM and (custom is None or not os.path.isfile(custom["path"])):
                raise SideError("Choose an IPA first.")
            if self.by_ip and not typed:
                raise SideError(NOT_AN_ADDRESS % self.ip if self.ip else "Type their iPhone's IP address.")
        if typed and netinfo.is_own(typed):
            raise SideError(OWN_ADDRESS % typed)
        links = netinfo.links()
        if links.known and not links.wifi:
            raise SideError(WIFI_OFF)
        account = accounts.in_use() if self.own_account else None
        name = custom["name"] if build == catalog.CUSTOM else catalog.name_of(build)
        known = custom["recognized"] if build == catalog.CUSTOM else \
            None if catalog.is_user(build) else build
        run = self._fresh(build, name, known)

        def job(app):
            return self._run(run, build, channel, custom, known, typed, account)

        with self.app.lock:
            if not self.app.spawn_task("side", TITLE, job):
                return False
            self.run = run
        return True

    # ------------------------------------------------------------ the run

    def _run(self, run, *args):
        try:
            return self._install(run, *args)
        except BaseException as e:
            stopped = isinstance(e, app_mod.Cancelled)
            guide = getattr(e, "guide", None) or {}
            with self.app.lock:
                run.update(error=app_mod.words(e), advice=guide.get("steps") or [])
                for s in run["steps"]:
                    if s["state"] in (app_mod.ACTIVE, app_mod.WAITING):
                        s["state"] = app_mod.PENDING if stopped else app_mod.FAILED
            raise
        finally:
            with self.app.lock:
                run.update(asks="", code=None, left=None, unseen=False)

    def _step(self, run, key, st):
        with self.app.lock:
            for s in run["steps"]:
                if s["key"] == key:
                    s["state"] = st

    def _asks(self, run, what, **more):
        """What their iPhone has to do now, on the page: "" for nothing."""
        with self.app.lock:
            run.update(dict({"asks": what, "code": None, "left": None, "unseen": False}, **more))
        self._step(run, "pair", app_mod.WAITING if what else app_mod.ACTIVE)

    def _keep(self, **what):
        """Keeps something for the next run, unless this one was cancelled:
        their details may be cleared by now."""
        with self.app.lock:
            self.app.check_cancel()
            for k, v in what.items():
                setattr(self, k, v)

    def _install(self, run, build, channel, custom, known, typed, account):
        app, session, name = self.app, None, run["name"]
        step = lambda key, st: self._step(run, key, st)
        log("side by side: installing %s onto %s" % (
            "an imported IPA%s" % (", set up as %s" % catalog.name_of(known) if known else "") if build == catalog.CUSTOM
            else "%s (%s)" % (name, channel), "their iPhone at %s" % (typed or self.address) if typed or self.address
            else "the iPhone that pairs from its Settings"))
        try:
            # 1 · Pair with their iPhone.
            step("pair", app_mod.ACTIVE)
            session = self._connect(run, typed)
            theirs = self._describe(session)
            with app.lock:
                run["their"] = theirs["name"] + (" · iOS " + theirs["ios"] if theirs["ios"] else "")
            kept = app.customizer.kept(build) if build == catalog.CUSTOM else None
            minimum = (kept.choices()["minimum_os"] or custom.get("minimum_os") or "") if kept else \
                str(catalog.minimum_ios(build) or "")
            self._runs_on(theirs["ios"], name, minimum)
            left_out = self._left_out(known, theirs["ios"])
            step("pair", app_mod.DONE)

            # 2 · Sign in to Apple ID.
            step("signin", app_mod.ACTIVE)
            app.mobile.require_internet("install")
            apple = app.apple(account) if account is not None else self._their_sign_in()
            team = app.team(apple)
            step("signin", app_mod.DONE)

            # 3 · Download.
            step("download", app_mod.ACTIVE)
            if build == catalog.CUSTOM:
                ipa = custom["path"]
            else:
                ipa, _ = app.get_build(build, {"channel": channel, "version": None}, theirs["ios"],
                                       "connect the VPN that reaches GitHub, then try again.")
                self._runs_on(theirs["ios"], name, bundle.peek(ipa).minimum_os)
                if catalog.is_user(build):
                    peek, names = bundle.peek(ipa), bundle.names(ipa)
                    known = catalog.recognize(peek.id, any(
                        "/Frameworks/SideStoreApp.framework/" in n or "/Frameworks/SideStore.framework/" in n
                        for n in names))
            step("download", app_mod.DONE)

            # 4 · Sign the app.
            step("sign", app_mod.ACTIVE)
            ctx = install.Context(app.portal(apple), team, theirs["udid"], theirs["name"], app.choose, app.status,
                                  app.progress, whose="their")
            try:
                sh = install.shared(ctx)
                prepared = install.sign(ctx, sh, ipa, known, None, kept)
            except (install.InstallError, portal_mod.PortalError, bundle.BundleError, p12.P12Error) as e:
                raise app_mod.sign_failure(e)
            step("sign", app_mod.DONE)

            # 5 · Install on their iPhone.
            step("install", app_mod.ACTIVE)
            app.check_cancel()
            session = self._fresh_session(session, typed)
            try:
                install.install(session, prepared, lambda stage, pct: app.progress(
                    "%s %d%%" % ("Uploading" if stage == "Uploading" else "Installing", pct), pct))
            except install.TooManyApps:
                raise SideError(THREE_APPS)
            step("install", app_mod.DONE)

            # 6 · Finish setup.
            pairs_itself = False
            if known:
                step("finish", app_mod.ACTIVE)
                app.status("Handing over the pairing file")
                pairs_itself = self._hand_over(session, prepared, apple, team, sh.cert, left_out)
                step("finish", app_mod.DONE)
            done = {"name": prepared.name, "left_out": left_out, "steps": finish_steps(
                known, prepared.name, left_out, pairs_itself, self.record.host is not None)}
        finally:
            install.discard_signed()
            if session is not None:
                session.close()
        self._forget()
        with app.lock:
            app.check_cancel()
            run["done"] = done
        log("side by side: done, and nothing of theirs is kept: %s is on their iPhone" % prepared.name)
        return "%s is on their iPhone." % prepared.name

    # ------------------------------------------------------------ 1. their iPhone

    def _connect(self, run, typed):
        """A tunnel to their iPhone over the network: with the pairing a run
        before left, else once it paired again."""
        app = self.app
        app.status("Looking for their iPhone")
        at = typed or (self.address if self.record is not None else "")
        if at:
            found = session_mod.reach(at, lockdown.PORT)
            log("side by side: their iPhone at %s, lockdownd's port: %s" % (at, found))
            if found == session_mod.SILENT and typed:
                raise SideError(UNREACHABLE_TYPED % (at, ashell.app_name()))
            # The pairing left goes first: another needs them at their iPhone, and takes one of its pairing slots.
            if found != session_mod.SILENT and self.record is not None and self.address == at:
                log("side by side: trying the pairing from before")
                try:
                    return self._open(typed)
                except session_mod.NotPaired as e:
                    log("side by side: %s" % e)
            self._keep(record=None, address="")
            if found == session_mod.ANSWERED and typed:
                self._trust(run, at)
                if self.record is not None:
                    return self._opened(typed)
        self._keep(record=None, address="")
        self._pair_in_settings(run, typed)
        return self._opened("")

    def _opened(self, typed):
        """`_open`, with a pairing made just now."""
        try:
            return self._open(typed)
        except session_mod.NotPaired as e:
            log("side by side: %s" % e)
            self._keep(record=None, address="")
            raise SideError(NO_LINK % "it didn't take the pairing it just gave. Try again.")

    def _trust(self, run, at):
        """Has their iPhone show its Trust prompt. No record where its
        lockdownd won't pair over a network, as iOS 27's: then its Settings
        do it."""
        app = self.app
        app.status("Asking their iPhone to pair")
        try:
            record = trust.pair(lockdown.Dial(at), lockdown.PORT, "siboot",
                                lambda why: self._asks(run, LOCKED if why == trust.LOCKED else TRUST), app.check_cancel)
        except trust.Declined:
            raise SideError(DECLINED)
        except (lockdown.LockdownError, OSError) as e:
            log("side by side: lockdownd there doesn't pair over the network (%s): from Settings, then" % e)
            return
        finally:
            self._asks(run, "")
        log("side by side: paired with their iPhone at %s (lockdown)" % at)
        self._keep(record=trust.as_record(record, RECORD_NAME), address=at)

    def _pair_in_settings(self, run, typed):
        """Has their iPhone pair from its own Settings: with iOS 27."""
        app = self.app

        def on_event(kind, value):
            # From the announcer's threads: shown, never raised from.
            if kind == "code":
                self._asks(run, SETTINGS, code=value[0])
                app.show("Waiting for them to enter the code")
            elif kind == "wrong":
                self._asks(run, SETTINGS, left=value)
            elif kind == "waiting":
                self._asks(run, SETTINGS)
                app.show("Waiting for them to pair in Settings")

        def unseen():
            with app.lock:
                if run["asks"] == SETTINGS and run["code"] is None and run["left"] is None:
                    log("side by side: nothing connected for %d s, so their iPhone may not see siboot V" % UNSEEN)
                    run["unseen"] = True

        app.check_cancel()
        self._asks(run, SETTINGS)
        app.status("Waiting for them to pair in Settings")
        log("side by side: waiting for them: Settings › Privacy & Security › Developer Mode › Pair with %s" %
            flow.THEIR_NAME)
        late = threading.Timer(UNSEEN, unseen)
        late.daemon = True
        if not typed:
            late.start()
        try:
            record, address = flow.run_theirs(on_event, getattr(app.local, "cancel", None), typed)
        except flow.Failed as e:
            app.check_cancel()
            raise SideError("Pairing with their iPhone didn't finish: %s" % e)
        finally:
            late.cancel()
            self._asks(run, "")
        # Their own Settings lists this iPhone's host too.
        if netinfo.is_own(address):
            raise SideError(THIS_ONE)
        if typed and typed != address:
            log("side by side: their iPhone paired from %s, not %s, so it's reached there" % (address, typed))
            self._keep(ip=address)
        record.imported = RECORD_NAME
        self._keep(record=record, address=address)

    def _open(self, typed):
        """The tunnel, with the pairing there is. NotPaired when their iPhone
        doesn't take that one."""
        app, at, last = self.app, self.address, None
        app.status("Connecting to their iPhone")
        for n in range(TRIES):
            if n:
                time.sleep(BETWEEN)
            app.check_cancel()
            try:
                if self.record.lockdown is not None:
                    return session_mod.Session(self.record, session_mod.LockdownAt(at, lockdown.PORT))
                return session_mod.Session(self.record, session_mod.service_at(at))
            except session_mod.NotPaired:
                raise
            except session_mod.OpenError as e:
                log("side by side: no tunnel to their iPhone (%s)" % e)
                last = e
        if isinstance(last, session_mod.NoRoute):
            raise SideError((UNREACHABLE_TYPED if typed else UNREACHABLE) % (at, ashell.app_name()))
        if isinstance(last, session_mod.NoService):
            raise SideError(REFUSED % at)
        raise SideError(NO_LINK % ("it hung up on the connection." if isinstance(last, session_mod.LockdownClosed)
                                   else last))

    def _fresh_session(self, session, typed):
        """The tunnel, opened again when iOS closed it meanwhile."""
        try:
            app_mod.bounded(lambda: services.developer_mode(session), 10, "no answer")
            return session
        except Exception as e:
            log("side by side: the tunnel to their iPhone doesn't answer (%s); opening it again" % e)
        session.close()
        return self._opened(typed)

    def _describe(self, session):
        """Their iPhone's name, iOS and UDID."""
        try:
            values = services.device_values(session)
        except Exception as e:
            log("side by side: their iPhone gave no values (%s)" % e)
            values = {}
        text = lambda k, rsd="": next((v for v in (values.get(k), session.properties.get(rsd)) if isinstance(v, str)
                                       and v), "")
        out = {"name": text("DeviceName") or self.record.peer.name or "Their iPhone",
               "ios": text("ProductVersion", "OSVersion"), "udid": text("UniqueDeviceID", "UniqueDeviceID") or
               session.udid or ""}
        if out["udid"] and out["udid"] == self.app.snapshot_device()["udid"]:
            self._keep(record=None, address="")
            raise SideError(THIS_ONE)
        log("side by side: their iPhone runs iOS %s" % (out["ios"] or "?"))
        try:
            devmode = services.developer_mode(session)
        except Exception:
            devmode = None
        if devmode is False:
            try:
                # Settings lists it only once something asked for it.
                services.developer_mode_request(session, services.SHOW_DEVELOPER_MODE)
            except Exception as e:
                log("side by side: Developer Mode couldn't be made to show in their Settings (%s)" % e)
            raise SideError(DEVMODE_OFF)
        return out

    def _runs_on(self, ios, name, minimum):
        why = catalog.ios_problem(name, ios, minimum or "", whose="Their")
        if why:
            raise SideError(why)

    def _left_out(self, known, ios):
        """Their iOS, when SideInstaller can't use the pairing it gave: a
        lockdown record alone, which from iOS 26.4 on opens nothing through
        the loopback. SideInstaller goes on without it, with a file made on a
        computer, and AltStore pairs itself; the others stop here, before
        anything is signed."""
        numbers = catalog.version_numbers(ios)
        if not known or known == catalog.ALTSTORE or self.record.host is not None or not numbers or \
                not catalog.at_least(numbers, flow.LOCKDOWN_CLOSED_IOS):
            return ""
        if known == catalog.SIDEINSTALLER:
            log("side by side: SideInstaller goes on without the pairing: iOS %s takes no lockdown record through "
                "Loopback" % ios)
            return ios
        raise SideError(NOT_FOR_IT % (ios, catalog.name_of(known)))

    # ------------------------------------------------------------ 2. the Apple ID

    def _their_sign_in(self):
        """(GrandSlam, Account) of the Apple ID they type here: the sign-in a
        run before left while it lasts, else asked for."""
        app = self.app
        if self.apple is not None and self.apple[1].token_fresh():
            log("side by side: signed in from before")
            return self.apple
        answer = app.ask("signin", "Sign in with their Apple ID", "Used for this install only, and never saved. Apple "
                         "may send a code to their devices, so keep their iPhone close.",
                         email=self.apple[1].email if self.apple is not None else "", theirs=True)
        email = str(answer.get("email") or "").strip().lower() if isinstance(answer, dict) else ""
        password = str(answer.get("password") or "") if email else ""
        if not password:
            raise app_mod.Cancelled("Sign-in cancelled.")
        known = accounts.find(email)
        if known is not None:
            # Saved here after all: it signs in where it always does, with the key it has there.
            log("side by side: that Apple ID is saved in siboot V")
            self._forget_sign_in()
            pair = app.login(email, password, known.home)
            app._save_account(pair[1])
            return app._signed_in(pair)
        if self.apple is not None and self.apple[1].email.lower() != email:
            self._forget_sign_in()
        if not self.home:
            self.home = os.path.join(FOLDER, os.urandom(8).hex())
        pair = app.login(email, password, self.home)
        self._keep(apple=pair)
        return pair

    # ------------------------------------------------------------ 6. what the app gets

    def _hand_over(self, session, prepared, apple, team, cert, left_out):
        """Gives the app its pairing file, and what an install here gives it
        of the sign-in, unless that Apple ID is one saved in siboot. Whether
        AltStore is left to pair itself."""
        build = prepared.build
        if left_out:
            return False
        if build == catalog.ALTSTORE and self.record.host is None:
            log("side by side: AltStore can't connect with a lockdown record, so it pairs itself")
            return True
        sign_in = None
        if self.apple is not None and apple is self.apple:
            sign_in = app_mod.certificate_only(team.id, cert) if build == catalog.SIDEINSTALLER else \
                self.app.sign_in_handoff(apple, team, cert)
        signed = handoff.Signed(prepared.info, prepared.source, prepared.sidestore_executable or prepared.executable)
        try:
            handed = handoff.hand_over(session, build, prepared.bundle_id, self.record, signed, sign_in)
            log("side by side: handed over: %s" % (", ".join(k for k in ("pairing", "certificate", "sign_in")
                                                              if getattr(handed, k)) or "nothing"))
            for note in handed.notes:
                log("side by side: %s" % note)
        except Exception as e:
            self.app.check_cancel()
            if build == catalog.ALTSTORE:
                log("side by side: AltStore didn't get the pairing file (%s), so it pairs itself" % e)
                return True
            raise SideError(NOT_SET_UP % (prepared.name, e, prepared.name))
        return False

    # ------------------------------------------------------------ nothing of theirs stays

    def _forget_sign_in(self):
        home, self.home, self.apple = self.home, "", None
        if home:
            state.remove_tree(state.path(home))
            log("side by side: deleted the folder their Apple ID signed in from")

    def _forget(self):
        """The pairing, their address, and someone else's sign-in."""
        self._forget_sign_in()
        self.record, self.address = None, ""
        with self.app.lock:
            self.ip = ""

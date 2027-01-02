"""Anisette v3: device-identity headers minted by a remote server that runs
Apple's ADI. The server never sees the Apple ID or password: it gets a
random keychain identifier and relays Apple's provisioning blobs.

What Apple accepts changed in October/November 2026 (SideInstaller's
`client_info_to_use`, siboot 0.20): servers on Apple's Android ADI library
lead to -80046 at the token request, so only macOS- and Windows-library
servers are used; the Mac older than 10.13 the macOS-library servers name
is answered with -23782/-22406 for some accounts and refused the text
message for others, so sign-in reports a current Mac first. An identity is
provisioned under the client info it signs in with, so each (server,
client info) pair keeps its own identity.

Since about 2026-12-20 Apple refuses most new identities made without a
serial number at the first sign-in request (-29004, "possible environment
mismatch"), before it looks at the account, and never takes one it has
refused. So new ones are made with one (a random one each since 2027-01-01, when Apple started
refusing the shared C02000000000 with -20970), and
sign-in offers Apple another when it refuses one all the same
(`Anisette.replace`, gsa.login; SideInstaller 2.7.0)."""

import base64
import hashlib
import json
import os
import plistlib
import secrets
import time
import uuid

from .. import http, state
from ..log import line as log

# SideInstaller Auto's order (2.7.0). The servers on Apple's macOS library,
# which take each other's identities, iLoader's first; jkcoxson's two, on it as
# well, but with identities of their own since December 2026 (-45061 both
# ways); then the one on the Windows library.
MAC = ["https://ani.iloader.app", "https://new.ani.sidestore.io", "https://ani3.stikstore.app",
       "https://ani2.stikstore.app", "https://ani2.iloader.app"]
NEWER_MAC = ["https://mac-ani.jkcoxson.com", "https://ani.jkcoxson.com"]
WINDOWS = ["https://win.ani.sidestore.io"]
SERVERS = MAC + NEWER_MAC + WINDOWS

AKD_USER_AGENT = "akd/1.0 CFNetwork/808.1.4"
# "Mac OS X", not "macOS": since 2026-11-19 Apple answers a client info with
# `<macOS;` with HTTP 503 (iloader #1203/#1205), the same Mac as
# `<Mac OS X;26.6;25F84>` is taken.
CURRENT_MAC_CLIENT_INFO = "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
CURRENT_MAC_USER_AGENT = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"
XCODE_VERSION = "14.2 (14C18)"
# A new identity is made with a serial number (X-Apple-I-SRL-NO in both
# provisioning requests), unless one is set by hand: on 2026-12-28 Apple took
# 55 of 55 made with one and 6 of 116 made without; sent at sign-in only, it
# changes nothing. The one every sideloader sent, C02000000000, Apple started
# refusing at sign-in on 2027-01-01 (-20970; iLoader 2.4.9 changed one digit
# and passed), so each identity gets its own random one, kept with the
# account and signed in with ever after (`Anisette.serial`), as in iLoader
# and SideStore, since Apple can refuse one that signs in as another device
# than it was made as (-22410): one from siboot 2.6.0 or older has none and
# goes on without. No real Mac's: the fourth character of a 12-character one
# is always a letter.
def random_serial():
    return "C02" + "".join(secrets.choice("0123456789") for _ in range(9))


# How many identities with one Apple may refuse in one sign-in through a
# server, or refuse to make, before the next are made without.
SERIAL_TRIES = 2
# Stock client infos of anisette-v3-server/omnisette: every public server
# that still hands them out runs Apple's Android library.
STOCK_CLIENTS = ("<MacBookPro13,2> <macOS;13.1;22C65>", "<MacBookPro15,1> <Mac OS X;10.15.2;19C57>")


# Settings › Anisette server › Client config: what siboot reports of itself, set
# by hand. The fields are SideStore's, by their names in its config file
# (AnisetteConfig), so either app reads the other's; each with its header.
CLIENT_FIELDS = {"clientInfo": "X-Mme-Client-Info", "userAgent": "User-Agent",
                 "customDeviceID": "X-Mme-Device-Id", "customLocalUserID": "X-Apple-I-MD-LU",
                 "customSerialNumber": "X-Apple-I-SRL-NO", "customRoutingInfo": "X-Apple-I-MD-RINFO",
                 "customLocale": "X-Apple-Locale", "customTimeZone": "X-Apple-I-TimeZone",
                 "customXcodeVersion": "X-Xcode-Version"}
# Those that say which device it is: an identity, and a sign-in with it, belongs
# to them.
DEVICE_FIELDS = ("clientInfo", "customDeviceID", "customLocalUserID", "customSerialNumber")
# Those siboot sends only when they're set.
EXTRA_FIELDS = ("customLocalUserID", "customSerialNumber", "customRoutingInfo", "customLocale", "customTimeZone")
# siboot's own values, where it has one for every server. Not `SERIAL`: only
# identities made since 2.6.1 have it, and who typed it by hand has it as
# another device's, whose sign-in would be lost if it counted as none.
OWN = {"clientInfo": CURRENT_MAC_CLIENT_INFO, "userAgent": CURRENT_MAC_USER_AGENT, "customXcodeVersion": XCODE_VERSION}
# What else a config file may call them, as SideStore reads it.
OTHER_NAMES = {"clientInfo": ("client_info",), "userAgent": ("user_agent",),
               "customDeviceID": ("custom_device_id", "deviceUniqueIdentifier"),
               "customLocalUserID": ("custom_local_user_id", "localUserID"),
               "customSerialNumber": ("custom_serial_number", "serialNumber"),
               "customRoutingInfo": ("custom_routing_info", "routingInfo"),
               "customLocale": ("custom_locale", "locale"), "customTimeZone": ("custom_time_zone", "timeZone"),
               "customXcodeVersion": ("custom_xcode_version", "xcodeVersion")}


class AnisetteError(RuntimeError):
    """The anisette server's own failure: nothing Apple said. `reached`: it
    answered, if with an error."""

    def __init__(self, message, reached=True):
        super().__init__(message)
        self.reached = reached


class NotMade(RuntimeError):
    """Apple's own error number (and words) to a provisioning request."""


def turned_down(e):
    """Whether it's Apple that turned down a provisioning request: with an
    error number, or an HTTP error, as its edge gives a client it blocks
    (gsa.GrandSlam.plist_post). Not 429, which is about how often it's asked."""
    text = str(e)
    return isinstance(e, NotMade) or (not isinstance(e, AnisetteError) and text.startswith("HTTP ")
                                      and not text.startswith("HTTP 429"))


def same_kind(server):
    """The servers that take the identities `server` makes, itself first
    (alone when it's none of ours)."""
    return [server] + [s for group in (MAC, NEWER_MAC, WINDOWS) if server in group for s in group if s != server]


def chosen():
    """The server picked under Settings › Anisette server, if any: sign-in
    then uses only it ("Auto rotate" tries them all)."""
    url = state.read_text("anisette-choice").strip().rstrip("/")
    return url if url.startswith(("https://", "http://")) else None


def choose(url):
    """Picks `url`, or Auto rotate for ""."""
    url = url.strip().rstrip("/")
    if not url:
        try:
            os.remove(state.path("anisette-choice"))
        except OSError:
            pass
        return
    if not url.startswith(("https://", "http://")):
        raise ValueError("An anisette server's address starts with https://")
    state.write_private(state.path("anisette-choice"), url)


def client_config():
    """The fields set by hand, by name; {} when siboot reports its own values."""
    saved = state.settings()["anisette_client"]
    return {k: saved[k] for k in CLIENT_FIELDS if saved.get(k)}


def configure(fields):
    """Saves `fields` as the client config; an empty or missing one is siboot's
    own value again. Whether siboot is another device to Apple with it.
    ValueError for what no header can hold."""
    new = {}
    for k, header in CLIENT_FIELDS.items():
        v = fields.get(k)
        v = v.strip() if isinstance(v, str) else ""
        if not (v.isascii() and v.isprintable()):
            raise ValueError("%s can't be that: only plain letters, digits and signs, on one line." % header)
        if v and v != OWN.get(k):
            new[k] = v
    old = client_config()
    state.save_settings({"anisette_client": new})
    return any(old.get(k) != new.get(k) for k in DEVICE_FIELDS)


def read_config(data):
    """The fields of a config file, siboot's or SideStore's."""
    try:
        d = json.loads(data)
    except ValueError:
        d = None
    fields = {}
    for k in CLIENT_FIELDS if isinstance(d, dict) else ():
        v = next((d[n] for n in (k,) + OTHER_NAMES[k] if isinstance(d.get(n), str)), "").strip()
        if v:
            fields[k] = v
    if not fields:
        raise ValueError("That isn't an anisette client config. SideStore and siboot V export one as a .json file.")
    return fields


def config_file():
    """The client config as a file. SideStore takes none without a client info
    and a user agent, so siboot's own are in it when none are set."""
    own = {k: OWN[k] for k in ("clientInfo", "userAgent")}
    return json.dumps(dict(own, **client_config()), indent=2).encode()


def android_adi(info):
    c = info["client_info"].strip()
    return any(c.startswith(s) for s in STOCK_CLIENTS) or "<Android;" in c


def mac_version(client):
    """The macOS version a client info names, as (major, minor), or None."""
    for marker in ("<macOS;", "<Mac OS X;"):
        if marker in client:
            rest = client.split(marker, 1)[1]
            text = rest.replace(">", ";").split(";")[0].strip().split(".")
            try:
                return int(text[0]), int(text[1]) if len(text) > 1 and text[1].isdigit() else 0
            except ValueError:
                return None
    return None


# Which client GrandSlam is told it is talking to: a current Mac (as
# SideStore and SideInstaller report), or exactly what the server
# advertises. Apple's front end has answered one or another with HTTP 503 at
# different times, so sign-in rotates through them (gsa.login). A client info
# set by hand is the only one tried.
CURRENT_MAC, ADVERTISED, CUSTOM = "current-mac", "advertised", "custom"
CLAIMS = (CURRENT_MAC, ADVERTISED)


def claims():
    return (CUSTOM,) if "clientInfo" in client_config() else CLAIMS


def claim_info(claim, advertised, config=None):
    """What Apple is told, or None when `claim` can't be made through a server
    that advertises `advertised`: only one naming a Mac can claim another, and
    a Mac spelled "macOS" (jkcoxson's since December 2026) is never claimed.
    `config` is the client config set by hand (the saved one, unless given:
    gsa saves what a sign-in claimed without it, so a hand-set user agent or
    Xcode version is laid over it again at resume, never frozen in)."""
    config = client_config() if config is None else config
    if claim == CUSTOM:
        if "clientInfo" not in config:
            return None
        info = {"client_info": config["clientInfo"], "user_agent": CURRENT_MAC_USER_AGENT}
    elif (mac_version(advertised["client_info"]) is None if claim == CURRENT_MAC
            else "<macOS;" in advertised["client_info"]):
        return None
    elif claim == ADVERTISED:
        ua = advertised["user_agent"].strip()
        info = {"client_info": advertised["client_info"].strip(), "user_agent": ua or AKD_USER_AGENT}
    else:
        info = {"client_info": CURRENT_MAC_CLIENT_INFO, "user_agent": CURRENT_MAC_USER_AGENT}
    info["user_agent"] = config.get("userAgent") or info["user_agent"]
    if "customXcodeVersion" in config:
        info["xcode_version"] = config["customXcodeVersion"]
    return info


def advertised(client, server, timeout=5):
    """What `server` advertises (/v3/client_info). Servers on Apple's Android
    library are refused: Apple turns down their token (-80046). 5 s, as the
    settings probe: a dead server shouldn't hold sign-in up for 30 (Ann)."""
    reached = False
    try:
        r = client.get(server + "/v3/client_info", timeout=timeout)
        reached = True
        if not r.ok:
            raise http.HttpError("HTTP %d" % r.status)
        info = r.json()
    except http.HttpError as e:
        raise AnisetteError("%s: %s" % (server, e), reached) from e
    if not isinstance(info, dict) or not isinstance(info.get("client_info"), str):
        raise AnisetteError("%s: bad client_info" % server)
    info = {"client_info": info["client_info"], "user_agent": str(info.get("user_agent") or "")}
    if android_adi(info) or not info["client_info"].strip():
        raise AnisetteError("%s runs Apple's Android ADI library, which Apple refuses (-80046)" % server)
    return info


# Settings › Anisette server, unfolded (Ann): each server is asked what it
# advertises, in parallel, and the row shows how long it took -- or that it
# didn't answer. Nothing is provisioned and Apple isn't asked, so "answers"
# is all it says: Apple may still refuse the identity it would make.
PROBE_TIMEOUT = 5


def probe(server):
    """Milliseconds `server` took to answer /v3/client_info, or None."""
    started = time.monotonic()
    try:
        advertised(http.Client(timeout=PROBE_TIMEOUT, fresh=True), server, timeout=PROBE_TIMEOUT)
    except AnisetteError:
        return None
    return max(1, round((time.monotonic() - started) * 1000))


def extra_headers(config):
    """What the client config adds to every request to Apple."""
    return [(CLIENT_FIELDS[k], config[k]) for k in EXTRA_FIELDS if k in config]


class Headers:
    """`config`: the client config they were made with."""

    def __init__(self, machine_id, otp, routing_info, device_id, config=None):
        self.machine_id, self.otp, self.device_id, self.config = machine_id, otp, device_id, config or {}
        self.routing_info = self.config.get("customRoutingInfo") or routing_info

    def pairs(self):
        return [("X-Mme-Device-Id", self.device_id), ("X-Apple-I-MD", self.otp),
                ("X-Apple-I-MD-M", self.machine_id)] + extra_headers(self.config)

    def cpd(self):
        """The cpd ("client provided data") dictionary GrandSlam requests carry."""
        d = {"bootstrap": "true", "icscrec": "true", "loc": self.config.get("customLocale") or "en_US",
             "pbe": "false", "prkgen": "true", "svct": "iCloud"}
        d.update(dict(self.pairs()))
        return d


class Anisette:
    """`home`: the folder of the Apple ID it's for (accounts.py)."""

    def __init__(self, server, info, home=""):
        self.server, self.home = server, home
        self.info = info
        self.config = client_config()
        self.serial_refusals = 0    # of identities with a serial number, or to make one
        self.on_provision = None     # said when a new identity is really being made (gsa.login_through)
        self._new()
        self.earlier = False        # the one on the disk, from an earlier sign-in
        self.held = False           # a new one isn't written over it yet (`replace`)
        try:
            with open(self.state_path(), "rb") as f:
                d = plistlib.load(f)
            if len(d["keychain_identifier"]) == 16 and d["adi_pb"]:
                self.keychain_id, self.adi_pb = bytes(d["keychain_identifier"]), bytes(d["adi_pb"])
                self.serial = d["serial_number"] if isinstance(d.get("serial_number"), str) else ""
                self.earlier = True
        except (OSError, ValueError, KeyError, TypeError, plistlib.InvalidFileException):
            pass

    @classmethod
    def for_claim(cls, server, adv, claim, home=""):
        """None when the claim does not fit (`claim_info`)."""
        info = claim_info(claim, adv)
        return cls(server, info, home) if info else None

    def state_path(self):
        host = self.server.removeprefix("https://").replace("/", "_").replace(":", "_")
        device = [self.info["client_info"]] + ["%s=%s" % (k, self.config[k]) for k in DEVICE_FIELDS[1:]
                                               if k in self.config]
        kind = hashlib.sha256("\n".join(device).encode()).hexdigest()[:8]
        return state.path(os.path.join(self.home, "anisette-%s-%s.plist" % (host, kind)))

    def _new(self):
        """Another identity, not provisioned yet. `serial`: the serial number
        it's made with and keeps, "" for none or the one set by hand."""
        ours = "customSerialNumber" not in self.config and self.serial_refusals < SERIAL_TRIES
        self.keychain_id, self.adi_pb, self.serial = os.urandom(16), None, random_serial() if ours else ""

    def sent(self):
        """The client config with this identity's serial number: what Apple is
        told both to make it and to sign in with it."""
        return dict(self.config, customSerialNumber=self.serial) if self.serial else self.config

    def device_id(self):
        return self.config.get("customDeviceID") or str(uuid.UUID(bytes=self.keychain_id))

    def local_user(self):
        return self.config.get("customLocalUserID") or hashlib.sha256(self.keychain_id).hexdigest()

    def forget(self):
        """Gives this identity up: the next headers come from a new one."""
        self._new()
        self.earlier = False
        if self.held:
            return          # what's on the disk is another
        try:
            os.remove(self.state_path())
        except OSError:
            pass

    def replace(self, keep, count=True):
        """Another identity in place of the one in use, which Apple refused
        (-29004): asked again it gets the same answer, through any server. With
        `keep`, one from an earlier sign-in stays on the disk, since the token
        saved with that sign-in belongs to it, until the new one has signed in
        (`signed_in`)."""
        if self.serial and count:
            self.serial_refusals += 1
        if self.earlier and keep:
            self.held = True
        self.forget()

    def signed_in(self):
        if self.held:
            self.held = False
            self._save()

    def _save(self):
        if self.held:
            return
        d = {"keychain_identifier": self.keychain_id}
        if self.adi_pb:
            d["adi_pb"] = self.adi_pb
        if self.serial:
            d["serial_number"] = self.serial
        try:
            state.write_private(self.state_path(), plistlib.dumps(d, fmt=plistlib.FMT_XML))
        except OSError:
            pass

    def headers(self, client, gs, sim=None):
        """Fresh headers, provisioning first when needed. With `sim`, the
        server first applies the resync data GrandSlam sent with an hsc 434."""
        for _ in range(3):
            if self.adi_pb is None:
                if self.on_provision:
                    self.on_provision()
                self._provision(gs)
            body = {"identifier": base64.b64encode(self.keychain_id).decode(),
                    "adi_pb": base64.b64encode(self.adi_pb).decode()}
            if sim is not None:
                body.update({"sim": sim, "device_id": self.device_id(), "md_lu": self.local_user()})
            reply = self._get_headers(client, body)
            if reply.get("result") == "Headers":
                return Headers(str(reply.get("X-Apple-I-MD-M") or ""), str(reply.get("X-Apple-I-MD") or ""),
                               str(reply.get("X-Apple-I-MD-RINFO") or "17106176"), self.device_id(), self.sent())
            message = str(reply.get("message") or json.dumps(reply))
            log("anisette: %s get_headers: %s" % (self.server, message))
            if "-45061" in message:
                self.forget()
                continue
            raise AnisetteError("anisette server refused: %s" % message)
        raise AnisetteError("anisette provisioning kept failing")

    def _get_headers(self, client, body):
        """POST /v3/get_headers; a 5xx is asked again twice (servers have
        answered one request in three with 502 at times)."""
        for asked in range(1, 4):
            reached = False
            try:
                r = client.post(self.server + "/v3/get_headers", json=body, timeout=20)
                reached = True
                if r.status >= 500 and asked < 3:
                    r.read()
                    log("anisette: %s answered %d; asking again" % (self.server, r.status))
                    time.sleep(1)
                    continue
                if not r.ok:
                    raise http.HttpError("HTTP %d" % r.status)
                reply = r.json()
                return reply if isinstance(reply, dict) else {}
            except http.HttpError as e:
                raise AnisetteError("%s: %s" % (self.server, e), reached) from e
        raise AnisetteError("%s: no answer" % self.server)

    def _provision(self, gs):
        try:
            self._make(gs)
        except RuntimeError as e:
            if not self.serial or not turned_down(e):
                raise
            # Counts once, as it may be a passing error: Apple refuses most
            # made without, and then the next is made with one again.
            log("anisette: Apple turned down a new identity with a serial number (%s); making it without" % e)
            self.serial_refusals += 1
            self.keychain_id, self.serial = os.urandom(16), ""
            self._make(gs)

    def _make(self, gs):
        start, finish = gs.url("midStartProvisioning"), gs.url("midFinishProvisioning")
        # https -> wss; a custom server on the local network may be http -> ws.
        ws_url = "ws" + self.server[len("http"):] + "/v3/provisioning_session"
        try:
            ws = http.websocket(ws_url, timeout=30)
        except http.HttpError as e:
            raise AnisetteError("anisette provisioning socket: %s" % e) from e
        extra = {"X-Apple-I-MD-LU": self.local_user(), "X-Mme-Device-Id": self.device_id()}
        extra.update(extra_headers(self.sent()))

        def apple(url, request):
            r = gs.plist_post(url, {"Header": {}, "Request": request}, extra)
            status = r.get("Status")
            if isinstance(status, dict) and isinstance(status.get("ec"), int) and status["ec"]:
                raise NotMade("%d %s" % (status["ec"], status.get("em") or ""))
            return r

        try:
            while True:
                try:
                    text = ws.next_text(30)
                except http.HttpError as e:
                    raise AnisetteError("anisette provisioning: %s" % e) from e
                if text is None:
                    raise AnisetteError("anisette provisioning socket closed")
                try:
                    m = json.loads(text)
                    result = m.get("result")
                except (ValueError, AttributeError) as e:
                    raise AnisetteError("anisette provisioning: %s sent something else" % self.server) from e
                if result == "GiveIdentifier":
                    reply = {"identifier": base64.b64encode(self.keychain_id).decode()}
                elif result == "GiveStartProvisioningData":
                    r = apple(start, {})
                    reply = {"spim": str(r.get("spim") or "")}
                elif result == "GiveEndProvisioningData":
                    r = apple(finish, {"cpim": str(m.get("cpim") or "")})
                    reply = {"ptm": str(r.get("ptm") or ""), "tk": str(r.get("tk") or "")}
                elif result == "ProvisioningSuccess":
                    self.adi_pb = base64.b64decode(m.get("adi_pb") or "")
                    self._save()
                    log("anisette: provisioned with %s%s" % (
                        self.server, "" if "customSerialNumber" in self.sent() else ", without a serial number"))
                    return
                else:
                    raise AnisetteError("anisette provisioning failed: %s %s" % (result, m.get("message") or ""))
                try:
                    ws.send_text(json.dumps(reply))
                except OSError as e:
                    raise AnisetteError("anisette provisioning: %s" % http.cause(e)) from e
        finally:
            ws.close()


def local_enabled():
    """Settings › Anisette server › Generate on this iPhone (beta). Read
    once at sign-in start, so flipping it mid-task changes nothing."""
    return bool(state.settings().get("anisette_local"))


def _device_fingerprint(config, client_info):
    """Which device a local identity was made as: the same fields the
    server path keys its identity files by. Changing any of them makes
    the stored local identity another device's, so it is not reused."""
    parts = [client_info] + ["%s=%s" % (k, config[k]) for k in DEVICE_FIELDS[1:]
                             if k in config]
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16]


class LocalAnisette(Anisette):
    """The same interface, minted on this iPhone (macadi/). Its identity
    is its own file per account; the server identities are untouched, and
    it never joins Auto rotate. Serial counting and -29004/-45061 caps
    are the shared ones above -- no second retry loop."""

    def __init__(self, home=""):
        self.progress = None    # callable(stage text) or None (app.py)
        self.cancel = None      # threading.Event or None
        self.stage = ""         # last stage, for the failure words
        from .macadi import identity as mac_identity
        self._mac_identity = mac_identity
        self._ident = None
        config = client_config()
        info = {"client_info": config.get("clientInfo") or CURRENT_MAC_CLIENT_INFO,
                "user_agent": config.get("userAgent") or CURRENT_MAC_USER_AGENT}
        super().__init__("local", info, home)
        # The disk identity is macadi's, not the server plist just read.
        # `adi_pb` stays None: the local store is not a blob and must
        # never be handed to SideStore as one.
        self.adi_pb = None
        self._device = _device_fingerprint(config, info["client_info"])
        ident = mac_identity.load(home)
        if ident is not None and ident.client_info == info["client_info"] \
                and ident.device == self._device:
            self._ident = ident
            self.keychain_id, self.serial = bytes(ident.keychain_id), ident.serial
            self.earlier = True
        else:
            self.earlier = False

    def state_path(self):
        return self._mac_identity.path(self.home)

    def _save(self):
        if self.held or self._ident is None:
            return
        self._mac_identity.save(self.home, self._ident)

    def forget(self):
        self._new()
        self.adi_pb = None
        self._ident = None
        self.earlier = False
        if not self.held:
            self._mac_identity.reset(self.home)

    def _report(self, stage):
        if stage:
            self.stage = stage   # kept for the failure words
        if self.progress:
            self.progress(stage)

    def headers(self, client, gs, sim=None):
        from .macadi import engine, fetch
        from .macadi.vm import Cancelled as _Cancelled
        try:
            for _ in range(3):      # -45061 cap, shared with the server path
                try:
                    if self._ident is None:
                        self._provision_local(gs, engine)
                    machine, otp, routing, self._ident = engine.generate(
                        self.home, self._ident, sim,
                        progress=self._report, cancel=self.cancel)
                    self._save()   # no-op while held, by design
                except engine.EngineError as e:
                    if e.code == "cancelled":
                        raise _Cancelled("local anisette cancelled") from e
                    if e.code == -45061:
                        self.forget()
                        continue
                    raise AnisetteError("local anisette: %s" % e) from e
                except fetch.FetchError as e:
                    raise AnisetteError("local anisette: %s" % e) from e
                return Headers(machine, otp, routing, self.device_id(), self.sent())
            raise AnisetteError("local anisette provisioning kept failing")
        finally:
            self._report("")        # the popup closes, success or not

    def _provision_local(self, gs, engine):
        # Same serial rule as _provision: refused with one, retry without,
        # counting once. An unfinished round saves nothing.
        for attempt in range(2):
            def apple(request):
                url = gs.url("midStartProvisioning" if not request
                             else "midFinishProvisioning")
                extra = {"X-Apple-I-MD-LU": self.local_user(),
                         "X-Mme-Device-Id": self.device_id(),
                         "X-Apple-I-Client-Time": time.strftime(
                             "%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                extra.update(extra_headers(self.sent()))
                r = gs.plist_post(url, {"Header": {}, "Request": request}, extra)
                status = r.get("Status")
                if isinstance(status, dict) and isinstance(status.get("ec"), int) and status["ec"]:
                    raise NotMade("%d %s" % (status["ec"], status.get("em") or ""))
                if not request:
                    return str(r.get("spim") or "")
                routing = r.get("X-Apple-I-MD-RINFO") or r.get("rinfo") or ""
                return str(r.get("ptm") or ""), str(r.get("tk") or ""), str(routing)
            try:
                ident = engine.provision(self.home, self.keychain_id,
                                         self.serial, self.info["client_info"],
                                         apple, progress=self._report,
                                         cancel=self.cancel, device=self._device)
                break
            except NotMade:
                if not self.serial or attempt:
                    raise
                self.serial_refusals += 1
                self.keychain_id, self.serial = os.urandom(16), ""
        self._ident = ident
        self._save()
        log("anisette: provisioned on this iPhone%s" % (
            "" if self.serial else ", without a serial number"))

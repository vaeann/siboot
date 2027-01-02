"""GrandSlam (gsa.apple.com): URL bag, SRP-6a sign-in (s2k / s2k_fo), the
second factor (trusted devices, or a trusted number texted or called), and
the Xcode app token the developer services take. The password never leaves
this device: it only feeds PBKDF2 and the SRP proof. Request shapes follow
nab138/isideload (MIT)."""

import base64
import hashlib
import hmac
import json
import os
import plistlib
import threading
import time

from .. import crypto, http, srp, state
from ..ashell import app_name
from ..log import line as log
from . import anisette

URL_BAG = "https://gsa.apple.com/grandslam/GsService2/lookup"
# The app the password exchange (`srp_login`) says it comes from. Since 25
# December 2026 Apple answers one that names none with -20970, "Your account
# information was entered incorrectly", whatever the address, an empty one
# included: it doesn't look the account up. With a name, any name, it does. The
# other requests are read without one, so they're sent as before.
APP_NAME = "siboot"
# How many anisette identities a sign-in offers Apple through one server
# before it gives up on -29004. Apple takes the first since they're made with a
# a random serial number. This is for when it stops taking those:
# it took 27 of 326 made without on 2026-12-25 (every second one the day
# before), so twenty on each of two servers all fail about once in 30 sign-ins.
# Each takes 3 to 4 seconds.
IDENTITIES = 20
# The anisette server list SideStore and iloader read.
SERVER_LIST = "https://servers.sidestore.io/servers.json"


def http_client():
    """GrandSlam's client: HTTP/1.1 with its fields as written (title
    case), a fresh connection per request (GSA has answered reused ones with
    5xx: SideSign 35993d7, isideload f6a4d5d)."""
    return http.Client(timeout=60, fresh=True)


class LoginError(Exception):
    code = None        # Apple's error number, where it gave one (`check`)


class WrongPassword(LoginError):
    """-20101 / -20970 / -22406, with Apple's own words. -20970 comes before
    the password is sent: Apple knows no such address, or refuses siboot
    itself (`APP_NAME`). -22406 can also mean Apple is throttling, or did not
    believe the anisette identity."""

    def __str__(self):
        if self.args[0].startswith("-20970"):
            return ("Apple turned the sign-in down before checking your password (%s). Check the email address for a "
                    "typo. If it's right, a new password or more attempts won't help: check for a siboot V update"
                    % self.args[0])
        return ("Apple rejected the email or password (%s). If they are right, Apple may be limiting sign-ins: "
                "wait a while" % self.args[0])


class IdentityRefused(LoginError):
    """Apple refused this anisette identity (-80045/-80046/-23782/-22410)."""

    def __str__(self):
        return "Apple refused the sign-in identity (%s)" % self.args[0]


class Mismatch(IdentityRefused):
    """-29004, "possible environment mismatch": since December 2026 Apple
    refuses most new anisette identities made without a serial number at the
    first request, before it looks at the account. siboot makes them with one
    (a random one each) and offers another for each refused (`IDENTITIES`,
    `login_through`). What's left after several."""

    def __str__(self):
        return ("Apple refused the sign-in before checking your password (error -29004, “possible environment "
                "mismatch”). It isn't about your Apple ID or your password: Apple didn't accept the device details "
                "the anisette server sent. Try again later, pick another server in Settings › Anisette server, or "
                "check for a siboot V update.")


class ServiceRefused(LoginError):
    """Apple's front end answered HTTP 503: it refuses the client claimed."""

    def __str__(self):
        return ("Apple's sign-in server refused every client siboot V can claim to be (%s). Try again later or "
                "update siboot V" % self.args[0])


class NoCode(LoginError):
    """Apple asked for a code and could not send one: another client may get one."""

    def __str__(self):
        return ("Apple could not send a verification code (%s). Add a trusted phone number at account.apple.com, "
                "or wait a while and try again" % self.args[0])


class Stop(LoginError):
    """Retrying cannot help now (429, locked account)."""


class Cancelled(LoginError):
    def __str__(self):
        return "sign-in cancelled"


class Unreachable(LoginError):
    """gsa.apple.com couldn't be reached, though an anisette server just was;
    why (DNS, connection, TLS), which tells a DNS filter from a firewall."""

    def __str__(self):
        return ("siboot V can't reach Apple's sign-in server (gsa.apple.com), though this iPhone has an internet "
                "connection. Something is blocking it: a firewall, a DNS filter or ad blocker, Screen Time content "
                "restrictions, or another VPN app. Turn it off or try another network, then try again. (%s)"
                % self.args[0])


class Offline(LoginError):
    """Neither Apple nor an anisette server could be reached."""

    def __str__(self):
        return ("siboot V can't reach Apple: this iPhone seems to have no internet connection. Connect to Wi-Fi, or "
                "turn on Cellular Data (for %s too, in Settings › Cellular), then try again. (%s)"
                % (app_name(), self.args[0]))


class Other(LoginError):
    pass


class AnisetteFailed(Other):
    """The anisette server's failure: Apple wasn't asked."""


class LocalFailed(Other):
    """Generating anisette on this iPhone failed. Never falls back to a
    server by itself: the caller asks the user (app.login). `stage`:
    where it stopped, in the progress words; the technical detail is
    the message, for the log."""

    def __init__(self, message, stage="", cause=None):
        super().__init__(message)
        self.stage = stage
        self.cause = cause    # what really failed, for `failure_kind`


def check(response):
    status = response.get("Status") if isinstance(response.get("Status"), dict) else {}
    code = status.get("ec", 0) if isinstance(status.get("ec", 0), int) else 0
    if code == 0:
        return
    what = "%d %s" % (code, status.get("em") or "")
    log("gsa: Apple answered %s" % what)
    if code in (-20101, -20970, -22406):
        error = WrongPassword(what)
    elif code == -29004:
        error = Mismatch(what)
    elif code in (-80045, -80046, -23782, -22410):   # -22410: an identity provisioned under another client info
        error = IdentityRefused(what)
    elif code == -20209:
        error = Stop("Apple locked this Apple Account for security reasons (%s); unlock it at iforgot.apple.com" % what)
    else:
        error = Other("Apple error %s" % what)
    error.code = code
    raise error


def request_body(request):
    return {"Header": {"Version": "1.0.1"}, "Request": request}


def bare_plist(data):
    """A plist dictionary, also when Apple sends a bare <dict> without the
    <plist> root."""
    try:
        text = data.decode("utf-8").strip()
        if text.startswith("<dict"):
            data = ('<plist version="1.0">%s</plist>' % text).encode()
    except UnicodeDecodeError:
        pass
    try:
        d = plistlib.loads(data)
    except Exception:
        return None
    return d if isinstance(d, dict) else None


class GrandSlam:
    def __init__(self, server, adv, claim, home="", progress=None, cancel=None):
        self.http = http_client()
        a = (anisette.LocalAnisette(home) if server == "local"
             else anisette.Anisette.for_claim(server, adv, claim, home))
        if server == "local" and a is not None:
            a.progress, a.cancel = progress, cancel
        if a is None:
            raise RuntimeError("%s cannot sign in as %s" % (server, claim))
        self.anisette = a
        self.anisette_lock = threading.Lock()
        self.info = a.info
        self.recent = None
        self.bag = None        # Apple's addresses, asked for when first needed (`url`)
        self.bag_lock = threading.Lock()

    def _url_bag(self):
        """Apple's list of addresses, the first request of a sign-in. It has no
        anisette data in it, so when it can't be sent (asked twice: the first
        may be a blip) no other anisette server would do better."""
        for last in (False, True):
            try:
                r = self.http.get(URL_BAG, headers=self.base_headers(False), timeout=20)
                text = r.read()
                break
            except http.HttpError as e:
                log("gsa: couldn't reach gsa.apple.com: %s" % e)
                if last:
                    raise Unreachable(str(e)) from e
                time.sleep(2)
        if not r.ok:
            raise _gsa_failure(RuntimeError("HTTP %d from Apple: %s" % (r.status, text[:200].decode(
                "utf-8", "replace"))))
        urls = (bare_plist(text) or {}).get("urls")
        if not isinstance(urls, dict):
            raise Other("Apple's sign-in server sent no list of its addresses")
        return urls

    def base_headers(self, as_json):
        kind = "application/json" if as_json else "text/x-xml-plist"
        return http.Headers([("Content-Type", kind), ("Accept", kind),
                             ("X-Mme-Client-Info", self.info["client_info"]),
                             ("User-Agent", self.info["user_agent"]),
                             ("X-Xcode-Version", self.info.get("xcode_version", anisette.XCODE_VERSION)),
                             ("X-Apple-App-Info", "com.apple.gs.xcode.auth")])

    def url(self, key):
        # Asked for once, when first needed: a resumed sign-in whose token
        # still lasts makes no request at all, and one that fails here fails
        # at the step that needed an address, in the open.
        with self.bag_lock:
            if self.bag is None:
                self.bag = self._url_bag()
            bag = self.bag
        v = bag.get(key)
        if not isinstance(v, str):
            raise RuntimeError("Apple's URL bag has no %s" % key)
        return v

    def plist_post(self, url, body, extra=None):
        headers = self.base_headers(False)
        if extra:
            headers.update(extra)
        data = plistlib.dumps(body, fmt=plistlib.FMT_XML)
        # A 429 is often momentary (iloader 2.3.4): ask again after 2 s and 5 s.
        for delay in (2, 5, None):
            try:
                r = self.http.post(url, headers=headers, body=data)
                text = r.read()
            except http.HttpError as e:
                raise RuntimeError("gsa.apple.com: %s" % e) from e
            if r.status == 429 and delay is not None:
                log("gsa: 429 from Apple; asking again in %d s" % delay)
                time.sleep(delay)
                continue
            break
        if not r.ok:
            # GrandSlam explains some refusals (401) in a plist with a Status.
            d = bare_plist(text)
            if d and isinstance(d.get("Response"), dict) and "Status" in d["Response"]:
                log("gsa: HTTP %d with a Status" % r.status)
                return d["Response"]
            raise RuntimeError("HTTP %d from Apple: %s" % (r.status, text[:200].decode("utf-8", "replace")))
        d = bare_plist(text)
        if d is None:
            raise RuntimeError("Apple answered with something that is not a plist: %s"
                               % text[:200].decode("utf-8", "replace"))
        return d["Response"] if isinstance(d.get("Response"), dict) else d

    def _local_cancelled(self):
        """Whether this sign-in's local generation was cancelled: the one
        cancel shape every caller above here already handles, whatever
        the download or the VM called it below."""
        a = self.anisette
        cancel = getattr(a, "cancel", None)
        return (isinstance(a, anisette.LocalAnisette)
                and cancel is not None and cancel.is_set())

    def headers(self):
        """Fresh anisette headers, kept as `recent` for `headers_cached`.
        A slow server is asked once more in place (the same server, the same
        identity): one timeout used to fail the whole sign-in attempt, and
        after a code was sent the retry sent another code. The -45061
        identity-forget handling lives inside `anisette.headers` and is
        untouched."""
        with self.anisette_lock:
            try:
                h = self.anisette.headers(self.http, self)
            except anisette.AnisetteError as e:
                if self._local_cancelled():
                    raise Cancelled() from e
                if isinstance(self.anisette, anisette.LocalAnisette):
                    # A minute's work: never silently redo it, and never
                    # let it pass as a plain failure either -- the caller
                    # asks about a server (LocalFailed).
                    raise LocalFailed(str(e), getattr(self.anisette, "stage", ""), cause=e) from e
                log("gsa: anisette headers failed (%s); asking the same server again" % e)
                time.sleep(1)
                h = self.anisette.headers(self.http, self)
            except Exception as e:
                if self._local_cancelled():
                    raise Cancelled() from e
                raise
            self.recent = (time.monotonic(), h)
            return h

    def headers_cached(self, max_age=30):
        """The last headers while they are under `max_age` seconds old (the
        portal's 30 s: anisette data is a machine's, not a one-time nonce,
        and each fresh set is a round trip to a server that can take 20 s
        to time out). The second factor's steps — listing the ways, sending
        the code, checking it — share one set this way; a user who takes
        longer than that to type gets a fresh set, asked in place."""
        with self.anisette_lock:
            if self.recent and time.monotonic() - self.recent[0] < max_age:
                return self.recent[1]
        return self.headers()

    def forget_headers(self):
        """The cached headers belong to the identity just replaced."""
        with self.anisette_lock:
            self.recent = None

    def portal_headers(self):
        """Headers for the developer services, reused for 30 s: a refresh asks
        for many profiles at once, and each new set costs the anisette server
        a round trip."""
        return self.headers_cached(30)

    def resync(self, sim):
        with self.anisette_lock:
            try:
                h = self.anisette.headers(self.http, self, sim)
            except Exception as e:
                if self._local_cancelled():
                    raise Cancelled() from e
                if isinstance(self.anisette, anisette.LocalAnisette) \
                        and isinstance(e, anisette.AnisetteError):
                    raise LocalFailed(str(e), getattr(self.anisette, "stage", ""), cause=e) from e
                raise
            self.recent = (time.monotonic(), h)
            return h


class Account:
    """What a signed-in account keeps (no password). `home`: its folder in
    siboot's (accounts.py)."""

    def __init__(self, email="", adsid="", idms_token="", session_key=b"", c=b"", first_name="", last_name="",
                 xcode_token="", xcode_expiry_ms=0, home=""):
        self.email, self.adsid, self.idms_token = email, adsid, idms_token
        self.session_key, self.c = session_key, c
        self.first_name, self.last_name = first_name, last_name
        self.xcode_token, self.xcode_expiry_ms, self.home = xcode_token, xcode_expiry_ms, home

    def path(self, name):
        return state.path(os.path.join(self.home, name))

    def signed_in(self):
        """Not only its email (`forget_session`)."""
        return bool(self.xcode_token or self.idms_token)

    def save(self):
        d = {"email": self.email, "adsid": self.adsid, "GsIdmsToken": self.idms_token, "sk": self.session_key,
             "c": self.c, "firstName": self.first_name, "lastName": self.last_name, "xcodeToken": self.xcode_token,
             "xcodeExpiry": int(self.xcode_expiry_ms)}
        state.write_private(self.path("account.plist"), plistlib.dumps(d, fmt=plistlib.FMT_XML))

    @classmethod
    def load(cls, home=""):
        try:
            with open(state.path(os.path.join(home, "account.plist")), "rb") as f:
                d = plistlib.load(f)
        except Exception:
            return None
        s = lambda k: d.get(k) if isinstance(d.get(k), str) else ""
        b = lambda k: bytes(d.get(k)) if isinstance(d.get(k), bytes) else b""
        a = cls(s("email"), s("adsid"), s("GsIdmsToken"), b("sk"), b("c"), s("firstName"), s("lastName"),
                s("xcodeToken"), d.get("xcodeExpiry") if isinstance(d.get("xcodeExpiry"), int) else 0, home)
        return a if a.email else None

    def token_fresh(self):
        return self.xcode_expiry_ms > time.time() * 1000 + 10 * 60 * 1000


def saved_session(home=""):
    """The account saved in `home` while it's signed in (not its email alone:
    `forget_session`)."""
    account = Account.load(home)
    return account if account and account.signed_in() else None


def forget_session(home=""):
    """Keeps only the email of the saved sign-in: the next one asks for the
    password."""
    account = Account.load(home)
    if account:
        Account(account.email, home=home).save()


def _session_hmac(key, label):
    return hmac.new(key, label.encode(), hashlib.sha256).digest()


def _gsa_failure(e):
    """HTTP failures from gsa.apple.com: a 503 is Apple refusing the request
    before it reads the anisette data, and a 429 left after the retries is
    throttling, so no other server would do better."""
    text = str(e)
    if "HTTP 503" in text:
        return ServiceRefused("HTTP 503")
    if "HTTP 429" in text:
        return Stop("Apple is limiting sign-ins for this account or network. Wait a while: every attempt can "
                    "extend the wait")
    return Other(text)


def _resync_sim(response):
    """The resync data (base64) of a response whose Status asks for an
    anisette resync (hsc 434)."""
    status = response.get("Status")
    if not isinstance(status, dict) or status.get("hsc") != 434:
        return None
    v = status.get("X-Apple-I-MD-DATA")
    if isinstance(v, str):
        return v
    if isinstance(v, bytes):
        return base64.b64encode(v).decode()
    return None


def _post(gs, url, body, extra=None):
    try:
        return gs.plist_post(url, body, extra)
    except RuntimeError as e:
        raise _gsa_failure(e) from e


def _other(f, *args):
    try:
        return f(*args)
    except LoginError:
        raise
    except anisette.AnisetteError as e:
        raise AnisetteFailed(str(e)) from e
    except anisette.NotMade as e:
        raise IdentityRefused(str(e)) from e
    except Exception as e:
        raise _gsa_failure(e) from e


# What srp_login ends in: ("logged_in", spd), ("devices", spd, sent) where
# `sent` means Apple pushed a code already (hsc 409), or ("phone", spd).

def srp_login(gs, email, password, status=None):
    url = _other(gs.url, "gsService")
    headers = _other(gs.headers)
    client = srp.Client(srp.GRANDSLAM)
    app = {"X-Apple-Client-App-Name": APP_NAME}

    def init(h):
        return request_body({"A2k": client.public(), "cpd": h.cpd(), "o": "init", "ps": ["s2k", "s2k_fo"],
                             "u": email})

    if status:
        status("Signing in to Apple")   # headers are in hand; the password exchange starts now
    r1 = _post(gs, url, init(headers), app)
    # Windows-library servers get hsc 434 (-22421) on a machine's first
    # sign-in, with resync data for ADI; once applied, the same request works.
    sim = _resync_sim(r1)
    if sim is not None:
        log("gsa: Apple asked for an anisette resync (hsc 434)")
        headers = _other(gs.resync, sim)
        r1 = _post(gs, url, init(headers), app)
    check(r1)

    def data(d, k):
        v = d.get(k)
        if not isinstance(v, bytes):
            raise Other("Apple's answer lacks %s" % k)
        return v

    salt, b_pub = data(r1, "s"), data(r1, "B")
    iterations, c = r1.get("i"), r1.get("c")
    if not isinstance(iterations, int):
        raise Other("no iteration count")
    if not isinstance(c, str):
        raise Other("no c")
    protocol = r1.get("sp") if isinstance(r1.get("sp"), str) else "s2k"
    if protocol not in ("s2k", "s2k_fo"):
        raise Other("Apple asked for an unsupported protocol: %s" % protocol)
    digest = hashlib.sha256(password.encode()).digest()
    pin = digest.hex().encode() if protocol == "s2k_fo" else digest
    derived = hashlib.pbkdf2_hmac("sha256", pin, salt, iterations, 32)
    x = srp.x_without_user(srp.GRANDSLAM, salt, derived)
    session = _other(client.process, email.encode(), salt, b_pub, x)

    r2 = _post(gs, url, request_body({"M1": session.client_proof, "c": c, "cpd": headers.cpd(), "o": "complete",
                                      "u": email}), app)
    check(r2)
    if not srp.same(data(r2, "M2"), session.server_proof):
        raise Other("Apple's server proof did not verify")
    sealed = data(r2, "spd")
    # isideload keys the session data on S, pysrp-based clients on H(S);
    # take whichever opens it (as the earlier Python sign-in did).
    spd = None
    for base in (session.premaster, hashlib.sha256(session.premaster).digest()):
        try:
            key, iv = _session_hmac(base, "extra data key:"), _session_hmac(base, "extra data iv:")[:16]
            spd = bare_plist(crypto.pkcs7_unpad(crypto.aes_cbc(key, iv, sealed, False)))
        except ValueError:
            spd = None
        if spd is not None:
            break
    if spd is None:
        raise Other("cannot decrypt Apple's session data")
    status = r2.get("Status") if isinstance(r2.get("Status"), dict) else {}
    au = status.get("au")
    if au == "trustedDeviceSecondaryAuth":
        log("gsa: Apple asks for a code from the trusted devices")
        return ("devices", spd, False)
    if au == "secondaryAuth":
        log("gsa: Apple asks for a code by phone")
        return ("phone", spd)
    # No second factor set up on the account: nothing more to do; `au=repair`
    # wins over `hsc==409` (SideStore/isideload), even when Apple sends no
    # `noTrustedDevices` and lists no trusted number.
    if au == "repair":
        log("gsa: no second factor on this Apple ID (repair)")
        return ("logged_in", spd)
    if au is not None:
        log("gsa: unknown extra step %s; continuing" % au)
    if status.get("hsc") == 409:
        log("gsa: Apple sent a code to the trusted devices (hsc 409)")
        return ("devices", spd, True)
    return ("logged_in", spd)


def _second_factor_headers(gs, spd, as_json):
    # One set of anisette headers for the whole second factor while it is
    # fresh (`headers_cached`); fakes in tests may only offer `headers`.
    a = _other(getattr(gs, "headers_cached", gs.headers))
    h = gs.base_headers(as_json)
    h.update(dict(a.pairs()))
    s = lambda k: spd.get(k) if isinstance(spd.get(k), str) else ""
    h["X-Apple-Identity-Token"] = base64.b64encode(("%s:%s" % (s("adsid"), s("GsIdmsToken"))).encode()).decode()
    h["X-Apple-I-MD-RINFO"] = a.routing_info
    return h


# Where a second-factor code goes: ("devices",) or ("phone", id, call).
DEVICES = ("devices",)


class Ways:
    """The account's ways to get a code, from GET /auth: its trusted numbers
    [(id, how it shows, calls only)], and whether Apple says it has no
    trusted devices."""

    def __init__(self, numbers=(), no_devices=False):
        self.numbers, self.no_devices = list(numbers), no_devices


def ways_of(reply):
    numbers = []
    listed = reply.get("trustedPhoneNumbers") if isinstance(reply, dict) else None
    for n in listed if isinstance(listed, list) else []:
        if isinstance(n, dict) and isinstance(n.get("id"), int) and n["id"] >= 0:
            shown = n.get("numberWithDialCode") if isinstance(n.get("numberWithDialCode"), str) else \
                "your trusted number"
            numbers.append((n["id"], shown, n.get("pushMode") == "voice"))
    no_devices = isinstance(reply, dict) and reply.get("noTrustedDevices") is True
    return Ways(numbers, no_devices)


def _json(resp):
    try:
        v = json.loads(resp.read() or b"null")
        return v if isinstance(v, dict) else {}
    except (ValueError, http.HttpError):
        return {}


def account_ways(gs, spd):
    try:
        r = gs.http.get("https://gsa.apple.com/auth", headers=_second_factor_headers(gs, spd, True))
    except http.HttpError as e:
        raise Other(str(e)) from e
    reply = _json(r)
    ways = ways_of(reply)
    log("gsa: the account's ways (%d): %d trusted number(s), trusted devices %s, type %s" % (
        r.status, len(ways.numbers), "none" if ways.no_devices else "maybe", reply.get("authenticationType", "?")))
    return ways


def service_error(reply):
    """Apple's first `serviceErrors` entry of a JSON answer: (code, words)."""
    errors = reply.get("serviceErrors") if isinstance(reply, dict) else None
    if not isinstance(errors, list) or not errors or not isinstance(errors[0], dict):
        return None
    e = errors[0]
    text = lambda k: e.get(k) if isinstance(e.get(k), str) else ""
    return text("code"), ": ".join(t for t in (text("title"), text("message")) if t)


def send_code(gs, spd, way):
    """Asks Apple to send a code `way`: (None, way, note) when one is on its
    way (or the last one still holds; `note` says so for -22979/-22981),
    else (why Apple would not, way, None). The
    devices' request may be turned away (a bare 403) with a code pushed all
    the same. A number: PUT /auth/verify/phone, "sms" or "voice" (a call
    reads the code out); a 412 names the number Apple has when ours is not
    it (its id is not always 1, xtool #424); -22979/-22981 (codes sent
    recently) leave the last one valid; a bare 403 (Apple refusing the old
    Mac's client since October 2026) or e.g. -28248 is a refusal."""
    try:
        if way == DEVICES:
            r = gs.http.get(gs.url("trustedDeviceSecondaryAuth"), headers=_second_factor_headers(gs, spd, False))
            r.read()
            log("gsa: code to the trusted devices requested (%d)" % r.status)
            return None, way, None
        _, number, call = way
        mode = "voice" if call else "sms"
        for retried in (False, True):
            r = gs.http.put("https://gsa.apple.com/auth/verify/phone", headers=_second_factor_headers(gs, spd, True),
                            json={"phoneNumber": {"id": number}, "mode": mode})
            reply = _json(r)
            error = service_error(reply)
            log("gsa: code by %s to number %d requested (%d)%s" % (mode, number, r.status,
                                                                  ": %s %s" % error if error else ""))
            way = ("phone", number, call)
            if 200 <= r.status < 300:
                return None, way, None
            if r.status == 412:
                listed = ways_of(reply).numbers
                theirs = listed[0][0] if listed else None
                if theirs is not None and theirs != number and not retried:
                    number = theirs
                    continue
                return None, way, None
            if error and error[0] in ("-22979", "-22981"):
                return None, way, ("Apple says too many codes have been sent. "
                                   "Enter the last one you received.")
            return ("%s %s" % error if error else "HTTP %d" % r.status), way, None
        return None, way, None
    except (http.HttpError, RuntimeError) as e:
        raise Other(str(e)) from e


def check_code(gs, spd, way, code):
    """Whether Apple takes `code` for `way` (False: a wrong code)."""
    try:
        if way == DEVICES:
            h = _second_factor_headers(gs, spd, False)
            h["security-code"] = code
            reply = bare_plist(gs.http.get(gs.url("validateCode"), headers=h).read()) or {}
            try:
                check(reply)
                return True
            except Other as e:
                if "-21669" in str(e):
                    return False
                raise
        _, number, call = way
        r = gs.http.post("https://gsa.apple.com/auth/verify/phone/securitycode",
                         headers=_second_factor_headers(gs, spd, True),
                         json={"securityCode": {"code": code}, "phoneNumber": {"id": number},
                               "mode": "voice" if call else "sms"})
        reply = _json(r)
        if 200 <= r.status < 300:
            return True
        error = service_error(reply)
        if error and error[0] != "-21669":
            raise Other("Apple refused the code: %s %s" % error)
        return False
    except (http.HttpError, RuntimeError) as e:
        raise Other(str(e)) from e


class CodePrompt:
    """What the user is shown, in one popup that changes in place:

    * phase "choose": several destinations; nothing is sent until one is
      tapped. `options` are the ways [(answer, label)].
    * phase "sending": one destination (or the one just chosen); the popup
      is up first saying where the code is going, then `work()` sends it
      and returns the next prompt (the same popup becomes it), or raises
      NoCode when Apple definitively refused before any code went out.
    * phase "input": type the code; `options` are the other ways and
      "again". `retry` offers re-checking the code already typed (the
      check itself never reached Apple), answering "retry".

    Answers: a way ("text:<id>", "call:<id>", "devices"), "again", "retry",
    the six digits, or None for cancel."""

    def __init__(self, message, options, phase="input", retry=False, work=None):
        self.message, self.options = message, options
        self.phase, self.retry, self.work = phase, retry, work


def _shown(ways, number):
    return next((s for i, s, _ in ways.numbers if i == number), "your trusted number")


def _way_options(ways):
    """Every way a code can be sent [(answer, label)], texts and calls per
    number and the devices; no "again"."""
    options = []
    for number, label, calls_only in ways.numbers:
        if not calls_only:
            options.append(("text:%d" % number, "Text %s" % label))
        options.append(("call:%d" % number, "Call %s" % label))
    if not ways.no_devices:
        options.append(("devices", "Send it to my Apple devices"))
    return options


def prompt(way, ways, hint=None, retry=False):
    """The input prompt for a code already on its way to `way`."""
    if way == DEVICES:
        sent = "Enter the code Apple sent to your Apple devices."
    elif way[2]:
        sent = "Apple is calling %s: enter the code it reads out." % _shown(ways, way[1])
    else:
        sent = "Enter the code Apple texted to %s." % _shown(ways, way[1])
    options = _way_options(ways) + [("again", "Send the code again")]
    return CodePrompt("%s %s" % (hint, sent) if hint else sent, options, retry=retry)


def sending_prompt(way, ways, work):
    """The popup shown before the code is sent to `way`."""
    if way == DEVICES:
        message = "Sending a code to your Apple devices…"
    elif way[2]:
        message = "Calling %s to read out a code…" % _shown(ways, way[1])
    else:
        message = "Texting a code to %s…" % _shown(ways, way[1])
    return CodePrompt(message, [], phase="sending", work=work)


def answer_of(text):
    """("code", digits), ("way", way), ("again",) or ("retry",)."""
    text = text.strip()
    if text in ("again", "retry"):
        return (text,)
    kind, _, rest = text.partition(":")
    if kind in ("text", "call") and rest.isdigit():
        return ("way", ("phone", int(rest), kind == "call"))
    if text == "devices":
        return ("way", DEVICES)
    return ("code", "".join(ch for ch in text if ch.isascii() and ch.isdigit()))


def second_factor(gs, spd, by_phone, sent, ask, flow=None, status=None):
    """The second factor, in one popup: choose a destination when there are
    several, the popup up saying "sending" before the code goes out when
    there is one (or after the choice), then type it. A code Apple already
    pushed (`sent`, hsc 409) goes straight to typing; nothing more is sent.

    `flow` is the whole sign-in's state: once a code has gone out (pushed,
    chosen, resent — or a send whose outcome never came back, which may
    have gone out), `flow["code_sent"]` stays set and `login` stops
    switching servers and identities, which would only send more codes.
    Before that, Apple refusing to send the way it asked for, or an account
    with nowhere to send one, is NoCode at once, so the other client is
    tried: Apple may not ask that one for a code."""
    flow = flow if flow is not None else {}

    def say(text):
        if status:
            status(text)
    if sent:
        flow["code_sent"] = True
    ways = account_ways(gs, spd)
    if not ways.numbers and ways.no_devices:
        raise NoCode("this Apple ID has no trusted phone number or Apple device")
    if by_phone:
        # `secondaryAuth` names no number: the first that takes texts (Apple's id 1 when /auth lists none).
        first = next((n for n in ways.numbers if not n[2]), ways.numbers[0] if ways.numbers else None)
        way = ("phone", first[0], first[2]) if first else ("phone", 1, False)
    else:
        way = DEVICES
    # Destinations, not spellings: one number texted or called is one
    # destination and needs no choice; devices plus a number, or several
    # numbers, is a choice the user makes before anything is sent.
    destinations = len(ways.numbers) + (0 if ways.no_devices else 1)
    chosen = sent            # a pushed code, or a way the user picked
    hint, retry, last_code, wrong = None, False, None, 0
    need_send = not sent
    if need_send and destinations > 1:
        say("Choose how the code is sent.")
        answer = ask(CodePrompt("Choose how the code is sent.", _way_options(ways), phase="choose"))
        if answer is None:
            raise Cancelled()
        a = answer_of(answer)
        if a[0] != "way":
            raise Cancelled()
        way, chosen = a[1], True
    while True:
        if need_send:
            box = {"way": way}

            def work(way=way, chosen=chosen, box=box):
                was_sent = flow.get("code_sent", False)
                # Set before the request: if its outcome never comes back,
                # the code may still have gone out, so no automatic retry
                # may send another. A definite refusal restores it.
                flow["code_sent"] = True
                try:
                    why, new_way, note = send_code(gs, spd, way)
                except LoginError as e:
                    log("gsa: sending the code did not finish (%s); asking for the last code received" % e)
                    say("Waiting for the verification code")
                    return prompt(way, ways, "It isn't confirmed the code was sent: if one arrived, "
                                             "enter the last one you received; if none did, choose "
                                             "Send the code again.")
                if why is not None:
                    flow["code_sent"] = was_sent
                    if not chosen and not was_sent:
                        raise NoCode(why)
                    say("Waiting for the verification code")
                    return prompt(way, ways, "Apple did not send it that way (%s): choose another." % why)
                box["way"] = new_way
                say("Waiting for the verification code")
                return prompt(new_way, ways, note)

            # `ask` shows the sending popup, runs work() under it, and the
            # same popup becomes the input prompt work() returns; its answer
            # is the user's. Fakes in tests do the same in one call.
            answer = ask(sending_prompt(way, ways, work))
            way = box["way"]
            need_send = False
        else:
            say("Waiting for the verification code")
            answer = ask(prompt(way, ways, hint, retry=retry))
        hint, retry = None, False
        if answer is None:
            raise Cancelled()
        a = answer_of(answer)
        if a[0] == "way":
            way, chosen, need_send = a[1], True, True
        elif a[0] == "again":
            chosen, need_send = True, True
        elif a[0] == "retry" and last_code or a[0] == "code" and len(a[1]) == 6:
            # A fresh code, or the same one re-checked after the check
            # itself never reached Apple ("retry").
            last_code = last_code if a[0] == "retry" else a[1]
            a = ("code", last_code)
            say("Verifying the code")
            try:
                ok = check_code(gs, spd, way, a[1])
            except LoginError as e:
                # The check never reached Apple (the anisette server timed
                # out, the connection dropped): the code is still good and
                # still the only one sent. Stay in the popup and offer
                # re-checking the same code; never restart the sign-in.
                log("gsa: checking the code did not finish (%s); offering to check the same code again" % e)
                hint = ("The server didn't answer, so the code wasn't checked. "
                        "Tap Check the code again to check the same code; no new code will be sent.")
                retry = True
                continue
            if ok:
                return
            wrong += 1
            hint = "That code was wrong or has expired. Try again."
        else:
            hint = "The code has 6 digits."
        if wrong >= 8:
            raise Other("too many tries for the verification code")

def app_token(gs, account):
    app = "com.apple.gs.xcode.auth"
    headers = _other(gs.headers)
    checksum = hmac.new(account.session_key, b"apptokens" + account.adsid.encode() + app.encode(),
                        hashlib.sha256).digest()
    request = {"app": [app], "c": account.c, "checksum": checksum, "cpd": headers.cpd(), "o": "apptokens",
               "u": account.adsid, "t": account.idms_token}
    reply = _post(gs, _other(gs.url, "gsService"), request_body(request))
    check(reply)
    sealed = reply.get("et")
    if not isinstance(sealed, bytes):
        raise Other("no encrypted token")
    if len(sealed) < 35 or sealed[:3] != b"XYZ":
        raise Other("unknown app token format")
    try:
        opened = crypto.aes_gcm_open(account.session_key, sealed[3:19], sealed[19:], sealed[:3])
    except ValueError:
        raise Other("cannot decrypt the app token")
    token = bare_plist(opened)
    if token is None:
        raise Other("the app token is not a plist")
    if token.get("status-code") != 200:
        raise Other("app token refused: %r" % token)
    entry = (token.get("t") or {}).get(app) if isinstance(token.get("t"), dict) else None
    if not isinstance(entry, dict):
        raise Other("no xcode token")
    account.xcode_token = entry.get("token") if isinstance(entry.get("token"), str) else ""
    account.xcode_expiry_ms = entry.get("expiry") if isinstance(entry.get("expiry"), int) else 0


def login_on(gs, email, password, ask, flow=None, status=None):
    """Full sign-in on one anisette server. `flow` carries the code-sent
    brake across the second SRP and the app token (`second_factor`)."""
    stage = srp_login(gs, email, password, status)
    for _ in range(2):
        if stage[0] == "logged_in":
            break
        if stage[0] == "devices":
            second_factor(gs, stage[1], False, stage[2], ask, flow, status)
        else:
            second_factor(gs, stage[1], True, False, ask, flow, status)
        stage = srp_login(gs, email, password, status)
    if stage[0] != "logged_in":
        raise Other("Apple kept asking for a second factor")
    spd = stage[1]
    s = lambda k: spd.get(k) if isinstance(spd.get(k), str) else ""
    b = lambda k: bytes(spd.get(k)) if isinstance(spd.get(k), bytes) else b""
    account = Account(email, s("adsid"), s("GsIdmsToken"), b("sk"), b("c"), s("fn"), s("ln"))
    if status:
        status("Signing in to Apple")   # the app token: the last step of signing in
    app_token(gs, account)
    return account


def _save_route(server, claim, home="", info=None):
    """The route that signed in, and with it what was actually claimed to
    Apple (`info`: client info and user agent, without anything set by
    hand), so a resume needn't ask the server what it advertises first.
    A client info set by hand is never kept: it is read from the config
    each time, as it stands then."""
    lines = [server, claim]
    if info and claim != anisette.CUSTOM and info.get("client_info"):
        lines += [info["client_info"], info.get("user_agent") or ""]
    try:
        state.write_private(state.path(os.path.join(home, "anisette-server")), "\n".join(lines))
    except OSError:
        pass


def _route_lines(home=""):
    return [l.strip() for l in state.read_text(os.path.join(home, "anisette-server")).splitlines()]


def saved_route(home=""):
    """(server, claim) that signed the account in `home` in last, or None."""
    lines = _route_lines(home)
    if not lines or not lines[0]:
        return None
    claim = lines[1] if len(lines) > 1 and lines[1] in anisette.CLAIMS + (anisette.CUSTOM,) else anisette.ADVERTISED
    return lines[0], claim


def saved_route_info(home=""):
    """What the saved sign-in claimed to Apple, as the server advertised it
    then, or None (signed in before it was kept, or claimed by hand)."""
    route, lines = saved_route(home), _route_lines(home)
    if route is None or route[1] == anisette.CUSTOM or len(lines) < 3 or not lines[2]:
        return None
    return {"client_info": lines[2], "user_agent": lines[3] if len(lines) > 3 else ""}


def _base_info(claim, adv):
    """What `claim` through a server advertising `adv` claims, without the
    client config set by hand laid over it: what `_save_route` keeps."""
    if not isinstance(adv, dict) or not adv.get("client_info"):
        return None
    return anisette.claim_info(claim, adv, {})


def failure_kind(e):
    """Why a sign-in step failed, in the ways every caller answers the
    same, whichever route it took: "temporary" (no connection, a server
    or Apple stumbling, an answer that says nothing sure -- the saved
    sign-in is kept and no password is asked), "wait" (Apple is limiting
    sign-ins: a password would only make it worse), "locked" (the
    account itself is locked and must be unlocked with Apple first),
    "expired" (the saved sign-in is really gone, or the identity
    it belongs to is refused: sign in again with the password), "local"
    (this iPhone failed to generate anisette data itself: the one
    failure the caller asks about a server for), and "cancelled".

    The local route wraps what really failed in LocalFailed, so it is
    unwrapped first: Apple stumbling on the local route is temporary,
    exactly as on a server, and only generation itself is "local". By
    Apple's error number, not by the error's class: -20101 is the
    credential refused, -20970 says nothing about it, -22406 is Apple
    throttling or not believing the identity. What isn't recognised is
    temporary: taken for expired by mistake it would burn a whole
    sign-in, which is the step that draws codes, limits and refusals."""
    if isinstance(e, LocalFailed):
        if e.cause is None or isinstance(e.cause, anisette.AnisetteError):
            return "local"     # generation itself; no cause kept is that too
        return failure_kind(e.cause)
    if isinstance(e, Cancelled):
        return "cancelled"
    if isinstance(e, Stop):
        return "locked" if e.code == -20209 else "wait"
    if isinstance(e, WrongPassword):
        return {-20101: "expired", -22406: "wait"}.get(e.code, "temporary")
    if isinstance(e, IdentityRefused):
        return "expired"
    if isinstance(e, anisette.NotMade):
        code = str(e).split(" ", 1)[0]
        if code in ("-29004", "-80045", "-80046", "-23782", "-22410"):
            return "expired"
        return "wait" if code == "429" else "temporary"
    if isinstance(e, RuntimeError) and (str(e) == "not signed in" or "cannot sign in as" in str(e)):
        return "expired"       # nothing saved, or no session can be made as claimed
    return "temporary"         # Offline and Unreachable land here too


def _claim_refused(e):
    """Whether Apple refused what the sign-in claimed to be -- the one
    resume failure a different claim from the server could get past.
    Network and server stumbles say nothing about the claim, and asking
    the server what it advertises now would only wait on the same
    trouble."""
    if isinstance(e, (ServiceRefused, IdentityRefused)):
        return True
    if isinstance(e, anisette.NotMade):
        return failure_kind(e) == "expired"
    return isinstance(e, RuntimeError) and "cannot sign in as" in str(e)


def candidate_servers(client, home=""):
    """The server chosen in Options alone; else the saved server first, then
    ours, then macOS- and Windows-library servers from SideStore's live list
    (kind 2 and 1) we do not know yet."""
    c = anisette.chosen()
    if c:
        return [c]
    route = saved_route(home)
    # "local" is a route, not a server to ask: a sign-in that falls back
    # to servers (the user picked it) starts from the server list.
    out = [route[0]] if route and route[0] != "local" else []
    out += [s for s in anisette.SERVERS if s not in out]
    for a in _listed_servers(client):
        if a not in out:
            out.append(a)
    return out


def _listed_servers(client):
    """Extra servers from SideStore's live list, cached a day: sign-in used
    to fetch it (up to 10 s) before trying even the saved server (Ann). A
    stale cache still serves when the fetch fails."""
    try:
        saved = json.loads(state.read_text("anisette-servers.json"))
        cached = [a for a in saved["servers"] if isinstance(a, str)]
        if time.time() - saved["at"] < 86400:
            return cached
    except (ValueError, KeyError, TypeError):
        cached = []
    try:
        listed = client.get(SERVER_LIST, timeout=10).json().get("servers") or []
    except (http.HttpError, AttributeError):
        return cached
    out = []
    for s in listed:
        if isinstance(s, dict) and s.get("kind") in (1, 2) and isinstance(s.get("address"), str):
            a = s["address"].rstrip("/")
            if a.startswith("https://") and a not in out:
                out.append(a)
    try:
        state.write_private(state.path("anisette-servers.json"),
                            json.dumps({"at": time.time(), "servers": out}))
    except OSError:
        pass
    return out


def check_online():
    """Offline, once an anisette server couldn't be reached and Apple can't be
    either: trying the other servers would only take time."""
    try:
        http_client().get(URL_BAG, timeout=15).read()
    except http.HttpError as e:
        raise Offline(str(e)) from e


def login_through(gs, email, password, ask, trying, keep, flow=None, status=None):
    """`login_on`, with another anisette identity each time Apple refuses the
    one it's offered (-29004), up to IDENTITIES of them; not once a code was
    asked for, which each new one would ask for again. `trying()` before each;
    `keep`: whether the saved sign-in's token belongs to the first.

    -20970 once, before any code: Apple may be refusing the serial number
    the identity was made with (the shared C02000000000 from 2027-01-01), so
    another identity with a fresh random one is tried, saying so through
    `status`; a second -20970, a wrong password, or one set by hand (never
    overridden) stops as before, with the same words. `status` also says
    each real step as it starts -- provisioning a new identity, the
    password exchange, waiting for and verifying a code -- so the line
    never sits on an old stage while sign-in moves on."""
    flow = flow if flow is not None else {}
    said = [None]

    def say(text):
        # Each milestone once, as its step starts; the same words twice
        # in a row (trying, then the password exchange) are one stage.
        if status and text != said[0]:
            said[0] = text
            status(text)

    def asking(prompt):
        asked.append(prompt)
        return ask(prompt)

    # Provisioning happens deep inside asking for headers, whenever the
    # identity in hand isn't made yet (a fresh one, a swapped one, one
    # Apple aged out): the anisette says so at that moment, and only
    # then. The local route reports its own stages and doesn't call it.
    gs.anisette.on_provision = lambda: say("Setting up a new sign-in identity")

    def trying_now():
        text = trying()
        if isinstance(text, str):
            said[0] = text

    try:
        return _login_through(gs, email, password, asking, trying_now, keep, flow, say)
    finally:
        gs.anisette.on_provision = None


def _login_through(gs, email, password, asking, trying, keep, flow, say):
    asked = []
    serial_retry = False

    def ask(prompt):
        asked.append(prompt)
        return asking(prompt)

    for n in range(1, IDENTITIES + 1):
        if serial_retry:
            serial_retry = False
            say("Retrying with a new random serial number")
        else:
            trying()
        try:
            return login_on(gs, email, password, ask, flow, say)
        except WrongPassword as e:
            if (not str(e.args[0]).startswith("-20970") or asked or flow.get("code_sent")
                    or "customSerialNumber" in gs.anisette.config
                    or gs.anisette.serial_refusals >= anisette.SERIAL_TRIES
                    or flow.get("serial_retried")):
                raise
            flow["serial_retried"] = True
            serial_retry = True
            with gs.anisette_lock:
                gs.anisette.replace(keep, count=False)
            gs.forget_headers()
            log("gsa: Apple refused this sign-in (-20970); retrying once with a new random serial number")
        except Mismatch:
            # The last one is given up as well: the next sign-in needn't start with it.
            with gs.anisette_lock:
                gs.anisette.replace(keep)
            gs.forget_headers()
            if asked or flow.get("code_sent") or n == IDENTITIES:
                raise
            log("gsa: Apple refused this anisette identity (-29004); trying another (%d of %d)" % (n + 1, IDENTITIES))


def _says(e):
    """How much a failed attempt says about why sign-in failed: 2, Apple's
    answer about this account; 1, Apple refusing the device sign-in reported
    or its anisette identity, which another server may get past; 0, nothing
    from Apple."""
    if isinstance(e, AnisetteFailed):
        return 0
    return 1 if isinstance(e, (ServiceRefused, IdentityRefused)) else 2


def _after_code(e):
    """The one answer once a verification code has gone out and the
    sign-in still can't finish: stop, rather than start over and send
    another code."""
    return Other("A verification code was already sent and this sign-in couldn't finish "
                 "(%s). Automatic retries stopped so no more codes are sent; "
                 "sign in again by hand." % e)


def login(email, password, ask, status, store_client, home="", local=None, progress=None, cancel=None):
    if anisette.local_enabled() if local is None else local:
        # One route only, read once: no Auto rotate, no silent server
        # fallback. -29004 identity swaps share login_through's cap.
        flow, attempts = {}, 0

        def trying():
            nonlocal attempts
            attempts += 1
            text = ("Signing in to Apple" if attempts == 1
                    else "Signing in to Apple (attempt %d)" % attempts)
            status(text)
            return text
        gs = None
        try:
            gs = GrandSlam("local", {}, anisette.CURRENT_MAC, home, progress, cancel)
            account = login_through(gs, email.strip().lower(), password, ask,
                                    trying, saved_session(home) is not None, flow, status)
        except (WrongPassword, Stop, Cancelled):
            raise
        except LocalFailed as e:
            # The code-sent brake covers generation itself too: asking
            # about a server here would sign in again and send another
            # code. Before any code, generation failing still asks.
            if flow.get("code_sent") and (failure_kind(e) == "local"
                                          or isinstance(e.cause, IdentityRefused)):
                log("gsa: stopping after a code was sent (%s); not asking about a server" % e)
                raise _after_code(e) from e
            raise
        except LoginError as e:
            if flow.get("code_sent"):
                raise
            stage = getattr(gs.anisette, "stage", "") if gs is not None else ""
            raise LocalFailed(str(e), stage, cause=e) from e
        account.home = home
        # The route is saved like a server's: the saved sign-in is
        # resumed through this iPhone's own identity after a restart,
        # whatever the switch says then (it governs new sign-ins).
        _save_route("local", anisette.CURRENT_MAC, home)
        with gs.anisette_lock:
            gs.anisette.signed_in()
        return gs, account
    return _login_servers(email, password, ask, status, store_client, home)


def _login_servers(email, password, ask, status, store_client, home=""):
    """Signs in through every server and claim in turn until one works.
    `home`: the account's folder (accounts.home_for).

    * -29004: Apple refused the anisette identity; another is offered, up to
      IDENTITIES of them (`login_through`). After a second server's it isn't
      luck any more, and the rest that report the same kind of machine are
      skipped, rather than leave dozens of identities on servers people run
      for free.
    * HTTP 503 from Apple, or -80045/-80046/-23782/-22410: Apple refused that
      client or identity before looking at the password; the next claim or
      server is tried. A claim refused with 503 on two servers is skipped
      after that (SideInstaller's AppleRefusals).
    * No code (NoCode): the other claim is tried; that claim is not tried
      again on other servers (Apple decides it by the client).
    * -20101/-22406 (credentials) stop at once: more attempts with the same
      password risk a lock. -20970 is retried once with a new random serial
      number (`login_through`), then stops the same way.
    * 429, a locked account and Apple not being reachable stop at once.
    * Once a verification code has gone out (`flow["code_sent"]`), any
      failure stops at once: switching server or identity and starting
      over would only send another code.

    Of the errors that say most about why (`_says`), it ends with the first:
    servers are tried most likely to work first."""
    email = email.strip().lower()
    flow = {}       # code_sent: the brake, once a code has gone out
    shown, online, attempts = None, False, 0
    refused, no_code, mismatched = [], [], []
    route = saved_route(home)

    def failed(e):
        nonlocal shown
        if shown is None or _says(e) > _says(shown):
            shown = e

    def trying():
        nonlocal attempts
        attempts += 1
        text = ("Signing in to Apple" if attempts == 1
                else "Signing in to Apple (attempt %d)" % attempts)
        status(text)
        return text

    for server in candidate_servers(store_client, home):
        host = server.removeprefix("https://")
        try:
            adv = anisette.advertised(http_client(), server)
        except anisette.AnisetteError as e:
            log("gsa: %s" % e)
            if not e.reached and not online:
                check_online()
            online = True
            failed(AnisetteFailed(str(e)))
            continue
        online = True
        claims = list(anisette.claims())
        if route and route[0] == server and route[1] in claims:
            claims.remove(route[1])
            claims.insert(0, route[1])
        for claim in claims:
            info = anisette.claim_info(claim, adv)
            if info is None or refused.count(claim) >= 2 or claim in no_code:
                continue
            machine = "a Mac" if anisette.mac_version(info["client_info"]) else "a PC"
            if mismatched.count(machine) >= 2:
                log("gsa: %s skipped: Apple refused every identity siboot V offered as %s" % (host, machine))
                continue
            # The claim's name only: the client info itself (machine, system,
            # build) is built in and never written to the log (redact.py
            # takes it out of any other line that carries it).
            log("gsa: trying %s as %s" % (host, claim))
            try:
                gs = GrandSlam(server, adv, claim, home)
                account = login_through(gs, email, password, ask, trying, route == (server, claim) and
                                        saved_session(home) is not None, flow, status)
                account.home = home
                _save_route(server, claim, home, _base_info(claim, adv))
                with gs.anisette_lock:
                    gs.anisette.signed_in()
                return gs, account
            except (WrongPassword, Stop, Cancelled):
                raise
            except LoginError as e:
                if flow.get("code_sent"):
                    # A code has gone out: switching server or identity and
                    # starting over would only send another (and another,
                    # until Apple refuses to send more). Stop here; the
                    # user re-signs-in by hand if they want another code.
                    log("gsa: stopping after a code was sent (%s: %s); not switching server or identity"
                        % (host, e))
                    if isinstance(e, (Mismatch, ServiceRefused, NoCode, IdentityRefused)):
                        raise _after_code(e) from e
                    raise
                if isinstance(e, Mismatch):
                    log("gsa: %s: Apple refused every identity offered through it (%s)" % (host, e.args[0]))
                    mismatched.append(machine)
                    failed(e)
                    break       # it's the identity, whatever is claimed
                if isinstance(e, ServiceRefused):
                    log("gsa: %s as %s: %s" % (host, claim, e.args[0]))
                    refused.append(claim)
                    failed(e)
                    continue
                if isinstance(e, NoCode):
                    log("gsa: %s as %s: Apple sent no code (%s)" % (host, claim, e.args[0]))
                    no_code.append(claim)
                    failed(e)
                    continue
                if isinstance(e, IdentityRefused):
                    log("gsa: %s as %s: identity refused (%s)" % (host, claim, e.args[0]))
                    with gs.anisette_lock:
                        gs.anisette.forget()
                    failed(e)
                    continue
                if isinstance(e, Unreachable):
                    log("gsa: stopping: the anisette server isn't the problem, so another wouldn't help")
                    raise
                log("gsa: %s as %s: %s" % (host, claim, e))
                failed(e)
    if shown is None:
        raise Other("no anisette server siboot V can sign in through")
    if isinstance(shown, AnisetteFailed):
        raise AnisetteFailed(
            "“%s” didn't work (%s). Pick Auto rotate in Settings › Anisette server, and siboot V tries the others too."
            % (host_of(anisette.chosen()), shown) if anisette.chosen() else
            "No anisette server worked, and sign-in needs one (%s). Try again later." % shown)
    if _says(shown) == 1 and anisette.client_config():
        raise Other("%s. It may be the client config: it isn't siboot V's own. Reset it in Settings › Client config, "
                    "then try again." % str(shown).rstrip("."))
    raise shown


def host_of(server):
    return server.split("://", 1)[-1].rstrip("/")


def resume(keep=None, home="", progress=None, cancel=None):
    """Reuses the session saved in `home`: refreshes the Xcode token without a
    password, through the route that signed in (the token belongs to that
    anisette identity): a server and claim, or this iPhone itself when the
    sign-in was local -- the switch governs new sign-ins only, so a local
    account resumes locally even with it off, and an account with no saved
    route (signed in before routes were kept) resumes through a server.
    What the sign-in claimed is kept with the route (`_save_route`), so the
    server isn't asked what it advertises first; an account from before
    that is asked once and kept when the resume works, never when it
    fails. A token that still lasts resumes with no request at all.
    Offline or Unreachable when no password would help either; LocalFailed
    (its `cause` what really failed) when the local route fails, so the
    caller can ask about a server instead of switching silently. Other
    failures come back as they are, for `failure_kind`. `keep(account)`
    saves what was renewed (Account.save)."""
    account = saved_session(home)
    if account is None:
        raise RuntimeError("not signed in")
    route = saved_route(home) or (anisette.chosen() or anisette.SERVERS[0], anisette.ADVERTISED)
    stale = not account.token_fresh()
    if route[0] == "local":
        gs = None
        try:
            gs = GrandSlam("local", {}, anisette.CURRENT_MAC, home, progress, cancel)
            if stale:
                app_token(gs, account)
        except (Offline, Unreachable, Cancelled):
            raise
        except LocalFailed:
            if cancel is not None and cancel.is_set():
                raise Cancelled()
            raise
        except (LoginError, anisette.AnisetteError, RuntimeError) as e:
            if cancel is not None and cancel.is_set():
                raise Cancelled() from e
            stage = getattr(gs.anisette, "stage", "") if gs is not None else ""
            raise LocalFailed(str(e), stage, cause=e) from e
    else:
        server, claim = route
        kept = saved_route_info(home)
        if kept is not None:
            adv = kept
        elif claim == anisette.CUSTOM:
            # Claimed by hand: read from the config as it stands, and the
            # server needn't be asked what it advertises to claim it.
            adv = {"client_info": anisette.client_config().get("clientInfo", ""), "user_agent": ""}
        else:
            # Signed in before the claim was kept: asked once, and kept
            # below when the resume works.
            adv = _advertised(server)
        try:
            gs = _resume_through(server, claim, adv, account, stale, home)
        except Exception as e:
            # The kept claim refused: the server may claim another
            # machine now. Ask it once; only a different claim is worth
            # another try (another identity file, maybe a new identity).
            # Anything else -- no connection, a server stumbling, Apple
            # limiting sign-ins, the credential itself refused -- says
            # nothing about the claim, so the server isn't asked. The
            # settings' server choice plays no part: the saved sign-in
            # belongs to this route.
            if kept is None or not _claim_refused(e):
                raise
            try:
                fresh = _advertised(server)
            except Exception:
                raise e
            if _base_info(claim, fresh) in (None, _base_info(claim, adv)):
                raise
            log("gsa: %s claims another machine now; resuming as that" % host_of(server))
            adv = fresh
            gs = _resume_through(server, claim, adv, account, stale, home)
        if claim != anisette.CUSTOM and _base_info(claim, adv) != kept:
            _save_route(server, claim, home, _base_info(claim, adv))
    if stale:
        try:
            (keep or Account.save)(account)
        except OSError:
            pass
    return gs, account


def _advertised(server):
    try:
        return anisette.advertised(http_client(), server)
    except anisette.AnisetteError as e:
        if not e.reached:
            check_online()
        raise


def _resume_through(server, claim, adv, account, stale, home):
    gs = GrandSlam(server, adv, claim, home)
    if stale:
        app_token(gs, account)
    return gs

def probe(server, claim):
    """Whether Apple takes `claim` through `server` right now, asked with a
    made-up account (Options › Run checks): -20970 means Apple read the
    request and looked the account up; HTTP 503 or -8004x mean it refused the
    client or identity. No real account or password is involved."""
    try:
        gs = GrandSlam(server, anisette.advertised(http_client(), server), claim)
    except (RuntimeError, LoginError) as e:
        return str(e)
    email = "siboot.probe%s@icloud.com" % os.urandom(4).hex()
    try:
        login_on(gs, email, "not-a-password", lambda prompt: None)
        return "signed in?"
    except WrongPassword as e:
        return "Apple accepts it" if e.args[0].startswith("-20970") else "%s(%s)" % (type(e).__name__, e.args[0])
    except ServiceRefused as e:
        return "Apple refuses it (%s)" % e.args[0]
    except LoginError as e:
        return "%s(%s)" % (type(e).__name__, e.args[0] if e.args else "")

"""Tools › Certificates: a certificate and provisioning profile the user
imported, to sign with in place of the Apple ID (SideInstaller's
ImportedCertificates and its core's identity.rs): a paid developer account's
development or distribution certificate, which lasts a year, or an enterprise
one. Apple isn't asked anything: the profile already names the team, the App
ID, the devices and the entitlements, so there's no sign-in and no App ID or
device to register, and an app lasts until the profile or the certificate runs
out, not seven days.

`inspect` reads a pair before it's kept, and refuses one iOS wouldn't install
anything signed with. A kept one is a private file of siboot's own
(certificates/<id>.json) with the certificate, its key and the profile: the
.p12's password is only needed to open it once, and isn't kept."""

import base64
import hashlib
import io
import json
import os
import re
import zipfile

from . import crypto, der, install, state
from .log import line as log
from .redact import masked_team
from .sign import bundle, p12

FOLDER = "certificates"
# What a profile lets apps signed with it be installed through: the devices it
# lists, debuggable; those devices; any device (in-house); the App Store alone.
DEVELOPMENT, ADHOC, ENTERPRISE, APPSTORE = "development", "adhoc", "enterprise", "appstore"
KINDS = {DEVELOPMENT: "Development", ADHOC: "Ad Hoc", ENTERPRISE: "Enterprise", APPSTORE: "App Store"}
GROUPS = "com.apple.security.application-groups"
SIDESTORE_GROUP = "group.com.SideStore.SideStore"
NOT_A_PAIR = "That .zip doesn't hold a .p12 and a .mobileprovision."
MOST = 4 << 20      # a certificate, a profile or a seller's zip is far smaller


class CertificateError(Exception):
    pass


class WrongPassword(CertificateError):
    def __init__(self):
        super().__init__("That password doesn't open the .p12 file.")


def _strings(v):
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _text(v):
    return v if isinstance(v, str) else ""


class Pair:
    """A certificate (DER) with its key and the certificates that came with it
    (`others`), and a provisioning profile (`der`). `id`: the same certificate
    with a profile for the same App ID, a renewed one say, has the same, and
    takes the earlier one's place."""

    def __init__(self, cert, key, others, profile):
        self.cert, self.key, self.others, self.der = cert, key, others, profile
        self.facts = der.cert_info(cert)
        name = lambda oid: der.name_value(self.facts.subject, oid) or ""
        self.name, self.cert_team, self.cert_team_name = name("2.5.4.3"), name("2.5.4.11"), name("2.5.4.10")
        self.serial = der.read(self.facts.serial)[0].content.hex().upper().lstrip("0")
        try:
            p = bundle.profile_plist(profile)
        except bundle.BundleError:
            raise CertificateError("That isn't a provisioning profile (.mobileprovision).")
        self.entitlements = p.get("Entitlements")
        app_id = self.entitlements.get("application-identifier") if isinstance(self.entitlements, dict) else None
        self.team = next(iter(_strings(p.get("TeamIdentifier")) + _strings(p.get("ApplicationIdentifierPrefix"))), "")
        if not self.team or not isinstance(app_id, str) or "." not in app_id:
            raise CertificateError("The provisioning profile names no team or App ID.")
        # Its first part is the team, or an old account's App ID prefix; the rest `*`, `com.example.*` or one identifier.
        self.prefix, self.pattern = app_id.split(".", 1)
        self.id = hashlib.sha256(cert + app_id.encode()).hexdigest()[:16]
        self.profile_name, self.team_name = _text(p.get("Name")), _text(p.get("TeamName"))
        self.devices, self.all_devices = _strings(p.get("ProvisionedDevices")), p.get("ProvisionsAllDevices") is True
        self.kind = ENTERPRISE if self.all_devices else APPSTORE if not self.devices else \
            DEVELOPMENT if self.entitlements.get("get-task-allow") is True else ADHOC
        self.platforms = _strings(p.get("Platform"))
        self.certificates = [c for c in p.get("DeveloperCertificates") or [] if isinstance(c, bytes)]
        self.created, self.profile_expires = install._unix(p.get("CreationDate")), install._unix(p.get("ExpirationDate"))

    @property
    def expires(self):
        """When signing with it stops working: whichever runs out first."""
        return min(self.facts.not_after, self.profile_expires or self.facts.not_after)

    @property
    def wildcard(self):
        return self.pattern.endswith("*")

    def covers(self, udid):
        return self.all_devices or any(d.lower() == udid.lower() for d in self.devices)

    def needs_trust(self):
        """Whether iOS asks to trust its developer before an app opens: an
        enterprise one's, and a free Apple ID's seven-day profile, which a
        certificate exported from another app may come with. It checks a paid
        account's by itself."""
        return self.kind == ENTERPRISE or (
            self.kind == DEVELOPMENT and 0 < self.profile_expires - self.created < 8 * 86400)

    def developer(self):
        """Whose name iOS trusts an enterprise certificate's apps under."""
        return self.cert_team_name or self.team_name

    def problem(self, now):
        """Why nothing signed with the pair installs, or None."""
        if self.cert not in self.certificates:
            return "This provisioning profile wasn't made for this certificate. Use the profile that lists it."
        if self.kind == APPSTORE:
            return ("This is an App Store profile: iOS takes apps signed with it only from the App Store or "
                    "TestFlight. Use a development, ad hoc or enterprise profile.")
        if self.platforms and "iOS" not in self.platforms:
            return "This provisioning profile isn't for iOS."
        if self.profile_expires and self.profile_expires <= now:
            return "This provisioning profile has expired."
        if self.facts.not_after <= now:
            return "This certificate has expired."
        if self.chain() is None:
            return ("siboot V can't tell who issued this certificate, so iOS wouldn't trust apps signed with it. Export "
                    "the .p12 again with its issuer included.")
        return None

    def chain(self):
        """The certificates up to Apple's root: Apple's intermediates siboot
        has, else the one that came in the .p12. None when neither issued it."""
        try:
            return install.chain(self.cert)
        except install.InstallError:
            pass
        for c in self.others:
            try:
                info = der.cert_info(c)
            except ValueError:
                continue
            if info.subject == self.facts.issuer:
                roots = [r for r in map(install._cert, install.ROOTS) if der.cert_info(r).subject == info.issuer]
                return [c] + roots[:1]
        return None

    def groups(self):
        """The app groups the profile grants; None when it doesn't list them
        by name."""
        v = self.entitlements.get(GROUPS, [])
        return v if isinstance(v, list) and all(isinstance(g, str) for g in v) else None

    def signs_sidestore(self):
        """SideStore keeps its data in an app group of its own and won't start
        without one; an app gets the profile's groups as they are."""
        groups = self.groups()
        return groups is None or any(SIDESTORE_GROUP in g or "*" in g for g in groups)

    def identifier(self, original):
        """What an app of this identifier is signed as: its own, but under
        `com.example.*` for an app outside it, which goes under it whole. An
        explicit App ID keeps it too, signed with the profile's
        application-identifier as it is, as Feather and ESign do: a certificate
        for one App ID then installs any number of apps side by side."""
        under = self.pattern[:-1] if self.wildcard else ""
        return under + original if under and not (original.startswith(under) and original != under) else original

    def keeps_keychains_apart(self):
        """Whether it allows LiveContainer's keychain groups, one an app."""
        return "%s.*" % self.prefix in _strings(self.entitlements.get("keychain-access-groups"))


def inspect(archive, passwords, profile):
    """The Pair in the .p12 `archive`, opened with the first of `passwords`
    that does, and `profile`; CertificateError says why it can't sign."""
    for password in dict.fromkeys(passwords):
        try:
            cert, key, others = p12.open_all(archive, password)
            break
        except p12.WrongPassword:
            continue
        except p12.P12Error as e:
            raise CertificateError("That isn't a .p12 certificate." if str(e) == p12.NOT_P12 else str(e))
    else:
        raise WrongPassword()
    pair = Pair(cert, key, others, profile)
    problem = pair.problem(install.now())
    if problem:
        raise CertificateError(problem)
    return pair


# ------------------------------------------------------- What's been picked

def from_zip(data):
    """(.p12, profile, passwords to try) in a zip as sellers hand them
    out, with a readme that names the password."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            usable = [i for i in z.infolist() if not i.filename.startswith("__MACOSX/") and 0 < i.file_size <= MOST
                      and not i.filename.rsplit("/", 1)[-1].startswith(".")]

            def first(*ends):
                found = next((i for i in usable if i.filename.lower().endswith(ends)), None)
                return z.read(found) if found else None
            archive, profile, readme = first(".p12", ".pfx"), first(".mobileprovision"), first(".txt")
    except (zipfile.BadZipFile, RuntimeError, OSError, ValueError, NotImplementedError):
        raise CertificateError(NOT_A_PAIR)
    if not archive or not profile:
        raise CertificateError(NOT_A_PAIR)
    named = password_in(readme.decode("utf-8", "replace")) if readme else None
    return archive, profile, [named] if named else []


def password_in(readme):
    """The password a seller's readme names: "Password is x", "Password: x",
    "p12 password = x"."""
    for text in readme.splitlines():
        m = re.match(r"\s*(?:p12\s+|certificate\s+)?password\s*(?:is\b\s*:?|:|=)\s*(.+?)\s*$", text, re.I)
        if m:
            quoted = re.match(r"[\"'`“](.+)[\"'`”]$", m[1])
            return quoted[1] if quoted else m[1]
    return None


def sort_files(files):
    """(.p12, profile, passwords) from the files picked, [(name, bytes)]: a
    zip gives them all; a profile is told by its name, or by the plist it
    carries in the clear, which a .p12 never does. None for one not picked
    yet."""
    archive = profile = None
    passwords = []
    for name, data in files:
        if name.lower().endswith(".zip"):
            archive, profile, passwords = from_zip(data)
        elif name.lower().endswith((".mobileprovision", ".provisionprofile")) or (
                not name.lower().endswith((".p12", ".pfx")) and b"<plist" in data):
            profile = data
        else:
            archive = data
    return archive, profile, passwords



# ------------------------------------------------------------ Keeping them

_read = {}      # id -> (its file's time, Pair): the page asks for them every second


def _path(id):
    return state.path(os.path.join(FOLDER, id + ".json"))


def keep(pair):
    """Keeps the pair and signs with it from now on."""
    b64 = lambda data: base64.b64encode(data).decode()
    state.write_private(_path(pair.id), json.dumps({
        "certificate": b64(pair.cert), "key": b64(crypto.rsa_to_der(pair.key)), "others": [b64(c) for c in pair.others],
        "profile": b64(pair.der)}))
    choose(pair.id)
    log("certificate: imported %s, team %s, profile “%s” (%s, App ID %s.%s, %s), good until %s" % (
        pair.name, pair.team, pair.profile_name, pair.kind, pair.prefix, pair.pattern,
        "any device" if pair.all_devices else "%d device(s)" % len(pair.devices), install.date(pair.expires)))


def load(id):
    """The Pair kept as `id`; CertificateError when it isn't here, or can't be
    read."""
    try:
        at = os.stat(_path(id)).st_mtime_ns
        if _read.get(id, (None, None))[0] == at:
            return _read[id][1]
        with open(_path(id), "rb") as f:
            kept = json.load(f)
        raw = lambda k: base64.b64decode(kept[k])
        pair = Pair(raw("certificate"), crypto.rsa_from_der(raw("key")), [base64.b64decode(c) for c in kept["others"]],
                    raw("profile"))
    except FileNotFoundError:
        raise CertificateError("The certificate it was signed with isn't here any more. Import it again in Tools › Certificates.")
    except (OSError, ValueError, KeyError, TypeError, CertificateError) as e:
        log("certificate: %s can't be read: %r" % (id, e))
        raise CertificateError("An imported certificate can't be read any more. Import it again in Tools › Certificates.")
    _read[id] = at, pair
    return pair


def ids():
    """The ones kept, the newest first."""
    folder = state.path(FOLDER)
    try:
        names = [n for n in os.listdir(folder) if re.fullmatch(r"[0-9a-f]{16}\.json", n)]
        return [n[:-5] for n in sorted(names, key=lambda n: -os.stat(os.path.join(folder, n)).st_mtime)]
    except OSError:
        return []


def listed(udid):
    """The ones kept, for the page. `here`: whether this iPhone (`udid`) is
    among its devices; None while that isn't known."""
    out = []
    for id in ids():
        try:
            pair = load(id)
        except CertificateError:
            out.append({"id": id, "name": "Unreadable certificate", "broken": True})
            continue
        out.append({"id": id, "name": pair.profile_name or pair.name, "kind": KINDS[pair.kind], "expires": pair.expires,
                    "team": "%s (%s)" % (pair.team_name, masked_team(pair.team)) if pair.team_name else masked_team(pair.team),
                    "team_name": pair.team_name, "team_id": pair.team,
                    "here": True if pair.all_devices else pair.covers(udid) if udid else None})
    return out


def chosen():
    """The id of the one installs sign with; "" for the Apple ID."""
    id = state.settings()["signing_certificate"]
    return id if id and os.path.exists(_path(id)) else ""


def choose(id):
    if id and id not in ids():
        raise CertificateError("That certificate isn't here any more.")
    state.save_settings({"signing_certificate": id})
    log("certificate: installs sign with %s" % ("the imported one %s" % id if id else "the Apple ID"))


def remove(id):
    if id in ids():
        os.remove(_path(id))
        _read.pop(id, None)
        log("certificate: %s removed" % id)
    if state.settings()["signing_certificate"] == id:
        choose("")


def usable(id, udid):
    """The Pair kept as `id`, to sign for this iPhone with (`udid`, "" while it
    isn't known); CertificateError when it can't any more."""
    pair = load(id)
    name = pair.profile_name or pair.name
    if pair.expires <= install.now():
        raise CertificateError("“%s” has run out. Import a new certificate and profile in Tools › Certificates, or "
                               "pick your Apple ID there." % name)
    if udid and not pair.covers(udid):
        raise CertificateError("Your provisioning profile “%s” doesn't list this iPhone (%s). Add the iPhone to it in "
                               "your developer account, download the profile again and import it in Tools › Certificates." % (name, udid))
    return pair


def in_use(udid):
    """The one installs sign with (`usable`); None for the Apple ID."""
    id = chosen()
    return usable(id, udid) if id else None

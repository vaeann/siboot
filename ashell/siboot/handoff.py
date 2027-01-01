"""What an install hands the app it put on the iPhone, as SideInstaller does
(`Engine.performWritePairing`, PairingTargets.swift), and what Tools ›
Pairing writes into the apps that read a pairing file.

On iOS 27 the only pairing there is is the RemotePairing (RPPairing) record:
lockdownd pairs no more, and no app could use a lockdown record through the
loopback anyway (SideInstaller's `placementPairingFile`). So every app gets
that record, where it reads it. A pairing file imported from a computer
(below iOS 27: pairing/imported.py) goes as it came, its lockdown record
given the UDID if it lacks one, and SideStore gets each record in its own
file, loading the lockdown one below iOS 26.4:

* SideInstaller: `Library/Application Support/rp_pairing_file.plist`, marked
  imported, as Side by Side hands one over; and the certificate siboot signed
  it with (`handoff_certificate.p12`, its password beside it and in the
  preferences), which SideInstaller signs with once the same Apple ID is
  signed in, rather than make a second one (a free Apple ID's limit).
* SideStore (and the SideStore inside LiveContainer, under
  `Documents/SideStore`): `ALTPairingFile.mobiledevicepairing` for older
  builds, `PairingFile_RemoteRP.plist` with `isPairingReset` off and
  `activePairingProtocol` set for nightlies from 20 September 2026 on; its
  anisette settings set the way its users get past Apple's 503s and -29004; and
  `Account.sideconf`, the signing certificate, for builds that import it
  without asking for a password.
* AltStore Classic 2.3.1+: `Documents/ALTPairingFile.plist`.
* Madeira: `Documents/StikJIT/pairingFile.plist`, and, for a build that says
  it reads it, the sign-in it renews its own signing with (`Library/
  Application Support/SigningAccount.plist`): a developer-portal token and
  the anisette identity it was issued to, never the password."""

import base64
import copy
import datetime
import json
import plistlib
import zipfile

from . import catalog
from .apple import anisette
from .device import services
from .pairing import flow
from .log import line as log

# SideStore's server "SideStore (New)", and the current Mac SideInstaller
# reports, spelled "Mac OS X": Apple answers `macOS` with HTTP 503 since
# 2026-11-20 (SideInstaller's `SideStoreAnisetteHandoff`).
SIDESTORE_SERVER = "https://new.ani.sidestore.io"
SIDESTORE_CLIENT_INFO = "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
SIDESTORE_USER_AGENT = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"
# Anisette hosts SideStore keeps when they're picked already: the ones on
# Apple's macOS library (lillq's pool isn't any more: it's offline).
KEPT_HOSTS = tuple(catalog.host_of(s) for s in anisette.MAC + anisette.NEWER_MAC)
# Found only in SideStore binaries whose account importer asks for a
# password, which would re-ask on every launch for a plain file.
PROMPTING_IMPORTER = b"acctFileChecksum"
# Madeira's Info.plist key naming the version of the sign-in it reads.
MADEIRA_SIGNING_KEY = "MadeiraSigningAccountVersion"
# Anisette servers Madeira is given at most.
MADEIRA_SERVERS = 6

STANDALONE, IN_LIVECONTAINER = "standalone", "livecontainer"

# Where SideInstaller keeps its pairing, and where it takes the certificate
# siboot signed it with (`CertManager.importHandedOverCertificate`; iLoader X,
# a fork of SideInstaller, reads it from the same names, as siboot X writes it).
SIDEINSTALLER_PAIRING = "/Library/Application Support/rp_pairing_file.plist"
SIDEINSTALLER_MERGED = "/Library/Application Support/combined_pairing_file.plist"
SIDEINSTALLER_CERTIFICATE = "/Library/Application Support/handoff_certificate.p12"
# Its password beside it as well as in the preferences: iOS's preferences
# daemon can hand an app an earlier install's copy of those.
SIDEINSTALLER_CERTIFICATE_PASSWORD = "/Library/Application Support/handoff_certificate.password"
SIDEINSTALLER_CERTIFICATE_PASSWORD_KEY = "handoffCertificatePassword"


def _documents(home):
    return "Documents/" if home == STANDALONE else "Documents/SideStore/Documents/"


def _preferences(home, bundle_id):
    if home == STANDALONE:
        return "Library/Preferences/%s.plist" % bundle_id
    return "Documents/SideStore/Library/Preferences/com.SideStore.SideStore.plist"


class SignIn:
    """A sign-in to hand over: the certificate as a .p12 (its password is the
    certificate's machine id), the Apple Account, the developer-portal token
    (`token_expires` unix seconds, 0 when Apple stated none), and the
    anisette identity it was issued to, with the server the identity is from
    first, then the others of its kind, and the serial number it was made with
    ("" for none)."""

    def __init__(self, email, adsid, team, token, token_expires, p12, p12_password, anisette_identifier,
                 anisette_adi_pb, anisette_servers, anisette_serial=""):
        self.email, self.adsid, self.team, self.token, self.token_expires = email, adsid, team, token, token_expires
        self.p12, self.p12_password = p12, p12_password
        self.anisette_identifier, self.anisette_adi_pb = anisette_identifier, anisette_adi_pb
        self.anisette_servers, self.anisette_serial = anisette_servers, anisette_serial


class Handed:
    """What a hand-off came to, for the finished install's popup."""

    def __init__(self):
        self.pairing = self.certificate = self.sign_in = False
        self.notes = []


class Signed:
    """What the install signed, for the hand-off to read: the app's
    Info.plist, and the IPA and its main executable's entry (SideStore's
    framework executable for LiveContainer + SideStore)."""

    def __init__(self, info, ipa=None, executable=None):
        self.info, self.ipa, self.executable = info, ipa, executable

    def executable_contains(self, needle):
        if not self.ipa or not self.executable:
            return False
        try:
            with zipfile.ZipFile(self.ipa) as z, z.open(self.executable) as f:
                tail = b""
                while True:
                    piece = f.read(1 << 20)
                    if not piece:
                        return False
                    if needle in tail + piece:
                        return True
                    tail = piece[-len(needle):]
        except (OSError, KeyError, zipfile.BadZipFile):
            return False


class _Bytes:
    def __init__(self, data):
        self.data = data

    def read(self, n):
        piece, self.data = self.data[:n], self.data[n:]
        return piece


def _container(session, bundle_id):
    """An app's container over house_arrest, and whether it's whole: only
    Documents when the whole container isn't vended (an App Store app with
    file sharing)."""
    if getattr(session, "direct", None):
        return services.app_container_direct(session.direct, bundle_id)
    try:
        return services.app_container(session, bundle_id, False), True
    except services.ServiceError as whole:
        try:
            return services.app_container(session, bundle_id, True), False
        except services.ServiceError:
            raise whole


def vended(path, whole):
    """`path` relative to what was vended: the container's root, or
    Documents."""
    if whole:
        return "/" + path
    return "/" + path[len("Documents/"):] if path.startswith("Documents/") else None


def _make_parents(afc, path):
    at = ""
    for part in [p for p in path.rsplit("/", 1)[0].split("/") if p]:
        at += "/" + part
        try:
            afc.mkdir(at)
        except services.ServiceError:
            pass


def write_checked(afc, path, data):
    """Writes `data` to `path`, then reads it back and compares."""
    _make_parents(afc, path)
    afc.write_file(path, _Bytes(data), len(data))
    back = afc.read_file(path, 4 << 20)
    if back != data:
        raise services.ServiceError("%s reads back different from what was written (%d bytes, not %d)"
                                    % (path, len(back), len(data)))


def _log_control_chars(value, at=""):
    """Names (never values) of string keys/values holding control characters
    an XML plist can't carry, so a preferences file that breaks a rewrite
    can be located from the log."""
    bad = lambda s: any(ord(c) < 0x20 and c not in "\t\n\r" for c in s)
    if isinstance(value, dict):
        for key, item in value.items():
            where = "%s.%s" % (at, key) if at else str(key)
            if isinstance(key, str) and bad(key):
                log("偏好：键 %r 本身含控制字符（字符串）" % where)
            _log_control_chars(item, where)
    elif isinstance(value, (list, tuple)):
        for n, item in enumerate(value):
            _log_control_chars(item, "%s[%d]" % (at, n))
    elif isinstance(value, str) and bad(value):
        log("偏好：键 %s 的值含控制字符（字符串）" % at)


def update_plist(afc, path, edit):
    """A plist in the container, edited in place (a new one when there's none).
    Already as wanted, it isn't rewritten at all; a rewrite is binary, the
    way the system writes preferences, so values an XML plist can't carry
    (a string holding binary) survive it."""
    try:
        existing = afc.read_file(path, 4 << 20)
    except services.ServiceError:
        existing = b""
    try:
        d = plistlib.loads(existing) if existing else {}
    except Exception:
        d = {}
    d = d if isinstance(d, dict) else {}
    before = copy.deepcopy(d)
    edit(d)
    _log_control_chars(d)
    if existing and d == before:
        log("偏好：%s 已是目标设置，未改动" % path)
        return
    write_checked(afc, path, plistlib.dumps(d, fmt=plistlib.FMT_BINARY))


def sidestore_anisette(prefs, sign_in=None):
    """Sets SideStore's anisette the way its users get past Apple's -80046,
    -29004 and 503s; what changed, for the log. `sign_in`: the one it's given
    the anisette identity of (`account_config`), if any."""
    changes = []
    if prefs.get("useOnDeviceAnisette") is not False:
        prefs["useOnDeviceAnisette"] = False
        changes.append("on-device anisette off")
    if prefs.get("disableAnisetteRotation") is not True:
        prefs["disableAnisetteRotation"] = True
        changes.append("auto-rotation off")
    picked = prefs.get("menuAnisetteURL") if isinstance(prefs.get("menuAnisetteURL"), str) else ""
    if catalog.host_of(picked).lower() not in KEPT_HOSTS:
        prefs["menuAnisetteURL"] = SIDESTORE_SERVER
        changes.append("server “SideStore (New)”")
    saved = prefs.get("customAnisetteClientInfo") if isinstance(prefs.get("customAnisetteClientInfo"), str) else ""
    mine = anisette.client_config()
    if "clientInfo" in mine or not keeps_client_info(saved):
        prefs["customAnisetteClientInfo"] = SIDESTORE_CLIENT_INFO
        prefs["customAnisetteUserAgent"] = SIDESTORE_USER_AGENT
        if not mine:
            changes.append("client info macOS 26.6, spelled “Mac OS X”")
    if not prefs.get("customAnisetteSerialNumber") and "customSerialNumber" not in mine:
        # SideStore has to sign in with the serial number its identity was made
        # with. One that's given none makes its own, which needs
        # a serial number; but one opened before (`firstLaunch`) may be signed
        # in with an identity made without, so it's left alone. A new one signs
        # out when it first starts.
        serial = sign_in.anisette_serial if sign_in else "" if "firstLaunch" in prefs else anisette.random_serial()
        if serial:
            prefs["customAnisetteSerialNumber"] = serial
            changes.append("serial number %s" % serial)
    if mine:
        # The identity it gets was made with siboot's client config, and it has the same fields.
        for k, v in mine.items():
            prefs["customAnisette" + (k.removeprefix("custom") if k.startswith("custom") else k[0].upper() + k[1:])] = v
        changes.append("siboot V's client config")
    return changes


def keeps_client_info(saved):
    """Whether client info SideStore saved signs in as it is: a Mac spelled
    `Mac OS X`, on 10.13 or later."""
    at = saved.find("<Mac OS X;")
    if at < 0:
        return False
    version = ""
    for c in saved[at + len("<Mac OS X;"):]:
        if c in ";>":
            break
        version += c
    parts = catalog.version_numbers(version)
    return bool(parts) and (parts[0], parts[1] if len(parts) > 1 else 0) >= (10, 13)


def account_config(sign_in):
    """SideStore's `Account.sideconf` JSON: the certificate it then signs with
    instead of making its own (and revoking siboot's), and the anisette
    identity the sign-in passed with. No password: SideStore asks for it
    anyway, and the file sits in Documents until it's imported."""
    b64 = lambda b: base64.b64encode(b).decode()
    return json.dumps({"version": "2.0", "email": sign_in.email, "certificateData": b64(sign_in.p12),
                       "certType": "encrypted", "certificatePassword": sign_in.p12_password,
                       "anisetteIdentifier": b64(sign_in.anisette_identifier),
                       "anisetteAdiBlob": b64(sign_in.anisette_adi_pb)}, separators=(",", ":"))


def madeira_signing(sign_in):
    """The sign-in as Madeira decodes it (its `SigningAccount`). None when the
    server in use isn't reached over HTTPS, which Madeira refuses."""
    servers = sign_in.anisette_servers
    if not servers or not servers[0].startswith("https://") or not sign_in.token:
        return None
    d = {"version": 1, "teamID": sign_in.team, "adsID": sign_in.adsid, "token": sign_in.token,
         "anisetteIdentifier": bytes(sign_in.anisette_identifier),
         "anisetteProvisioning": bytes(sign_in.anisette_adi_pb),
         "anisetteServers": [s for s in servers if s.startswith("https://")][:MADEIRA_SERVERS]}
    if sign_in.token_expires > 0:
        d["tokenExpires"] = datetime.datetime.fromtimestamp(sign_in.token_expires, datetime.timezone.utc).replace(
            tzinfo=None)
    return d


def hand_over(session, build, bundle_id, record, signed, sign_in=None):
    """Gives `build`, just installed as `bundle_id`, what it reads. Failures
    are notes, unless the app can't work without the pairing (SideStore)."""
    handed = Handed()
    udid = getattr(session, "udid", "") or ""
    # The whole pairing file, which each app reads its record of (an imported
    # one may hold a lockdown record besides the RemotePairing one).
    rp = record.handed_over(udid)
    if build == catalog.SIDEINSTALLER:
        afc, _ = _container(session, bundle_id)
        try:
            try:
                afc.mkdir("/Library")
            except services.ServiceError:
                pass
            write_checked(afc, SIDEINSTALLER_PAIRING, rp)
            try:
                afc.remove(SIDEINSTALLER_MERGED)
            except services.ServiceError:
                pass
            prefs = {"importedPairingFileName": record.imported or "siboot.plist"}
            if sign_in is not None:
                # The certificate siboot signed SideInstaller with, which
                # SideInstaller takes once its Apple ID is signed in: both
                # then sign with one certificate, all a free Apple ID has
                # room for, and neither revokes the other's.
                try:
                    write_checked(afc, SIDEINSTALLER_CERTIFICATE, sign_in.p12)
                    write_checked(afc, SIDEINSTALLER_CERTIFICATE_PASSWORD, sign_in.p12_password.encode())
                    prefs[SIDEINSTALLER_CERTIFICATE_PASSWORD_KEY] = sign_in.p12_password
                    handed.certificate = True
                except services.ServiceError as e:
                    handed.notes.append("Couldn't give SideInstaller the certificate (%s)." % e)
            try:
                update_plist(afc, "/Library/Preferences/%s.plist" % bundle_id, lambda p: p.update(prefs))
            except services.ServiceError as e:
                handed.notes.append("SideInstaller may offer to pair again (%s)." % e)
            handed.pairing = True
            if handed.certificate:
                handed.notes.append("Open SideInstaller and sign in with the same Apple ID: it signs with "
                                    "siboot V's certificate, and it's paired already.")
        finally:
            afc.close()
    elif build in (catalog.SIDESTORE, catalog.LIVECONTAINER):
        home = IN_LIVECONTAINER if build == catalog.LIVECONTAINER else STANDALONE
        afc, whole = _container(session, bundle_id)
        try:
            docs = _documents(home)
            # Nightlies keep one file per record and reject one holding both;
            # older builds read ALTPairingFile, lockdown first (minimuxer).
            lockdown_xml, remote_xml = record.split(udid)
            files = [("ALTPairingFile.mobiledevicepairing", lockdown_xml or remote_xml),
                     ("PairingFile_RemoteRP.plist", remote_xml), ("PairingFile_Lockdown.plist", lockdown_xml)]
            for name, data in files:
                if data is None:
                    continue
                path = vended(docs + name, whole)
                if path is None:
                    raise services.ServiceError("SideStore's Documents can't be reached")
                write_checked(afc, path, data)
            handed.pairing = True
            # The record SideStore loads: lockdown where lockdownd still takes
            # the loopback (below iOS 26.4) or it's the only one.
            protocol = "lockdown" if lockdown_xml and (flow.lockdown_works() or not remote_xml) else "rppairing"
            prefs = vended(_preferences(home, bundle_id), whole)
            given = sign_in if sign_in is not None and not signed.executable_contains(PROMPTING_IMPORTER) else None
            if prefs:
                changed = []

                def edit(p):
                    p["isPairingReset"] = False
                    p["activePairingProtocol"] = protocol
                    changed.extend(sidestore_anisette(p, given))

                try:
                    update_plist(afc, prefs, edit)
                    if changed:
                        log("handoff: SideStore's anisette: %s" % ", ".join(changed))
                except services.ServiceError as e:
                    handed.notes.append("Couldn't set SideStore's anisette server (%s). If its sign-in fails, pick "
                                        "“SideStore (New)” in its settings." % e)
            if given is not None:
                try:
                    write_checked(afc, vended(docs + "Account.sideconf", whole) or "/Account.sideconf",
                                  account_config(given).encode())
                    handed.certificate = True
                except services.ServiceError as e:
                    handed.notes.append("Couldn't give SideStore the certificate (%s). It signs itself at its first "
                                        "sign-in." % e)
            elif sign_in is not None:
                handed.notes.append("This SideStore signs itself at its first sign-in.")
        finally:
            afc.close()
    elif build == catalog.LIVECONTAINER_ONLY:
        # No SideStore inside to hand the pairing, anisette settings or
        # certificate to, and LiveContainer itself reads none of those
        # files: its certificate comes by the livecontainer://certificate
        # link the finished install offers (app.py), as a custom
        # LiveContainer IPA already got.
        pass
    elif build == catalog.ALTSTORE:
        afc, whole = _container(session, bundle_id)
        try:
            write_checked(afc, vended("Documents/ALTPairingFile.plist", whole), rp)
            handed.pairing = True
            handed.notes.append("In AltStore, set up Remote AltServer: it uses the pairing file siboot V left.")
        finally:
            afc.close()
    elif build == catalog.MADEIRA:
        afc, whole = _container(session, bundle_id)
        try:
            try:
                write_checked(afc, vended("Documents/StikJIT/pairingFile.plist", whole), rp)
                handed.pairing = True
            except services.ServiceError as e:
                handed.notes.append("Couldn't give Madeira the pairing file (%s). Write it from Tools › Pairing." % e)
            account = madeira_signing(sign_in) if sign_in is not None else None
            if MADEIRA_SIGNING_KEY not in signed.info:
                handed.notes.append("This Madeira can't refresh itself. Refresh it from My apps.")
            elif account is not None and whole:
                try:
                    write_checked(afc, "/Library/Application Support/SigningAccount.plist",
                                  plistlib.dumps(account, fmt=plistlib.FMT_XML))
                    handed.sign_in = True
                except services.ServiceError as e:
                    handed.notes.append("Couldn't give Madeira the sign-in (%s). Refresh it from My apps." % e)
            else:
                handed.notes.append("Madeira didn't get the sign-in. Refresh it from My apps.")
        finally:
            afc.close()
    return handed


class Target:
    """One app that reads a pairing file, and where (relative to its
    Documents); `bundle_contains` restricts the entry to bundle ids
    containing it."""

    def __init__(self, name, path, bundle_contains=None):
        self.name, self.path, self.bundle_contains = name, path, bundle_contains


# iLoader's PAIRING_APPS table, StikDebug's and idevice_pair's, as SideInstaller has it.
TARGETS = [
    Target("SideStore", "ALTPairingFile.mobiledevicepairing"),
    Target("LiveContainer", "SideStore/Documents/ALTPairingFile.mobiledevicepairing"),
    Target("SideInstaller", "", "sideinstaller"),
    Target("Feather", "pairingFile.plist"),
    Target("Ksign", "pairingFile.plist"),
    Target("StikDebug", "pairingFile.plist"),
    Target("StikDebug (Sideloaded)", "pairingFile.plist", "com.stik.stikdebug"),
    Target("StosDebug", "pairingFile.plist"),
    Target("StikTest", "stiktest_pairing.plist"),
    Target("Protokolle", "pairingFile.plist"),
    Target("Antrag", "pairingFile.plist"),
    Target("SparseBox", "pairingFile.plist"),
    Target("StikStore", "pairingFile.plist"),
    Target("ByeTunes", "pairing file/pairingFile.plist"),
    Target("Reynard", "pairingFile.plist"),
    Target("Auto Capture", "rpPairingFile.plist"),
    Target("PanicAnalyzer", "pairingFile.plist"),
    Target("Madeira", "StikJIT/pairingFile.plist"),
    Target("ARMSX3", "pairingFile.plist"),
    Target("AltStore", "ALTPairingFile.plist"),
]


def match_targets(apps):
    """The installed apps the table names: (target, bundle id, display name),
    by display name, sideloaded StikDebug by its bundle id. In table order."""
    text = lambda d, k: d.get(k) if isinstance(d.get(k), str) else ""
    out = []
    for target in TARGETS:
        for app in apps:
            bid = text(app, "CFBundleIdentifier")
            shown = text(app, "CFBundleDisplayName") or text(app, "CFBundleName")
            if target.bundle_contains:
                hit = target.bundle_contains in bid.lower()
            else:
                hit = shown == target.name and not (target.name == "StikDebug" and "com.stik.stikdebug" in bid)
            if hit and not any(b == bid for _, b, _ in out):
                out.append((target, bid, shown))
    return out


def copies(shown, found):
    """How many of `match_targets`' apps go by the name `shown`."""
    return sum(1 for _, _, name in found if name == shown)


def write_into(session, target, bundle_id, record):
    """Writes the pairing into one app of the table (Tools › Pairing): the
    record where it reads it, and for SideStore and LiveContainer their newer
    files and settings too."""
    build = {"SideStore": catalog.SIDESTORE, "LiveContainer": catalog.LIVECONTAINER,
             "SideInstaller": catalog.SIDEINSTALLER}.get(target.name)
    if build:
        hand_over(session, build, bundle_id, record, Signed({}))
        return
    afc, whole = _container(session, bundle_id)
    try:
        path = vended("Documents/" + target.path, whole)
        if path is None:
            raise services.ServiceError("the app's Documents can't be reached")
        write_checked(afc, path, record.handed_over(getattr(session, "udid", "") or ""))
    finally:
        afc.close()

"""JIT for apps signed with get-task-allow (every app siboot installs),
the way StikDebug does it over the same pairing and loopback:

1. The Developer Disk Image: on iOS 26.4+ a cryptex, installed through
   cryptexd (`com.apple.security.cryptexd.remote`) with a Cryptex1 ticket
   Apple's TSS signs for this device; on iOS 17 to 26.3 (reached with an
   imported pairing file) the personalized image, mounted through the image
   mounter (`com.apple.mobile.mobile_image_mounter.shim.remote`) with an
   ApImg4Ticket from TSS, as StikDebug and SideInstaller mount it there. The
   files come from
   doronz88/DeveloperDiskImage, as StikDebug downloads them: from
   raw.githubusercontent.com, or jsDelivr's copy when GitHub doesn't answer
   (siboot 2.1.1, SideInstaller #179: an HTTP 504), as where it's blocked.
2. The app is launched (stopped, when it asks for JIT itself) through
   CoreDevice's app service.
3. debugserver (`com.apple.internal.dt.remote.debugproxy`, there once the
   image is installed) attaches. On a device with TXM, apps that ask for
   their JIT memory (`brk #0xf00d`, StikDebug's universal.js; `brk #0x69`,
   legacy.js and maciOS.js; Geode's) are served as StikDebug's scripts serve
   them, until they let go; any other app, and every app without TXM, is
   detached at once, which is all JIT needs there.

Protocols read from jkcoxson/idevice (MIT): cryptexd, mobile_image_mounter,
tss, core_device app_service, debug_proxy, heartbeat. Script behaviour from StikDebug (AGPL), not code."""

import hashlib
import os
import plistlib
import re
import threading
import time
import urllib.parse
import uuid

from .. import ashell, awake, devicekind, http, state
from ..log import line as log
from . import services
from .xpc import I64, FileTransfer, RemoteXpc

DDI_PATH = "PersonalizedImages/Xcode_iOS_DDI_Cryptex"
PERSONALIZED_PATH = "PersonalizedImages/Xcode_iOS_DDI_Personalized"
# Each disk image: its folder in doronz88/DeveloperDiskImage, and in ~/.siboot.
CRYPTEX_DDI = (DDI_PATH, "ddi")
PERSONALIZED_DDI = (PERSONALIZED_PATH, "ddi-personalized")
PERSONALIZED_FILES = ("BuildManifest.plist", "Image.dmg", "Image.dmg.trustcache")
# The first iOS that takes the disk image as a cryptex only.
CRYPTEX_FROM = (26, 4)
IMAGE_MOUNTER = ("com.apple.mobile.mobile_image_mounter.shim.remote",)
# Each file is under jsDelivr's 20 MB limit for GitHub files.
DDI_MIRRORS = ("https://raw.githubusercontent.com/doronz88/DeveloperDiskImage/main",
               "https://cdn.jsdelivr.net/gh/doronz88/DeveloperDiskImage@main")
TSS_URL = "http://gs.apple.com/TSS/controller?action=2"
CRYPTEXD = "com.apple.security.cryptexd.remote"
APP_SERVICE = "com.apple.coredevice.appservice"
DEBUG_PROXY = "com.apple.internal.dt.remote.debugproxy"
DDI_IDENTIFIER = "com.apple.MobileAsset.DDI"
# The four payloads a cryptex install pushes besides the ticket.
PAYLOADS = ("Cryptex1,GenericDmg", "Cryptex1,GenericTrustCache", "Cryptex1,CryptexInfoPlist",
            "Cryptex1,GenericVolume")


class JitError(Exception):
    pass


def _d(v, *path):
    for p in path:
        v = v.get(p) if isinstance(v, dict) else None
    return v


# --- cryptexd -----------------------------------------------------------------------

def cryptexd(session, routine, argv, files=()):
    """One cryptexd routine on its own connection (the daemon serves one each)."""
    conn = session.connect((CRYPTEXD,))
    try:
        x = RemoteXpc.connect(conn)
        x.send({"routine": routine, "argv": argv}, True)
        for id, data in files:
            x.send_file(id, data)
        reply = x.recv()
    finally:
        conn.close()
    if not isinstance(reply, dict):
        raise JitError("cryptexd 的回复不是字典")
    err = reply.get("cferr")
    if isinstance(err, dict):
        raise JitError("cryptexd %s：%s" % (routine, _d(err, "cferr_userinfo", "NSLocalizedDescription") or "错误"))
    code = reply.get("error")
    if code not in (0, None):
        raise JitError("cryptexd %s 失败（errno %s）" % (routine, code))
    return reply.get("argv")


def _version(text):
    try:
        parts = [int(p) for p in str(text).split(".")[:2]]
    except ValueError:
        return None
    return (parts[0], parts[1] if len(parts) > 1 else 0) if parts else None


def uses_cryptex(session):
    """Whether the disk image goes on as a cryptex (iOS 26.4 and later) or is
    mounted personalized (iOS 17 to 26.3), by the iOS RSD gives, else this
    iPhone's own (the same iPhone, through the loopback)."""
    props = getattr(session, "properties", None) or {}
    v = _version(props.get("OSVersion") or props.get("ProductVersion") or "")
    if v is None:
        v = ashell.ios_version()
    return v is None or v >= CRYPTEX_FROM


def ddi_installed(session):
    if not uses_cryptex(session):
        return len(images_mounted(session)) > 0
    argv = cryptexd(session, "copy-installed", {})
    listed = _d(argv, "remote-cryptex-array")
    return any(_d(c, "remote-cryptex-identifier") == DDI_IDENTIFIER for c in listed or [])


def ddi_kept(session):
    """Whether the disk image this device takes was downloaded already."""
    if uses_cryptex(session):
        return os.path.isfile(os.path.join(state.path(CRYPTEX_DDI[1]), "BuildManifest.plist"))
    d = state.path(PERSONALIZED_DDI[1])
    return all(os.path.isfile(os.path.join(d, n)) and os.path.getsize(os.path.join(d, n)) > 0
               for n in PERSONALIZED_FILES)


def cryptex_identity(manifest):
    """The build identity whose variant is the developer disk image cryptex."""
    for i in manifest.get("BuildIdentities") or []:
        variant = _d(i, "Info", "Variant")
        if isinstance(variant, str) and variant.endswith("Developer Disk Image Cryptex"):
            return i
    raise JitError("磁盘映像的 BuildManifest 里没有 cryptex 身份信息")


def _payload_name(identity, key):
    name = _d(identity, "Manifest", key, "Info", "Path")
    return name if isinstance(name, str) else None


def _number(v, key):
    if isinstance(v, bool):
        raise JitError("%s 不是数字" % key)
    if isinstance(v, int):
        if v < 0:
            raise JitError("%s 是负数" % key)
        return v
    if isinstance(v, str):
        try:
            return int(v[2:], 16) if v.startswith("0x") else int(v)
        except ValueError:
            raise JitError("%s：%s" % (key, v))
    raise JitError("cryptex 身份信息里没有 %s" % key)


def ddi_urls(name, variant=CRYPTEX_DDI):
    """Where a disk image file comes from, in the order tried."""
    return ["%s/%s/%s" % (mirror, variant[0], name) for mirror in DDI_MIRRORS]


def _manifest(client):
    path = os.path.join(state.path("ddi"), "BuildManifest.plist")
    try:
        with open(path, "rb") as f:
            data = f.read()
        if data:
            return plistlib.loads(data)
    except (OSError, plistlib.InvalidFileException):
        pass
    return plistlib.loads(_fetch(client, "BuildManifest.plist"))


def _size(client, name, variant):
    for url in ddi_urls(name, variant):
        try:
            r = client.head(url)
            r.read()
        except http.HttpError:
            continue
        if r.ok:
            return r.content_length() or 0
    return 0


def ddi_download_size(client, session=None):
    """How many bytes the disk image still needs to download (0 when it is
    kept already): the cryptex's manifest, then the size each payload's
    server gives; the personalized image's three files (`session` on iOS 17
    to 26.3)."""
    if session is not None and not uses_cryptex(session):
        d = state.path(PERSONALIZED_DDI[1])
        return sum(_size(client, n, PERSONALIZED_DDI) for n in PERSONALIZED_FILES
                   if not (os.path.isfile(os.path.join(d, n)) and os.path.getsize(os.path.join(d, n)) > 0))
    d = state.path("ddi")
    try:
        identity = cryptex_identity(_manifest(client))
    except (http.HttpError, plistlib.InvalidFileException) as e:
        raise JitError("磁盘映像：%s" % e) from e
    total = 0
    for key in PAYLOADS:
        name = _payload_name(identity, key)
        if not name:
            continue
        p = os.path.join(d, name)
        if os.path.exists(p) and os.path.getsize(p) > 0:
            continue
        total += _size(client, name, CRYPTEX_DDI)
    return total


def _arriving(progress, size):
    """What `_fetch` tells as the disk image's files arrive, all of them
    together: `size` bytes, or 0 when that isn't known."""
    done = [0]

    def arrived(n):
        done[0] += n
        if done[0] > 0:
            mb = done[0] // 1000000
            how = " · %d / %d MB" % (mb, max(size // 1000000, mb)) if size > 0 else " · %d MB" % mb
        else:
            how = ""
        progress("正在下载开发者磁盘映像%s" % how, done[0] * 100 // size if size > 0 else None)

    return arrived


def _fetch(client, name, variant=CRYPTEX_DDI, arrived=lambda n: None):
    """A disk image file, downloaded once and kept in ~/.siboot/ddi (the
    personalized image's in ddi-personalized). `arrived` gets the bytes of
    each piece, and may stop it (a cancel): nothing is kept then."""
    d = state.path(variant[1])
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, name)
    try:
        with open(path, "rb") as f:
            data = f.read()
        if data:
            return data
    except OSError:
        pass
    failed = []
    for url in ddi_urls(name, variant):
        host, pieces, got = url.split("/")[2], [], 0
        try:
            r = client.get(url, timeout=60)
            if not r.ok:
                r.read()
                failed.append("%s：HTTP %d" % (host, r.status))
                continue
            whole = r.content_length()
            try:
                r.stoppable()
                arrived(0)
                while True:
                    piece = r.chunk()
                    if not piece:
                        break
                    pieces.append(piece)
                    got += len(piece)
                    arrived(len(piece))
                arrived(0)
            finally:
                r.close()
        except http.HttpError as e:
            failed.append("%s：%s" % (host, e))
        else:
            data = b"".join(pieces)
            if data and got == (whole or got):
                break
            failed.append("%s：%s" % (host, "在 %d / %d 字节处中断" % (got, whole) if data else "返回为空"))
        arrived(-got)       # the other server starts it again
    else:
        raise JitError("磁盘映像下载失败（%s）：%s" % (name, "; ".join(failed)))
    if failed:
        log("jit: %s came from jsDelivr (%s)" % (name, "; ".join(failed)))
    tmp = path + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    return data


def _ddi_files(client, progress, size):
    arrived = _arriving(progress, size)
    identity = cryptex_identity(plistlib.loads(_fetch(client, "BuildManifest.plist")))
    payloads = []
    for key in PAYLOADS:
        name = _payload_name(identity, key)
        if not name:
            raise JitError("清单里没有为 %s 指定文件" % key)
        payloads.append(_fetch(client, name, arrived=arrived))
    return identity, payloads


def _tss(client, req):
    """Apple's TSS answer to `req`, a dictionary."""
    try:
        r = client.post(TSS_URL, headers={"Cache-Control": "no-cache", "Content-type": 'text/xml; charset="utf-8"',
                                          "User-Agent": "InetURL/1.0"},
                        body=plistlib.dumps(req, fmt=plistlib.FMT_XML), timeout=60)
        text = r.text()
    except http.HttpError as e:
        raise JitError("Apple 签名服务器：%s" % e) from e
    if "REQUEST_STRING=" not in text:
        raise JitError("Apple 签名服务器拒绝了这个磁盘映像（%s）" % text.split("&REQUEST_STRING=")[0][:200])
    try:
        reply = plistlib.loads(text.split("REQUEST_STRING=", 1)[1].encode())
    except Exception as e:
        raise JitError("TSS 回复：%s" % e) from e
    if not isinstance(reply, dict):
        raise JitError("TSS 的回复不是字典")
    return reply


def cryptex_ticket(client, identity, chip, nonce):
    """Apple's Cryptex1 ticket for this device and nonce (TSS)."""
    req = {"@HostPlatformInfo": "mac", "@VersionInfo": "libauthinstall-1033.0.2",
           "@UUID": str(uuid.uuid4()).upper(), "@Cryptex1,Ticket": True,
           "Cryptex1,ChipID": _number(identity.get("Cryptex1,ChipID"), "Cryptex1,ChipID"),
           "Cryptex1,ProductClass": _number(identity.get("Cryptex1,ProductClass"), "Cryptex1,ProductClass")}
    for key in ("Cryptex1,Type", "Cryptex1,SubType", "Cryptex1,UseProductClass", "Cryptex1,NonceDomain",
                "Cryptex1,Version", "Cryptex1,PreauthorizationVersion"):
        if key not in identity:
            raise JitError("cryptex 身份信息里没有 %s" % key)
        req[key] = identity[key]
    req["Cryptex1,Nonce"] = nonce
    production = chip.get("img4_chip_cpro")
    if not isinstance(production, (bool, int)):
        raise JitError("设备没有说明它是否为量产设备")
    req["Cryptex1,ProductionMode"] = bool(production)

    def field(k):
        v = chip.get(k)
        if not isinstance(v, int):
            raise JitError("设备没有发送 %s" % k)
        return v

    req["Cryptex1,UDID"] = field("img4_chip_chip").to_bytes(8, "big") + field("img4_chip_ecid").to_bytes(8, "big")
    req["Cryptex1,UniqueTagList"] = b""
    for key, entry in (identity.get("Manifest") or {}).items():
        if key.startswith("Cryptex1,") and isinstance(entry, dict) and _d(entry, "Info", "Personalize") is True \
                and "Digest" in entry:
            req[key] = {"Digest": entry["Digest"]}
    reply = _tss(client, req)
    ticket = reply.get("Cryptex1,Ticket") or reply.get("ApImg4Ticket")
    if not isinstance(ticket, bytes):
        raise JitError("Apple 的回复里没有 Cryptex1 票据")
    return ticket


def ensure_ddi(session, client, progress, size=0):
    """Installs the developer disk image unless it already is. True when it
    was installed now (the RSD service list then needs a fresh session).
    `progress(text, percent or None)`; `size`: the bytes still to download
    (ddi_download_size), 0 when that isn't known."""
    if ddi_installed(session):
        return False
    if not uses_cryptex(session):
        return mount_personalized(session, client, progress, size)
    identity, payloads = _ddi_files(client, progress, size)
    progress("正在请 Apple 为%s签署磁盘映像" % devicekind.this_spaced())
    chip = cryptexd(session, "read-personalization-id", {})
    if not isinstance(chip, dict):
        raise JitError("cryptexd 没有发送个性化标识")
    domain = _number(identity.get("Cryptex1,NonceDomain"), "Cryptex1,NonceDomain")
    blob = _d(cryptexd(session, "get-nonce", {"nonce-domain-handle": domain}), "nonce")
    # A 2-byte lead, the nonce, then its length as little-endian u32.
    if not isinstance(blob, bytes) or len(blob) < 6:
        raise JitError("cryptexd 发送的 nonce 格式不对")
    n = int.from_bytes(blob[-4:], "little")
    if 2 + n > len(blob):
        raise JitError("cryptexd 发送的 nonce 格式不对")
    ticket = cryptex_ticket(client, identity, chip, blob[2:2 + n])
    progress("正在安装开发者磁盘映像")

    def need(k):
        if k not in identity:
            raise JitError("cryptex 身份信息里没有 %s" % k)
        return identity[k]

    properties = {"Cryptex1,UseProductClass": need("Cryptex1,UseProductClass"), "MountedCryptex": False,
                  "Cryptex1,SubType": _number(need("Cryptex1,SubType"), "Cryptex1,SubType"),
                  "Cryptex1,NonceDomain": domain, "Cryptex1,Version": need("Cryptex1,Version"),
                  "Cryptex1,PreauthVersion": need("Cryptex1,PreauthorizationVersion")}
    # image, trustcache, ticket, info, volume hash: transfer ids 1-5.
    files = [payloads[0], payloads[1], ticket, payloads[2], payloads[3]]
    argv = {"auth": 0, "client-version": 3, "cryptex1-properties": properties, "image-type-index": I64(10),
            "nonce-persistence": 1, "persistence": 2}
    for i, key in enumerate(("image", "trustcache", "im4m", "info", "volumehash")):
        argv[key] = FileTransfer(i + 1, len(files[i]))
    cryptexd(session, "install", argv, [(i + 1, f) for i, f in enumerate(files)])
    log("jit: developer disk image installed")
    return True


# --- the personalized image (iOS 17 to 26.3) ----------------------------------------

def images_mounted(session):
    """What the image mounter has mounted (CopyDevices): the developer disk
    image once it's on (SideInstaller's mountedDeveloperImageCount)."""
    s = services.ServiceConn.open(session, IMAGE_MOUNTER)
    try:
        reply = s.request({"Command": "CopyDevices"})
    finally:
        s.close()
    if "Error" in reply and "EntryList" not in reply:
        raise JitError("映像挂载服务：%s" % reply["Error"])
    listed = reply.get("EntryList")
    return listed if isinstance(listed, list) else []


# What a restore request rule's condition reads (idevice's tss.rs,
# pymobiledevice3's apply_restore_request_rules).
RULE_PARAMETERS = {"ApRawProductionMode": "ApProductionMode", "ApCurrentProductionMode": "ApProductionMode",
                   "ApRawSecurityMode": "ApSecurityMode", "ApRequiresImage4": "ApSupportsImg4",
                   "ApDemotionPolicyOverride": "DemotionPolicy", "ApInRomDFU": "ApInRomDFU"}


def apply_rules(entry, parameters, rules):
    """A manifest entry as its restore request rules have it: each rule whose
    conditions all hold sets its actions (255 meaning leave it)."""
    for rule in rules:
        if not isinstance(rule, dict) or not isinstance(rule.get("Conditions"), dict):
            continue
        holds = True
        for key, want in rule["Conditions"].items():
            have = parameters.get(RULE_PARAMETERS.get(key, ""), None)
            if have is None or type(have) is not type(want) or have != want:
                holds = False
                break
        if not holds or not isinstance(rule.get("Actions"), dict):
            continue
        for key, value in rule["Actions"].items():
            if isinstance(value, int) and not isinstance(value, bool) and value == 255:
                continue
            entry[key] = value
    return entry


def personalized_request(manifest, identifiers, ecid, nonce):
    """The TSS request for the personalized image's ApImg4Ticket: the build
    identity for this device's board and chip, its trusted entries with
    their digests (idevice's get_manifest_from_tss)."""
    board, chip = identifiers.get("BoardId"), identifiers.get("ChipID")
    if not isinstance(board, int) or not isinstance(chip, int):
        raise JitError("映像挂载服务没有发送主板或芯片信息")
    identity = None
    for i in manifest.get("BuildIdentities") or []:
        try:
            if _number(i.get("ApBoardID"), "ApBoardID") == board and _number(i.get("ApChipID"), "ApChipID") == chip:
                identity = i
                break
        except JitError:
            continue
    if identity is None:
        raise JitError("磁盘映像里没有适用于%s的构建（主板 %#x，芯片 %#x）" % (devicekind.this_spaced(), board, chip))
    req = {"@HostPlatformInfo": "mac", "@VersionInfo": "libauthinstall-1033.0.2",
           "@UUID": str(uuid.uuid4()).upper(), "@ApImg4Ticket": True, "@BBTicket": True,
           "ApBoardID": board, "ApChipID": chip, "ApECID": ecid, "ApNonce": nonce, "ApProductionMode": True,
           "ApSecurityDomain": 1, "ApSecurityMode": True, "SepNonce": bytes(20), "UID_MODE": False}
    req.update({k: v for k, v in identifiers.items() if k.startswith("Ap,")})
    parameters = {"ApProductionMode": True, "ApSecurityDomain": 1, "ApSecurityMode": True, "ApSupportsImg4": True}
    entries = identity.get("Manifest") or {}
    rules = _d(entries, "LoadableTrustCache", "Info", "RestoreRequestRules") or []
    for key, item in entries.items():
        if not isinstance(item, dict) or item.get("Info") is None or item.get("Trusted") is not True:
            continue
        entry = {k: v for k, v in item.items() if k != "Info"}
        if rules:
            apply_rules(entry, parameters, rules)
        if "Digest" not in item:
            entry["Digest"] = b""
        req[key] = entry
    return req


def _ecid(session):
    """The device's ECID (UniqueChipID), which the image is signed for."""
    v = (getattr(session, "properties", None) or {}).get("UniqueChipID")
    if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
        v = services.device_values(session).get("UniqueChipID")
    if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
        raise JitError("设备没有提供它的 UniqueChipID")
    return v


def _mounter_error(reply):
    return reply.get("DetailedError") or reply.get("Error") or reply.get("Status") or "无回复"


def mount_personalized(session, client, progress, size=0):
    """Mounts the personalized developer disk image (iOS 17 to 26.3): the
    ticket the device keeps for it, else one from Apple's TSS, then the
    image sent and mounted with its trust cache. True once it's on."""
    arrived = _arriving(progress, size)
    manifest, image, trustcache = (_fetch(client, name, PERSONALIZED_DDI, arrived) for name in PERSONALIZED_FILES)
    manifest = plistlib.loads(manifest)
    progress("正在请 Apple 为%s签署磁盘映像" % devicekind.this_spaced())
    s = services.ServiceConn.open(session, IMAGE_MOUNTER)
    try:
        try:
            kept = s.request({"Command": "QueryPersonalizationManifest", "PersonalizedImageType": "DeveloperDiskImage",
                              "ImageType": "DeveloperDiskImage", "ImageSignature": hashlib.sha384(image).digest()})
        except Exception:
            kept = {}
        ticket = kept.get("ImageSignature")
        if not isinstance(ticket, bytes) or not ticket:
            # The mounter closes the connection when it has none (idevice).
            s.close()
            s = services.ServiceConn.open(session, IMAGE_MOUNTER)
            ids = s.request({"Command": "QueryPersonalizationIdentifiers",
                             "PersonalizedImageType": "DeveloperDiskImage"}).get("PersonalizationIdentifiers")
            if not isinstance(ids, dict):
                raise JitError("映像挂载服务没有发送个性化标识")
            nonce = s.request({"Command": "QueryNonce",
                               "PersonalizedImageType": "DeveloperDiskImage"}).get("PersonalizationNonce")
            if not isinstance(nonce, bytes):
                raise JitError("映像挂载服务没有发送 nonce")
            ticket = _tss(client, personalized_request(manifest, ids, _ecid(session), nonce)).get("ApImg4Ticket")
            if not isinstance(ticket, bytes):
                raise JitError("Apple 的回复里没有 ApImg4Ticket")
        progress("正在发送开发者磁盘映像")
        reply = s.request({"Command": "ReceiveBytes", "ImageType": "Personalized", "ImageSize": len(image),
                           "ImageSignature": ticket})
        if reply.get("Status") != "ReceiveBytesAck":
            raise JitError("映像挂载服务没有接收磁盘映像：%s" % _mounter_error(reply))
        step, shown = 1 << 20, -1
        for at in range(0, len(image), step):
            s.conn.write_all(image[at:at + step])
            pct = (at + step) * 100 // len(image)
            if pct // 10 != shown:
                shown = pct // 10
                progress("正在发送开发者磁盘映像 %d%%" % min(pct, 100), pct)
        reply = s.recv(300)
        if reply.get("Status") != "Complete":
            raise JitError("映像挂载服务没有接收磁盘映像：%s" % _mounter_error(reply))
        progress("正在挂载开发者磁盘映像")
        s.send({"Command": "MountImage", "ImageType": "Personalized", "ImageSignature": ticket,
                "ImageTrustCache": trustcache})
        reply = s.recv(300)
        if "Developer mode is not enabled" in str(reply.get("DetailedError") or ""):
            raise JitError("开发者模式未开启：请在「设置 › 隐私与安全性」中开启，然后重试。")
        if reply.get("Status") != "Complete":
            raise JitError("挂载开发者磁盘映像失败：%s" % _mounter_error(reply))
    finally:
        s.close()
    log("jit: developer disk image mounted (personalized)")
    return True


# --- app service ----------------------------------------------------------------------

class AppService:
    """CoreDevice's app service on one RemoteXPC connection, asked again and
    again (the process list is read every 30 ms while a relaunch is followed)."""

    def __init__(self, session):
        self.conn = session.connect((APP_SERVICE,))
        try:
            self.x = RemoteXpc.connect(self.conn)
        except BaseException:
            self.conn.close()
            raise

    def close(self):
        self.conn.close()

    def invoke(self, feature, input, what):
        """One CoreDevice feature with `input`: its output."""
        version = {"originalComponentsCount": I64(2), "components": [629, 3], "stringValue": "629.3"}
        self.x.send({
            "CoreDevice.CoreDeviceDDIProtocolVersion": I64(0),
            "CoreDevice.action": {},
            "CoreDevice.coreDeviceVersion": version,
            "CoreDevice.deviceIdentifier": str(uuid.uuid4()),
            "CoreDevice.featureIdentifier": feature,
            "CoreDevice.input": input,
            "CoreDevice.invocationIdentifier": str(uuid.uuid4()),
        }, True)
        reply = self.x.recv()
        output = _d(reply, "CoreDevice.output")
        if not isinstance(output, dict):
            raise JitError("设备拒绝了%s：%r" % (what, _d(reply, "CoreDevice.error")))
        return output

    def launch(self, bundle_id, stopped, arguments=()):
        """Launches the app, stopped at its first instruction when `stopped`
        (apps served through brk must not run before the debugger is there),
        with `arguments` (LiveContainer's `-selected FOLDER`: the app it
        runs); its pid."""
        output = self.invoke("com.apple.coredevice.feature.launchapplication", {
            "applicationSpecifier": {"bundleIdentifier": {"_0": bundle_id}},
            "options": {"arguments": list(arguments), "environmentVariables": {}, "standardIOUsesPseudoterminals": True,
                        "startStopped": stopped, "terminateExisting": True, "user": {"active": True},
                        "platformSpecificOptions": plistlib.dumps({}, fmt=plistlib.FMT_XML)},
            "standardIOIdentifiers": {}}, "启动")
        pid = _d(output, "processToken", "processIdentifier")
        if not isinstance(pid, int):
            raise JitError("启动回复里没有进程 ID")
        return pid

    def processes(self):
        """The processes running on the device (what iLoader X reads from
        DVT's device info; CoreDevice's list here, as `devicectl device info
        processes`)."""
        return parse_processes(self.invoke("com.apple.coredevice.feature.listprocesses", {}, "进程列表"))


def parse_processes(output):
    """CoreDevice's `processTokens`, each with `processIdentifier` and
    `executableURL` (`{relative: "file:///…"}`): (pid, path) pairs, the path
    empty when it is left out."""
    out = []
    for t in output.get("processTokens") or []:
        if not isinstance(t, dict) or not isinstance(t.get("processIdentifier"), int):
            continue
        url = t.get("executableURL")
        if isinstance(url, dict):
            url = url.get("relative")
        url = url if isinstance(url, str) else ""
        path = urllib.parse.unquote(url[len("file://"):] if url.startswith("file://") else url)
        out.append((t["processIdentifier"], path))
    return out


def process_name(path):
    """The executable's name, the path's last part."""
    return path.rstrip("/").rsplit("/", 1)[-1]


def launch(session, bundle_id, stopped, arguments=()):
    """Launches the app on a connection of its own, with `arguments`; its pid."""
    apps = AppService(session)
    try:
        return apps.launch(bundle_id, stopped, arguments)
    finally:
        apps.close()


# --- debugserver -------------------------------------------------------------------------

class Gdb:
    """GDB remote serial protocol to debugserver, acknowledgements off."""

    def __init__(self, conn):
        self.conn, self.ack = conn, True

    def _byte(self, timeout=20):
        return self.conn.read_exact(1, timeout)[0]

    def send_raw(self, data):
        self.conn.write_all(data)

    def command(self, packet, timeout=20):
        self.send_raw(b"$%s#%02x" % (packet.encode(), sum(packet.encode()) & 0xFF))
        return self.response(timeout)

    def response(self, timeout=20):
        """One reply packet, with run-length encoding and escapes undone."""
        while self._byte(timeout) != ord("$"):
            pass
        out = bytearray()
        while True:
            b = self._byte(timeout)
            if b == ord("#"):
                break
            if b == ord("}"):
                out.append(self._byte(timeout) ^ 0x20)
            elif b == ord("*"):
                n = max(self._byte(timeout) - 29, 0)
                if out:
                    out += bytes((out[-1],)) * n
            else:
                out.append(b)
        self._byte(timeout)
        self._byte(timeout)
        if self.ack:
            self.send_raw(b"+")
        return out.decode("utf-8", "replace")


def open_gdb(session):
    """A debugserver connection on `session`, acknowledgements off (StikDebug
    opens it the same way and goes on whatever it answers)."""
    gdb = Gdb(session.connect((DEBUG_PROXY,)))
    try:
        gdb.send_raw(b"++")
        answer = gdb.command("QStartNoAckMode")
        if answer == "OK":
            gdb.ack = False
        else:
            log("jit: debugserver answered QStartNoAckMode with %r" % answer)
    except TimeoutError:
        gdb.conn.close()
        raise JitError("debugserver 没有回复")
    except BaseException:
        gdb.conn.close()
        raise
    return gdb


def is_output(answer):
    """An O packet: what the app printed, hex encoded ("OK" is not one)."""
    return answer.startswith("O") and answer != "OK"


def resume(gdb, packet, timeout=None):
    """Sends `packet` and waits for the stop it ends with: what the app
    prints comes first, as O packets."""
    timeout = FOREVER if timeout is None else timeout
    answer = gdb.command(packet, timeout=timeout)
    while is_output(answer):
        answer = gdb.response(timeout)
    return answer


def attach(gdb, pid):
    """Attaches to `pid` (iLoader X's way): an error, or no answer, is tried
    again once half a second later, as the app may not be ready to be attached
    to yet; an app that ended fails; any other answer that is not a stop is
    logged and gone on from, as StikDebug does."""
    for attempt in (1, 2):
        try:
            answer = resume(gdb, "vAttach;%x" % pid, timeout=20)
        except TimeoutError:
            raise JitError("debugserver 没有回复附加请求")
        if answer.startswith(("T", "S")):
            return
        if answer.startswith(("W", "X")):
            raise JitError("应用在调试器附加之前就结束了（%s）。" % answer)
        if not answer or answer.startswith("E"):
            log("jit: debugserver answered the attach with %r (attempt %d)" % (answer, attempt))
            if attempt == 1:
                time.sleep(0.5)
                continue
            raise JitError("debugserver 无法附加（%s）。" % answer)
        log("jit: debugserver answered the attach with %r; going on, as StikDebug does" % answer[:40])
        return


def exit_status(stop):
    """The exit status of a W stop reply ("W2d", "W2d;process:1f3")."""
    if not stop.startswith("W"):
        return None
    try:
        return int(stop[1:].split(";")[0], 16)
    except ValueError:
        return None


def register(stop, number):
    """A register from a stop reply ("…;10:0011223344556677;…"), little-endian hex."""
    key = ";%s:" % number
    at = stop.find(key)
    if at >= 0:
        at += len(key)
    elif stop.startswith(number + ":"):
        at = len(number) + 1
    else:
        return None
    try:
        return int.from_bytes(bytes.fromhex(stop[at:at + 16]), "little") if len(stop) >= at + 16 else None
    except ValueError:
        return None


def thread_of(stop):
    at = stop.find("thread:")
    return stop[at + 7:].split(";")[0] if at >= 0 else None


def le_hex(v):
    return (v & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little").hex()


def prepare_region(gdb, start, size):
    """Writes one byte to every 16 KiB page of the region, which makes the
    pages usable for JIT (StikDebug's prepare_memory_region), 128 writes a
    round, then their answers."""
    page = 16384
    if size <= 0:
        return
    if size > LARGEST_REGION or start + size > 0xFFFFFFFFFFFFFFFF:
        log("jit: %d bytes asked for at %#x: more than any region, skipped" % (size, start))
        return
    count = (size + page - 1) // page
    refused = 0
    for first in range(0, count, 128):
        batch = range(first, min(first + 128, count))
        out = b""
        for p in batch:
            packet = ("M%x,1:69" % (start + p * page)).encode()
            out += b"$%s#%02x" % (packet, sum(packet) & 0xFF)
        gdb.send_raw(out)
        for _ in batch:
            if gdb.response() != "OK":
                refused += 1
    log("jit: region ready at %#x (%d bytes, %d pages%s)"
        % (start, size, count, ", %d of them refused" % refused if refused else ""))


def copy_memory(gdb, dest, src, size):
    """Geode's `brk #0x70`: `size` bytes copied from `src` to `dest` in the
    app's memory, 16 KiB at a time (Geode.js)."""
    if size > 0x400000:
        log("jit: a copy of %d bytes asked for: too big, skipped" % size)
        return
    for at in range(0, size, 0x4000):
        n = min(0x4000, size - at)
        data = gdb.command("m%x,%x" % (src + at, n))
        if not data or data.startswith("E") or gdb.command("M%x,%x:%s" % (dest + at, n, data)) != "OK":
            log("jit: the copy stopped at %#x" % at)
            return


# StikDebug's scripts (StikDebug/Scripts, read 2026-12-03) and "attach only".
DETACH, UNIVERSAL_JS, LEGACY_JS, GEODE_JS, MACIOS_JS = "detach", "universal", "legacy", "geode", "macios"
SCRIPTS = (DETACH, UNIVERSAL_JS, LEGACY_JS, GEODE_JS, MACIOS_JS)
# The apps StikDebug gives each script (AutoScriptAssignments.swift, the
# same day), by their name on the device.
ASSIGNED = (
    (UNIVERSAL_JS, ("Amethyst", "Andarium", "MeloNX", "XeniOS", "MeloCafe", "Manic EMU", "DukeX", "TachyonU",
                    "touchHLE", "HyperHLE", "Applesauce", "RPCS3", "AetherPS4", "Husk", "Utsuro", "Henge")),
    (UNIVERSAL_JS, ("LiveContainer",)),
    (GEODE_JS, ("Geode",)),
    (LEGACY_JS, ("UTM", "DolphiniOS", "Flycast", "ARMSX2 iOS")),
    (MACIOS_JS, ("maciOS",)))
# LiveContainer runs its apps in its own process: they ask through it, legacy
# ones and universal ones alike (StikDebug serves it with the script the user
# gave the app inside LiveContainer, which siboot cannot see). Its copies
# too: com.kdt.LiveContainer2, 3 (compared without case).
SERVED_HOSTS = ("com.kdt.livecontainer",)
# The requests: `brk #0xf00d` with a command in x16 (universal.js), `brk
# #0x69` for one region (legacy.js, maciOS.js, Geode.js), `brk #0x68` with a
# script for StikDebug's JavaScript engine, Geode's `brk #0x70` (copy) and
# `brk #0x71` (let go).
UNIVERSAL_BRK, LEGACY_BRK, SCRIPT_BRK, COPY_BRK, LET_GO_BRK = 0xF00D, 0x69, 0x68, 0x70, 0x71
# Legacy requests a script answers before it lets go (legacy.js one, maciOS.js three).
LEGACY_REQUESTS = {LEGACY_JS: 1, MACIOS_JS: 3}
FOREVER = 24 * 3600
# What PT_DENY_ATTACH ends a debugged process with: LiveContainer relaunches
# itself that way to open an app (LCSharedUtils launchToGuestApp), and the
# copy iOS opens would run the app without a debugger.
RELAUNCH_STATUS = 45
# iLoader X's limits: relaunches followed per session, and how long the new
# copy is looked for (every 30 ms).
LARGEST_RELAUNCHES, RELAUNCH_WAIT = 8, 4.0
# How often LiveContainer's multitask windows are looked for.
MULTITASK_INTERVAL = 0.25


def _plain(name):
    """A name compared without case and accents ("MeloCafé" is "melocafe")."""
    import unicodedata
    return "".join(c for c in unicodedata.normalize("NFKD", name) if not unicodedata.combining(c)).casefold().strip()


def has_txm(facts):
    """Whether the device has TXM, which makes executable memory only through
    a debugger that answers the app's requests (plain attach and detach is
    enough without it): StikDebug's rule (ProcessInfo+TXM.swift), from the
    device's model and iOS (`facts`: RSD's ProductType and OSVersion). From
    iOS 27 every device but iPad8,11 and iPad8,12; on iOS 26 an iPhone from
    14,2 and an iPad from 14,5 (its numbers read as StikDebug does: 14,10 is
    14.1); before iOS 26 none."""
    product = str(facts.get("ProductType") or "")
    try:
        major = int(str(facts.get("OSVersion") or "").split(".")[0])
    except ValueError:
        return False
    if major >= 27:
        return product not in ("iPad8,11", "iPad8,12")
    m = re.match(r"(iPhone|iPad)(\d+),(\d+)$", product)
    if major < 26 or not m:
        return False
    version = int(m.group(2)) + int(m.group(3)) / 10 ** len(str(int(m.group(3))))
    return version >= (14.5 if m.group(1) == "iPad" else 14.2)


def choose(name, bundle_id, requests, facts, chosen=None):
    """The script for an app, as iLoader X resolves its JIT modes: without
    TXM attach and detach whatever was picked (being debugged is all an app
    needs there); else the user's pick (`chosen`; "detach", a pick of earlier
    versions, reads as Auto, as it gives no JIT memory on TXM), else
    StikDebug's lists by bundle ID (LiveContainer and its copies) and by name
    (LiveContainer included: it hands its apps StikDebug's universal.js), else
    what siboot found in the app's code (`requests`, bundle.jit_requests,
    read once at its first JIT: legacy only when it asks for legacy alone), else
    universal, the calls apps written for iOS 26 make. `facts` None (no
    connection yet): as with TXM."""
    if facts is not None and not has_txm(facts):
        return DETACH
    if chosen in SCRIPTS and chosen != DETACH:
        return chosen
    if bundle_id.lower().startswith(SERVED_HOSTS):
        return UNIVERSAL_JS
    for script, names in ASSIGNED:
        if _plain(name) in {_plain(n) for n in names}:
            return script
    return LEGACY_JS if LEGACY_JS in requests and UNIVERSAL_JS not in requests else UNIVERSAL_JS


def is_live_container(bundle_id):
    """LiveContainer and its copies (com.kdt.livecontainer2, 3): kept
    attached, it relaunches itself into apps and opens them in multitask
    windows."""
    return bundle_id.lower().startswith(SERVED_HOSTS)


def app_folder(path):
    """The `.app` folder a path is in, with the slash: CoreDevice gives the
    executable in it (`…/LiveContainer.app/LiveContainer`) or the bundle."""
    if path.endswith(".app"):
        return path + "/"
    if path.endswith(".app/"):
        return path
    at = path.rfind(".app/")
    return path[:at + 5] if at >= 0 else None


def is_multitask_window(path, folder):
    """A process of LiveContainer's own extensions (the multitask windows'
    LiveProcess, `…/LiveContainer.app/PlugIns/LiveProcess.appex/…`), not
    LiveContainer itself; by name when the path does not tell."""
    return bool(folder and path.startswith(folder) and ".appex" in path[len(folder):]) \
        or process_name(path).startswith("LiveProcess")


# What Universal answers the legacy call (`brk #0x69`) with, as StikDebug's
# universal script and iLoader X do: an error in x0, so an app that makes both
# (LiveContainer 3.8 and the apps it opens) moves on to the universal calls,
# the debugger still attached.
LEGACY_REFUSED = 0xE0000069
# iLoader X's limit on a region (anything larger is not one).
LARGEST_REGION = 32 << 30


def reg(gdb, stop, number, tid):
    """A register of the stopped thread: from the stop when it came with it,
    else read (`p`), as iLoader X does."""
    v = register(stop, number)
    if v is not None:
        return v
    answer = gdb.command("p%x;thread:%s;" % (int(number, 16), tid))
    try:
        return int.from_bytes(bytes.fromhex(answer[:16]), "little") if len(answer) >= 16 else None
    except ValueError:
        return None


def debugger_signal(stop):
    """Whether a stop's signal is a debugger's own (none, SIGINT, SIGSTOP):
    the app is resumed without it, as iLoader X does; any other goes back to
    it."""
    return stop[1:3] in ("00", "02", "11")


def serve(gdb, script):
    """Answers the app's JIT requests until `script` lets go, as iLoader X
    1.6 does: "detached", "ended" when the app quit meanwhile, or
    "relaunched" when it ended with exit status 45, as LiveContainer does to
    reopen itself into an app. Universal (universal.js): `brk #0xf00d` with
    the call in x16 (0 lets go, 1 a region, allocated by debugserver when x0
    is 0), the legacy call given its region when it names one (a legacy app
    inside LiveContainer), else answered with an error (`LEGACY_REFUSED`),
    the debugger kept either way. Legacy (legacy.js, maciOS.js): `brk #0x69` regions,
    letting go after one (maciOS: three). Geode: `#0x69` regions (64 KB when
    x1 is 0), `#0x70` copies, `#0x71` lets go. Every script answers the
    universal calls too. Anything else that stops the app goes back to it, as
    without a debugger (a brk of its own included: kept, it would trap again
    at once, forever)."""
    left = LEGACY_REQUESTS.get(script)
    unreadable = 0
    stop = resume(gdb, "c")

    def passed(stop, tid):
        return "c" if debugger_signal(stop) else "vCont;S%s:%s" % (stop[1:3], tid)

    while True:
        tid = thread_of(stop) if stop.startswith("T") else None
        if tid is None:
            if exit_status(stop) == RELAUNCH_STATUS:
                return "relaunched"
            if stop.startswith(("W", "X")):
                log("jit: the app ended (%s)" % stop)
                return "ended"
            unreadable += 1
            if unreadable >= 5:
                raise JitError("debugserver 一直回复 %r" % stop[:40])
            log("jit: debugserver answered %r; continuing" % stop[:40])
            stop = resume(gdb, "c")
            continue
        unreadable = 0
        pc = reg(gdb, stop, "20", tid)
        if pc is None:
            stop = resume(gdb, passed(stop, tid))
            continue
        word = gdb.command("m%x,4" % pc)
        try:
            insn = int.from_bytes(bytes.fromhex(word[:8]), "little")
        except ValueError:
            insn = 0
        immediate = (insn >> 5) & 0xFFFF
        if insn & 0xFFE0001F != 0xD4200000 or not (
                immediate in (UNIVERSAL_BRK, LEGACY_BRK, SCRIPT_BRK)
                or (script == GEODE_JS and immediate in (COPY_BRK, LET_GO_BRK))):
            # The stop's own reply is the next stop: none is lost (a signal
            # sent to a thread included).
            stop = resume(gdb, passed(stop, tid))
            continue
        x0, x1, x2 = (reg(gdb, stop, r, tid) or 0 for r in ("00", "01", "02"))
        x16 = reg(gdb, stop, "10", tid)
        x16 = -1 if x16 is None else x16
        gdb.command("P20=%s;thread:%s;" % (le_hex(pc + 4), tid))     # past the brk
        if immediate == UNIVERSAL_BRK:
            if x16 == 0:
                return "detached"
            if x16 == 1 and (x0 or x1):
                page = x0
                if page == 0:
                    r = gdb.command("_M%x,rx" % x1)
                    try:
                        page = 0 if r.startswith("E") else int(r.strip(), 16)
                    except ValueError:
                        page = 0
                    if page == 0:
                        log("jit: debugserver couldn't allocate %d bytes (%r)" % (x1, r))
                if page:
                    prepare_region(gdb, page, x1)
                    gdb.command("P0=%s;thread:%s;" % (le_hex(page), tid))
            elif x16 == 2:
                log("jit: the app sent a script for StikDebug's script engine: not run")
            elif x16 != 1:
                log("jit: JIT call %d is unknown: skipped" % x16)
        elif immediate == LEGACY_BRK and script == UNIVERSAL_JS:
            if x0 and x1:
                # A legacy app (inside LiveContainer): its region, and the
                # debugger stays, for the universal calls that may follow.
                prepare_region(gdb, x0, x1)
            else:
                gdb.command("P0=%s;thread:%s;" % (le_hex(LEGACY_REFUSED), tid))
                log("jit: the app made the legacy JIT call (brk #0x69) with nothing to prepare, answered with an "
                    "error as Universal does (it moves on to the universal calls)")
        elif immediate == LEGACY_BRK:
            size = x1 or (0x10000 if script == GEODE_JS else 0)
            if x0 == 0:
                log("jit: the app asked for a region at address 0: skipped")
            else:
                prepare_region(gdb, x0, size)
            if left is not None:
                left -= 1
                if left == 0:
                    return "detached"
        elif immediate == SCRIPT_BRK:
            log("jit: the app sent a script for StikDebug's script engine: not run")
        elif immediate == COPY_BRK:
            copy_memory(gdb, x0, x1, x2)
        else:
            return "detached"
        stop = resume(gdb, "c")


_serving = []
_serving_lock = threading.Lock()


def serving():
    """The apps siboot serves now: threads that end when theirs lets go or
    quits (`siboot openjit` waits for them before it exits)."""
    with _serving_lock:
        _serving[:] = [t for t in _serving if t.is_alive()]
        return list(_serving)


def _serve_on(own, gdb, script, name, bundle_id, pid, follow, owns=True):
    """Serves on the app's own tunnel (`own`), with what StikDebug keeps for a
    debug session: the device's heartbeat answered, and a-Shell kept running
    behind the app (silent audio): a request that comes while a-Shell is
    stopped is never answered. An app attached as it was launched (`follow`)
    is followed through its relaunches, as iLoader X does: LiveContainer ends
    with exit status 45 to reopen itself into an app, and the new copy (same
    path, a new pid, looked for every 30 ms for 4 s, 8 times at most) is
    attached to over a spare debugserver connection, opened beforehand so no
    time is lost. While LiveContainer is served, the apps it opens in
    multitask windows are attached to and served too; the tunnel is closed
    (`owns`) once they end as well."""
    beating = threading.Event()
    # One heartbeat per tunnel: a multitask window shares LiveContainer's. On
    # the lockdown route lockdownd's answers already, and a second would end it.
    if owns and not getattr(own, "on_lockdown", False):
        threading.Thread(target=_heartbeat, args=(own, beating), daemon=True, name="heartbeat").start()
    release = awake.hold()
    apps = process = spare = None
    watching = threading.Event()
    windows = []
    try:
        if follow:
            try:
                apps = AppService(own)
                process = next(((p, path) for p, path in apps.processes() if p == pid and path), None)
            except Exception as e:
                log("jit: no process list (%s): a relaunch of %s is not followed" % (e, name))
            if process is not None:
                try:
                    spare = open_gdb(own)
                except Exception as e:
                    log("jit: no spare debugger connection (%s)" % e)
        main = [pid]
        if follow and is_live_container(bundle_id):
            threading.Thread(target=_watch_multitask, args=(own, main, name, bundle_id, watching, windows),
                             daemon=True, name="multitask").start()
        relaunches = 0
        while True:
            how = serve(gdb, script)
            if how == "relaunched" and process is not None and relaunches < LARGEST_RELAUNCHES:
                found = _follow_relaunch(apps, process, spare, own, name)
                spare = None
                if found is None:
                    break
                relaunches += 1
                gdb.conn.close()
                gdb, process = found
                main[0] = process[0]
                try:
                    spare = open_gdb(own)
                except Exception:
                    spare = None
                continue
            if how == "detached":
                gdb.command("D")
            log("jit: %s %s" % (name, "detached" if how == "detached" else "ended"))
            break
    except Exception as e:
        # The tunnel went (a-Shell stopped, the device locked and slept): the
        # app runs on with what it was given.
        log("jit: serving %s ended: %s" % (name, e))
    finally:
        watching.set()
        for t in list(windows):
            t.join()
        beating.set()
        release()
        for c in (gdb, spare):
            if c is not None:
                c.conn.close()
        if apps is not None:
            apps.close()
        if owns:
            own.close()


def _follow_relaunch(apps, old, spare, own, name):
    """The copy of the app that started after `old` (pid, path) ended (same
    path, another pid), attached to over `spare` (or a new connection: the
    old one may close with the process it served): (gdb, (pid, path)), or
    None when none started in time."""
    log("jit: %s relaunched itself to open an app (exit status 45); looking for the new copy" % name)
    started = time.monotonic()
    gdb = spare or open_gdb(own)
    try:
        while True:
            found = next(((p, path) for p, path in apps.processes() if p != old[0] and path == old[1]), None)
            if found is not None:
                break
            if time.monotonic() - started >= RELAUNCH_WAIT:
                log("jit: no new copy of %s started within %d s" % (name, RELAUNCH_WAIT))
                gdb.conn.close()
                return None
            time.sleep(0.03)
        attach(gdb, found[0])
    except BaseException:
        gdb.conn.close()
        raise
    log("jit: attached to the new copy of %s (pid %d) %.2f s after the old one ended"
        % (name, found[0], time.monotonic() - started))
    return gdb, found


def _watch_multitask(own, main, name, bundle_id, done, windows):
    """LiveContainer's multitask windows (its LiveProcess extension, a
    process per window): new ones are attached to by pid and served the
    universal calls on a thread of their own, as iLoader X does. What already
    runs when the watch starts is not a window opened from now on."""
    try:
        apps = AppService(own)
    except Exception as e:
        log("jit: couldn't watch LiveContainer's multitask windows (%s)" % e)
        return
    log("jit: watching for apps %s opens in multitask windows" % name)
    seen, folder, folder_pid = None, None, None
    try:
        while not done.is_set():
            try:
                listed = apps.processes()
            except Exception as e:
                log("jit: the multitask watch ended (%s)" % e)
                return
            if seen is None:
                seen = {p for p, _ in listed}
            m = main[0]
            if m != folder_pid:
                for p, path in listed:
                    if p == m:
                        folder, folder_pid = app_folder(path), m
                        log("jit: %s runs from %r; multitask windows are looked for in %r" % (name, path, folder))
            for p, path in listed:
                if p in seen:
                    continue
                seen.add(p)
                if p == m or not is_multitask_window(path, folder):
                    continue
                log("jit: %s opened an app in a multitask window (pid %d, %s); attaching to it" % (name, p, path))
                t = threading.Thread(target=_serve_window, args=(own, p, "%s multitask window (pid %d)" % (name, p),
                                                                bundle_id), daemon=True, name="jit-window-%d" % p)
                windows.append(t)
                t.start()
            done.wait(MULTITASK_INTERVAL)
    finally:
        apps.close()


def _serve_window(own, pid, name, bundle_id):
    try:
        gdb = open_gdb(own)
        try:
            attach(gdb, pid)
        except BaseException:
            gdb.conn.close()
            raise
    except Exception as e:
        log("jit: %s：%s" % (name, e))
        return
    _serve_on(own, gdb, UNIVERSAL_JS, name, bundle_id, pid, False, owns=False)


def _heartbeat(own, done):
    try:
        services.heartbeat(own, done)
    except Exception as e:
        log("jit: the debugger heartbeat ended (%s); the debugger stays attached without it while the tunnel is "
            "up, as in iLoader X" % e)


def enable(session, open_own, bundle_id, name, progress, script, arguments=()):
    """Enables JIT for `bundle_id` (`name`: its display name) with `script`
    (`choose`) and starts it with `arguments` (an app inside LiveContainer:
    LiveContainer with `-selected` and the app's folder, lcapps.py). A served app is served on a thread of its own
    and its own tunnel (`open_own()`, as StikDebug's debug sessions have):
    the store's tasks may close theirs meanwhile. The task ends once the app
    runs (BariStore's owner, 1.2.4-alpha.2: "JIT aktifleştirilsin yeter")."""
    log("jit: %s with %s" % (bundle_id, script))
    served = script != DETACH
    own = None
    if served:
        progress("正在为 %s 连接" % name)
        own = open_own()
    gdb = None
    handed = False
    try:
        progress("正在启动 %s" % name)
        # An app that is only attached and detached starts running: one started
        # stopped stayed frozen after the detach (BariStore's owner: JITProbe hung).
        pid = launch(own or session, bundle_id, served, arguments)
        log("jit: %s launched as pid %d" % (bundle_id, pid))
        progress("正在附加调试器")
        gdb = open_gdb(own or session)
        attach(gdb, pid)
        if not served:
            # All JIT takes without TXM (StikDebug runs no script there): the
            # app is marked as debugged and makes its pages itself.
            try:
                gdb.command("D")
            except (TimeoutError, OSError):
                pass
            return "%s 已以 JIT 启动。" % name
        t = threading.Thread(target=_serve_on, args=(own, gdb, script, name, bundle_id, pid, True), daemon=True,
                             name="jit-%s" % bundle_id)
        with _serving_lock:
            _serving.append(t)
        t.start()
        handed = True
    finally:
        if not handed:
            if gdb is not None:
                gdb.conn.close()
            if own is not None:
                own.close()
    return "%s 已以 JIT 启动。请让 %s 在后台保持打开。" % (name, ashell.app_name())

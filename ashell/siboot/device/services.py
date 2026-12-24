"""Lockdown-style services reached through RSD ("*.shim.remote"): u32 BE
length + XML plist, opened with the RSDCheckin exchange. On top: AFC,
installation_proxy, house_arrest, misagent, heartbeat and lockdown GetValue."""

import os
import plistlib
import socket
import struct
import time
import uuid

from .. import devicekind
from ..log import line as log
from . import lockdown

LOCKDOWN = ("com.apple.mobile.lockdown.remote.trusted", "com.apple.mobile.lockdown.remote.untrusted")
AFC = ("com.apple.afc.shim.remote",)
INSTALL = ("com.apple.mobile.installation_proxy.shim.remote",)
HOUSE_ARREST = ("com.apple.mobile.house_arrest.shim.remote",)
MISAGENT = ("com.apple.misagent.shim.remote",)
HEARTBEAT = ("com.apple.mobile.heartbeat.shim.remote",)
AMFI = ("com.apple.amfi.lockdown.shim.remote",)


class ServiceError(Exception):
    pass


class ServiceConn:
    def __init__(self, conn):
        self.conn = conn

    @classmethod
    def open(cls, session, names):
        s = cls(session.connect(names))
        try:
            s.send({"Label": "siboot", "ProtocolVersion": "2", "Request": "RSDCheckin"})
            first = s.recv()
            if first.get("Request") != "RSDCheckin":
                raise ServiceError("意外的 RSDCheckin 回复：%r" % first)
            second = s.recv()
            if "Error" in second:
                raise ServiceError("设备拒绝了 %s：%r" % (names[0], second["Error"]))
            if second.get("Request") != "StartService":
                raise ServiceError("意外的 StartService 回复：%r" % second)
        except BaseException:
            s.close()
            raise
        return s

    def close(self):
        self.conn.close()

    def send(self, value):
        body = plistlib.dumps(value, fmt=plistlib.FMT_XML)
        self.conn.write_all(struct.pack(">I", len(body)) + body)

    def recv(self, timeout=60):
        n = struct.unpack(">I", self.conn.read_exact(4, timeout))[0]
        if n == 0 or n > 64 << 20:
            raise ServiceError("plist 长度不对：%d" % n)
        try:
            d = plistlib.loads(self.conn.read_exact(n, timeout))
        except plistlib.InvalidFileException as e:
            raise ServiceError(str(e)) from e
        if not isinstance(d, dict):
            raise ServiceError("服务的回复不是字典")
        return d

    def request(self, value):
        self.send(value)
        return self.recv()


# --- heartbeat -------------------------------------------------------------------

def heartbeat(session, done):
    """Answers the iPhone's heartbeat ("Marco", then "Polo") until `done` is
    set or the iPhone goes to sleep: iOS closes the service connections of a
    host that stops answering it (jkcoxson/idevice heartbeat.rs), and
    StikDebug keeps it answered for as long as a debug session lasts."""
    s = ServiceConn.open(session, HEARTBEAT)
    try:
        while not done.is_set():
            try:
                d = s.recv(3)
            except TimeoutError:
                continue
            if d.get("Command") == "SleepyTime":
                log("heartbeat: the iPhone goes to sleep")
                return
            if "Interval" in d:
                s.send({"Command": "Polo"})
    finally:
        s.close()


# --- lockdown ------------------------------------------------------------------

def developer_mode(session):
    """True/False for Developer Mode, None when the device does not say."""
    s = ServiceConn.open(session, LOCKDOWN)
    try:
        reply = s.request({"Label": "siboot", "Request": "GetValue", "Domain": "com.apple.security.mac.amfi",
                           "Key": "DeveloperModeStatus"})
    finally:
        s.close()
    v = reply.get("Value")
    return v if isinstance(v, bool) else None


def device_values(session):
    """Every value lockdownd has in its main domain (DeviceName, ProductType,
    ProductVersion, UniqueDeviceID…), as GetValue without a key gives them."""
    s = ServiceConn.open(session, LOCKDOWN)
    try:
        reply = s.request({"Label": "siboot", "Request": "GetValue"})
    finally:
        s.close()
    if "Error" in reply:
        raise ServiceError("lockdownd 拒绝了 GetValue：%r" % reply["Error"])
    v = reply.get("Value")
    return v if isinstance(v, dict) else {}


# --- AFC -----------------------------------------------------------------------

AFC_MAGIC = b"CFA6LPAA"
OP_STATUS, OP_DATA, OP_READ_DIR, OP_REMOVE, OP_MKDIR = 0x01, 0x02, 0x03, 0x08, 0x09
OP_OPEN, OP_OPEN_RESULT, OP_READ, OP_WRITE, OP_CLOSE = 0x0D, 0x0E, 0x0F, 0x10, 0x14
READ, WRITE_TRUNCATE = 1, 3


class Afc:
    def __init__(self, service):
        self.s, self.packet = service, 0

    @classmethod
    def open(cls, session):
        return cls(ServiceConn.open(session, AFC))

    def close(self):
        self.s.close()

    def _op(self, op, header_payload, data=b""):
        this = 40 + len(header_payload)
        self.s.conn.write_all(AFC_MAGIC + struct.pack("<QQQQ", this + len(data), this, self.packet, op)
                              + header_payload + data)
        self.packet += 1
        head = self.s.conn.read_exact(40)
        if head[:8] != AFC_MAGIC:
            raise ServiceError("AFC 回复不对")
        entire, _, _, rop = struct.unpack_from("<QQQQ", head, 8)
        if not 40 <= entire <= 64 << 20:
            raise ServiceError("AFC 长度不对：%d" % entire)
        body = self.s.conn.read_exact(entire - 40) if entire > 40 else b""
        if rop == OP_STATUS:
            code = struct.unpack_from("<Q", body)[0] if len(body) >= 8 else 0
            if code:
                raise ServiceError("AFC 错误 %d（操作 0x%X）" % (code, op))
            return b""
        if rop in (OP_DATA, OP_OPEN_RESULT):
            return body
        raise ServiceError("意外的 AFC 回复 0x%X" % rop)

    @staticmethod
    def _path(p):
        return p.encode() + b"\0"

    def mkdir(self, path):
        self._op(OP_MKDIR, self._path(path))

    def read_dir(self, path):
        """The names in a folder, without . and .."""
        body = self._op(OP_READ_DIR, self._path(path))
        return [n for n in body.decode("utf-8", "replace").split("\0") if n and n not in (".", "..")]

    def remove(self, path):
        self._op(OP_REMOVE, self._path(path))

    def _fopen(self, path, mode):
        body = self._op(OP_OPEN, struct.pack("<Q", mode) + self._path(path))
        if len(body) < 8:
            raise ServiceError("AFC 打开后没有句柄")
        return struct.unpack_from("<Q", body)[0]

    def _fclose(self, handle):
        self._op(OP_CLOSE, struct.pack("<Q", handle))

    def write_file(self, path, f, total, progress=lambda done, total: None, chunk_size=1 << 20):
        """Writes `total` bytes from the file object `f` to `path`, 1 MiB per
        write, as libimobiledevice's afcclient and idevice use (each write is
        a round trip to the device)."""
        handle = self._fopen(path, WRITE_TRUNCATE)
        sent = 0
        try:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                self._op(OP_WRITE, struct.pack("<Q", handle), chunk)
                sent += len(chunk)
                progress(sent, total)
        except BaseException:
            try:
                self._fclose(handle)
            except Exception:
                pass
            raise
        self._fclose(handle)

    def read_file(self, path, limit):
        handle = self._fopen(path, READ)
        out = bytearray()
        try:
            while len(out) < limit:
                block = self._op(OP_READ, struct.pack("<QQ", handle, 256 * 1024))
                if not block:
                    break
                out += block
        finally:
            try:
                self._fclose(handle)
            except Exception:
                pass
        return bytes(out)


# --- installation_proxy -----------------------------------------------------------

def install(session, ipa, progress):
    """Uploads the IPA at `ipa` (read from the file a piece at a time) to
    /PublicStaging and installs it as a developer package."""
    remote = "/PublicStaging/siboot-%s.ipa" % uuid.uuid4().hex[:12]
    started = time.monotonic()
    size = os.path.getsize(ipa)
    afc = Afc.open(session)
    try:
        try:
            afc.mkdir("/PublicStaging")
        except ServiceError:
            pass
        with open(ipa, "rb") as f:
            afc.write_file(remote, f, size, lambda done, total: progress("正在上传", done * 100 // max(total, 1)))
    finally:
        afc.close()
    secs = max(time.monotonic() - started, 0.001)
    log("install: sent %d MB in %.1f s (%.1f MB/s)" % (size // 1000000, secs, size / 1e6 / secs))
    try:
        s = ServiceConn.open(session, INSTALL)
        try:
            s.send({"Command": "Install", "ClientOptions": {"PackageType": "Developer"}, "PackagePath": remote})
            while True:
                reply = s.recv(timeout=300)
                if "Error" in reply:
                    raise ServiceError("安装失败：%s %s" % (reply.get("Error") or "错误",
                                                                   reply.get("ErrorDescription") or ""))
                status = reply.get("Status") or ""
                if status == "Complete":
                    return
                pct = reply.get("PercentComplete")
                progress(status, pct if isinstance(pct, int) else 0)
        finally:
            s.close()
    finally:
        try:
            afc = Afc.open(session)
            try:
                afc.remove(remote)
            finally:
                afc.close()
        except Exception:
            pass


class _ClassicConn:
    """A classic lockdown service's socket (in TLS when lockdownd said so)
    with the read_exact/write_all/close ServiceConn and Afc already speak
    to the tunnel's TCP connections."""

    def __init__(self, client, name):
        sock, tls = client.dial_service(name)
        conn = lockdown.Conn(sock)
        try:
            if tls:
                conn.tls(client.ctx)
        except BaseException:
            conn.close()
            raise
        self.sock = conn.sock

    def write_all(self, data, timeout=120):
        self.sock.settimeout(timeout)
        try:
            self.sock.sendall(data)
        except socket.timeout as e:
            raise TimeoutError("设备没有接收数据") from e

    def read_exact(self, n, timeout=60):
        self.sock.settimeout(timeout)
        buf = bytearray()
        while len(buf) < n:
            try:
                chunk = self.sock.recv(n - len(buf))
            except socket.timeout as e:
                raise TimeoutError("the device did not answer in time") from e
            if not chunk:
                raise EOFError("连接已关闭")
            buf += chunk
        return bytes(buf)

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except (OSError, ValueError):
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def install_direct(direct, ipa, progress):
    """Installs the IPA at `ipa` on a direct session (`Session.direct`:
    (record, LockdownAt with a source)) through the classic lockdown
    services, as libimobiledevice and AltServer install: a fresh lockdown
    session, com.apple.afc dialled direct to upload to /PublicStaging, then
    com.apple.mobile.installation_proxy dialled direct to install it. The
    tunnel carries small reads direct, but its AFC upload went unanswered
    on a device (2026-12-24), so the package does not go through it; a
    failure here says which step it stopped at and does not fall back to
    the tunnel. The heartbeat is the tunnel's own, shared (`acquire`), so
    this session starts no second one over it."""
    record, where = direct
    # Classic AFC paths are relative to its root (libimobiledevice,
    # AltServer), unlike the tunnel shim's "/PublicStaging/…".
    remote = "PublicStaging/siboot-%s.ipa" % uuid.uuid4().hex[:12]
    size = os.path.getsize(ipa)
    step = "打开 lockdown 会话"
    client = beat = None
    try:
        log("安装：直连经典服务，先打开 lockdown 会话（源地址 %s %s）" % where.source)
        client = lockdown.Client.open(where.host, where.port, record.lockdown, where.source)
        beat = lockdown.acquire(client)
        step = "开传文件服务"
        log("安装：开传文件服务（com.apple.afc）")
        afc = Afc(ServiceConn(_ClassicConn(client, "com.apple.afc")))
        try:
            step = "建暂存目录"
            try:
                afc.mkdir("PublicStaging")
            except ServiceError:
                pass
            step = "上传 IPA"
            started = time.monotonic()
            log("安装：开始上传 IPA（%.1f MB）" % (size / 1e6))
            with open(ipa, "rb") as f:
                # 256 KiB a write: progress moves sooner and a stuck write
                # is a smaller one; a local upload barely notices the
                # extra round trips.
                afc.write_file(remote, f, size,
                               lambda done, total: progress("正在上传", done * 100 // max(total, 1)),
                               chunk_size=256 * 1024)
        finally:
            afc.close()
        secs = max(time.monotonic() - started, 0.001)
        log("安装：上传完成（%.1f MB，用时 %.1f 秒，%.1f MB/s）" % (size / 1e6, secs, size / 1e6 / secs))
        step = "开安装服务"
        log("安装：开安装服务（com.apple.mobile.installation_proxy）")
        s = ServiceConn(_ClassicConn(client, "com.apple.mobile.installation_proxy"))
        try:
            step = "下安装指令"
            s.send({"Command": "Install", "ClientOptions": {"PackageType": "Developer"}, "PackagePath": remote})
            step = "等安装完成"
            shown = None
            while True:
                reply = s.recv(timeout=300)
                if "Error" in reply:
                    raise ServiceError("安装失败：%s %s" % (reply.get("Error") or "错误",
                                                           reply.get("ErrorDescription") or ""))
                status = reply.get("Status") or ""
                if status == "Complete":
                    log("安装：直连经典服务安装完成")
                    return
                pct = reply.get("PercentComplete")
                pct = pct if isinstance(pct, int) else 0
                progress(status, pct)
                mark = (status, pct // 10)
                if mark != shown:
                    shown = mark
                    log("安装：%s %d%%" % (status or "正在安装", pct))
        finally:
            s.close()
    except Exception as e:
        log("安装：直连经典服务失败，卡在%s：%s" % (step, e or type(e).__name__))
        raise ServiceError("直连安装卡在%s：%s" % (step, e or type(e).__name__)) from e
    finally:
        if client is not None:
            try:
                afc = Afc(ServiceConn(_ClassicConn(client, "com.apple.afc")))
                try:
                    afc.remove(remote)
                finally:
                    afc.close()
            except Exception:
                pass
            client.close()
        lockdown.release(beat)


def uninstall(session, bundle_id):
    s = ServiceConn.open(session, INSTALL)
    try:
        s.send({"Command": "Uninstall", "ApplicationIdentifier": bundle_id})
        while True:
            reply = s.recv(timeout=120)
            if "Error" in reply:
                raise ServiceError("卸载失败：%r" % reply["Error"])
            if reply.get("Status") == "Complete":
                return
    finally:
        s.close()


def install_profile(session, profile):
    """Installs a provisioning profile (misagent, as idevice's MIT client and
    AltServer/SideStore's refresh use it): an installed app signed with a
    certificate the profile lists runs until the new profile expires."""
    s = ServiceConn.open(session, MISAGENT)
    try:
        reply = s.request({"MessageType": "Install", "Profile": profile, "ProfileType": "Provisioning"})
    finally:
        s.close()
    status = reply.get("Status")
    if status != 0:
        raise ServiceError("%s 拒绝了描述文件（状态 %r）" % (devicekind.word(), status))


def profiles(session):
    """Every provisioning profile on the iPhone (misagent CopyAll), as the
    signed blobs installd keeps."""
    s = ServiceConn.open(session, MISAGENT)
    try:
        reply = s.request({"MessageType": "CopyAll", "ProfileType": "Provisioning"})
    finally:
        s.close()
    status = reply.get("Status")
    if isinstance(status, int) and status != 0:
        raise ServiceError("%s 没有列出它的描述文件（状态 %d）" % (devicekind.word(), status))
    payload = reply.get("Payload")
    return [bytes(p) for p in payload if isinstance(p, bytes)] if isinstance(payload, list) else []


def installed_apps(session):
    """User apps: bundle id, names, version, signer, entitlements."""
    s = ServiceConn.open(session, INSTALL)
    try:
        s.send({"Command": "Browse", "ClientOptions": {"ApplicationType": "User", "ReturnAttributes": [
            "CFBundleIdentifier", "CFBundleDisplayName", "CFBundleName", "CFBundleExecutable",
            "CFBundleShortVersionString", "CFBundleVersion", "SignerIdentity", "ProfileValidated", "Path",
            "Entitlements", "MadeiraSigningAccountVersion"]}})
        apps = []
        while True:
            reply = s.recv()
            listed = reply.get("CurrentList")
            if isinstance(listed, list):
                apps += [a for a in listed if isinstance(a, dict)]
            if "Error" in reply:
                raise ServiceError("列出应用失败：%r" % reply["Error"])
            if reply.get("Status") == "Complete":
                return apps
    finally:
        s.close()


# --- AMFI ------------------------------------------------------------------------

SHOW_DEVELOPER_MODE, TURN_ON_DEVELOPER_MODE = 0, 1


def developer_mode_request(session, action):
    """Asks AMFI to show Developer Mode's switch under Settings › Privacy &
    Security (SHOW_DEVELOPER_MODE) or to turn it on, which restarts the
    iPhone and which iOS allows only without a passcode (TURN_ON_…). AMFI
    answers one request per connection."""
    s = ServiceConn.open(session, AMFI)
    try:
        reply = s.request({"action": action})
    finally:
        s.close()
    if "success" not in reply:
        raise ServiceError("AMFI 拒绝了：%r" % (reply.get("Error") or reply.get("错误") or reply))


# --- house_arrest ------------------------------------------------------------------

def app_container(session, bundle_id, documents_only):
    """AFC rooted in an app's container (VendContainer) or Documents (VendDocuments)."""
    s = ServiceConn.open(session, HOUSE_ARREST)
    try:
        reply = s.request({"Command": "VendDocuments" if documents_only else "VendContainer",
                           "Identifier": bundle_id})
        if "Error" in reply:
            raise ServiceError("无法打开 %s 的容器：%r" % (bundle_id, reply["Error"]))
    except BaseException:
        s.close()
        raise
    return Afc(s)


class _ClassicContainer(Afc):
    """An app's container over the classic house_arrest service, dialled
    direct: owns the lockdown session and heartbeat share behind it, and
    names the step a file operation stopped at. `direct` marks it for
    handoff's logging; the tunnel's Afc has no such mark."""

    direct = True

    def __init__(self, service, client, beat, bundle_id):
        super().__init__(service)
        self._client, self._beat, self._bundle_id = client, beat, bundle_id
        self._closed = False

    def _guard(self, step, run):
        try:
            return run()
        except ServiceError:
            raise
        except Exception as e:
            log("配对：直连经典服务写 %s 失败，卡在%s：%s"
                % (self._bundle_id, step, e or type(e).__name__))
            raise ServiceError("直连写配对卡在%s：%s" % (step, e or type(e).__name__)) from e

    def mkdir(self, path):
        return self._guard("建目录 %s" % path, lambda: super(_ClassicContainer, self).mkdir(path))

    def remove(self, path):
        return self._guard("删文件 %s" % path, lambda: super(_ClassicContainer, self).remove(path))

    def write_file(self, path, f, total, progress=lambda done, total: None, chunk_size=1 << 20):
        return self._guard("写文件 %s" % path,
                           lambda: super(_ClassicContainer, self).write_file(
                               path, f, total, progress, chunk_size))

    def read_file(self, path, limit):
        return self._guard("读回 %s" % path,
                           lambda: super(_ClassicContainer, self).read_file(path, limit))

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            super().close()
        finally:
            self._client.close()
            lockdown.release(self._beat)


def app_container_direct(direct, bundle_id):
    """(Afc, whole) for an app's container on a direct session
    (`Session.direct`), through the classic house_arrest service dialled
    direct, as `install_direct` installs: the direct tunnel's AFC writes
    went unanswered on a device (2026-12-24, a pairing file created at
    0 KB after a 60 s wait), so pairing files do not go through it.
    VendContainer first, VendDocuments when only Documents is vended, as
    through the tunnel. The heartbeat is the tunnel's own, shared
    (`acquire`). A failure says which step it stopped at and does not
    fall back to the tunnel."""
    record, where = direct
    step = "打开 lockdown 会话"
    client = beat = None
    try:
        client = lockdown.Client.open(where.host, where.port, record.lockdown, where.source)
        beat = lockdown.acquire(client)
        whole_error = None
        for documents_only, whole in ((False, True), (True, False)):
            step = "开 house_arrest 服务"
            s = ServiceConn(_ClassicConn(client, "com.apple.mobile.house_arrest"))
            try:
                step = "打开应用的 Documents" if documents_only else "打开应用容器"
                reply = s.request({"Command": "VendDocuments" if documents_only else "VendContainer",
                                   "Identifier": bundle_id})
            except BaseException:
                s.close()
                raise
            if "Error" not in reply:
                return _ClassicContainer(s, client, beat, bundle_id), whole
            s.close()
            error = ServiceError("无法打开 %s 的容器：%r" % (bundle_id, reply["Error"]))
            if whole:
                whole_error = error
            else:
                raise whole_error or error
    except ServiceError:
        if client is not None:
            client.close()
        lockdown.release(beat)
        raise
    except Exception as e:
        if client is not None:
            client.close()
        lockdown.release(beat)
        log("配对：直连经典服务写 %s 失败，卡在%s：%s" % (bundle_id, step, e or type(e).__name__))
        raise ServiceError("直连写配对卡在%s：%s" % (step, e or type(e).__name__)) from e

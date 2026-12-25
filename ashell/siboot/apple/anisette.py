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

Since about 2026-12-20 Apple refuses roughly half of all new identities at
the first sign-in request (-29004, "possible environment mismatch"), before it
looks at the account, and never takes one it has refused: sign-in offers it
another (`Anisette.replace`, gsa.login; SideInstaller 2.7.0)."""

import base64
import hashlib
import json
import os
import plistlib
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
# Stock client infos of anisette-v3-server/omnisette: every public server
# that still hands them out runs Apple's Android library.
STOCK_CLIENTS = ("<MacBookPro13,2> <macOS;13.1;22C65>", "<MacBookPro15,1> <Mac OS X;10.15.2;19C57>")


class AnisetteError(RuntimeError):
    """The anisette server's own failure: nothing Apple said. `reached`: it
    answered, if with an error."""

    def __init__(self, message, reached=True):
        super().__init__(message)
        self.reached = reached


def same_kind(server):
    """The servers that take the identities `server` makes, itself first
    (alone when it's none of ours)."""
    return [server] + [s for group in (MAC, NEWER_MAC, WINDOWS) if server in group for s in group if s != server]


def chosen():
    """The server picked under Settings › Anisette server, if any: sign-in
    then uses only it ("Auto" tries them all)."""
    url = state.read_text("anisette-choice").strip().rstrip("/")
    return url if url.startswith(("https://", "http://")) else None


def choose(url):
    """Picks `url`, or Auto for ""."""
    url = url.strip().rstrip("/")
    if not url:
        try:
            os.remove(state.path("anisette-choice"))
        except OSError:
            pass
        return
    if not url.startswith(("https://", "http://")):
        raise ValueError("anisette 服务器地址应以 https:// 开头")
    state.write_private(state.path("anisette-choice"), url)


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
# different times, so sign-in rotates through them (gsa.login).
CURRENT_MAC, ADVERTISED = "current-mac", "advertised"
CLAIMS = (CURRENT_MAC, ADVERTISED)


def claim_info(claim, advertised):
    """What Apple is told, or None when `claim` can't be made through a server
    that advertises `advertised`: only one naming a Mac can claim another, and
    a Mac spelled "macOS" (jkcoxson's since December 2026) is never claimed."""
    if (mac_version(advertised["client_info"]) is None if claim == CURRENT_MAC
            else "<macOS;" in advertised["client_info"]):
        return None
    if claim == ADVERTISED:
        ua = advertised["user_agent"].strip()
        return {"client_info": advertised["client_info"].strip(), "user_agent": ua or AKD_USER_AGENT}
    return {"client_info": CURRENT_MAC_CLIENT_INFO, "user_agent": CURRENT_MAC_USER_AGENT}


def advertised(client, server):
    """What `server` advertises (/v3/client_info). Servers on Apple's Android
    library are refused: Apple turns down their token (-80046)."""
    reached = False
    try:
        r = client.get(server + "/v3/client_info", timeout=30)
        reached = True
        if not r.ok:
            raise http.HttpError("HTTP %d" % r.status)
        info = r.json()
    except http.HttpError as e:
        raise AnisetteError("%s: %s" % (server, e), reached) from e
    if not isinstance(info, dict) or not isinstance(info.get("client_info"), str):
        raise AnisetteError("%s：client_info 无效" % server)
    info = {"client_info": info["client_info"], "user_agent": str(info.get("user_agent") or "")}
    if android_adi(info) or not info["client_info"].strip():
        raise AnisetteError("%s 运行的是 Apple 的 Android ADI 库，Apple 会拒绝（-80046）" % server)
    return info


class Headers:
    def __init__(self, machine_id, otp, routing_info, device_id):
        self.machine_id, self.otp, self.routing_info, self.device_id = machine_id, otp, routing_info, device_id

    def pairs(self):
        return [("X-Mme-Device-Id", self.device_id), ("X-Apple-I-MD", self.otp), ("X-Apple-I-MD-M", self.machine_id)]

    def cpd(self):
        """The cpd ("client provided data") dictionary GrandSlam requests carry."""
        d = {"bootstrap": "true", "icscrec": "true", "loc": "en_US", "pbe": "false", "prkgen": "true",
             "svct": "iCloud"}
        d.update(dict(self.pairs()))
        return d


class Anisette:
    def __init__(self, server, info):
        self.server = server
        self.info = info
        self.keychain_id = os.urandom(16)
        self.adi_pb = None
        self.earlier = False        # the one on the disk, from an earlier sign-in
        self.held = False           # a new one isn't written over it yet (`replace`)
        try:
            with open(self.state_path(), "rb") as f:
                d = plistlib.load(f)
            if len(d["keychain_identifier"]) == 16 and d["adi_pb"]:
                self.keychain_id, self.adi_pb = bytes(d["keychain_identifier"]), bytes(d["adi_pb"])
                self.earlier = True
        except (OSError, ValueError, KeyError, TypeError, plistlib.InvalidFileException):
            pass

    @classmethod
    def for_claim(cls, server, adv, claim):
        """None when the claim does not fit (`claim_info`)."""
        info = claim_info(claim, adv)
        return cls(server, info) if info else None

    def state_path(self):
        host = self.server.removeprefix("https://").replace("/", "_").replace(":", "_")
        kind = hashlib.sha256(self.info["client_info"].encode()).hexdigest()[:8]
        return state.path("anisette-%s-%s.plist" % (host, kind))

    def device_id(self):
        return str(uuid.UUID(bytes=self.keychain_id))

    def local_user(self):
        return hashlib.sha256(self.keychain_id).hexdigest()

    def forget(self):
        """Gives this identity up: the next headers come from a new one."""
        self.keychain_id, self.adi_pb, self.earlier = os.urandom(16), None, False
        if self.held:
            return          # what's on the disk is another
        try:
            os.remove(self.state_path())
        except OSError:
            pass

    def replace(self, keep):
        """Another identity in place of the one in use, which Apple refused
        (-29004): asked again it gets the same answer, through any server. With
        `keep`, one from an earlier sign-in stays on the disk, since the token
        saved with that sign-in belongs to it, until the new one has signed in
        (`signed_in`)."""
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
        try:
            state.write_private(self.state_path(), plistlib.dumps(d, fmt=plistlib.FMT_XML))
        except OSError:
            pass

    def headers(self, client, gs, sim=None):
        """Fresh headers, provisioning first when needed. With `sim`, the
        server first applies the resync data GrandSlam sent with an hsc 434."""
        for _ in range(3):
            if self.adi_pb is None:
                self._provision(gs)
            body = {"identifier": base64.b64encode(self.keychain_id).decode(),
                    "adi_pb": base64.b64encode(self.adi_pb).decode()}
            if sim is not None:
                body.update({"sim": sim, "device_id": self.device_id(), "md_lu": self.local_user()})
            reply = self._get_headers(client, body)
            if reply.get("result") == "Headers":
                return Headers(str(reply.get("X-Apple-I-MD-M") or ""), str(reply.get("X-Apple-I-MD") or ""),
                               str(reply.get("X-Apple-I-MD-RINFO") or "17106176"), self.device_id())
            message = str(reply.get("message") or json.dumps(reply))
            log("anisette: %s get_headers: %s" % (self.server, message))
            if "-45061" in message:
                self.forget()
                continue
            raise AnisetteError("anisette 服务器拒绝：%s" % message)
        raise AnisetteError("anisette 身份预配一直失败")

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
        raise AnisetteError("%s：无响应" % self.server)

    def _provision(self, gs):
        start, finish = gs.url("midStartProvisioning"), gs.url("midFinishProvisioning")
        # https -> wss; a custom server on the local network may be http -> ws.
        ws_url = "ws" + self.server[len("http"):] + "/v3/provisioning_session"
        try:
            ws = http.websocket(ws_url, timeout=30)
        except http.HttpError as e:
            raise AnisetteError("anisette 预配连接：%s" % e) from e
        extra = {"X-Apple-I-MD-LU": self.local_user(), "X-Mme-Device-Id": self.device_id()}
        try:
            while True:
                try:
                    text = ws.next_text(30)
                except http.HttpError as e:
                    raise AnisetteError("anisette 预配：%s" % e) from e
                if text is None:
                    raise AnisetteError("anisette 预配连接已关闭")
                try:
                    m = json.loads(text)
                    result = m.get("result")
                except (ValueError, AttributeError) as e:
                    raise AnisetteError("anisette 预配：%s 返回了无法识别的内容" % self.server) from e
                if result == "GiveIdentifier":
                    reply = {"identifier": base64.b64encode(self.keychain_id).decode()}
                elif result == "GiveStartProvisioningData":
                    r = gs.plist_post(start, {"Header": {}, "Request": {}}, extra)
                    reply = {"spim": str(r.get("spim") or "")}
                elif result == "GiveEndProvisioningData":
                    r = gs.plist_post(finish, {"Header": {}, "Request": {"cpim": str(m.get("cpim") or "")}}, extra)
                    reply = {"ptm": str(r.get("ptm") or ""), "tk": str(r.get("tk") or "")}
                elif result == "ProvisioningSuccess":
                    self.adi_pb = base64.b64decode(m.get("adi_pb") or "")
                    self._save()
                    log("anisette: provisioned with %s" % self.server)
                    return
                else:
                    raise AnisetteError("anisette 预配失败：%s %s" % (result, m.get("message") or ""))
                try:
                    ws.send_text(json.dumps(reply))
                except OSError as e:
                    raise AnisetteError("anisette 预配：%s" % http.cause(e)) from e
        finally:
            ws.close()

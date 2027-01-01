"""HTTP/1.1 client: what siboot asks of one. GET, HEAD, POST, PUT and
PATCH with headers and a body, redirects followed, gzip and deflate answers
unpacked, a body read whole or a piece at a time, a time limit, and a
connection kept for the next request to the same host (GrandSlam's client
keeps none). Plus the WebSocket anisette provisioning talks over.

TLS checks against the system's roots and Apple's own root (GrandSlam and
the developer services present certificates under it). Errors name their
cause (DNS, refused, reset, TLS, time), not only "request failed"."""

import base64
import http.client
import json as _json
import os
import pkgutil
import re
import socket
import ssl
import struct
import threading
import time
import urllib.parse
import urllib.request
import zlib

IDLE = 45.0          # an idle kept connection older than this is dropped


class HttpError(Exception):
    def __init__(self, message, timeout=False):
        super().__init__(message)
        self.timeout = timeout


def _tls_context():
    ctx = ssl.create_default_context()
    if not ctx.cert_store_stats().get("x509_ca"):
        try:
            import certifi
            ctx.load_verify_locations(certifi.where())
        except (ImportError, OSError):
            pass
    for name in ("AppleRootCA.cer", "AppleRootCAG3.cer"):
        ctx.load_verify_locations(cadata=pkgutil.get_data(__package__, "certs/" + name))
    return ctx


_CTX = None
_CTX_LOCK = threading.Lock()


def tls_context():
    global _CTX
    with _CTX_LOCK:
        if _CTX is None:
            _CTX = _tls_context()
        return _CTX


# The download each thread is reading (thread id -> its socket), for `hang_up`.
_reading = {}


def hang_up(thread):
    """Ends the download `thread` is reading, at once: one whose server went
    quiet would hold it, and siboot with it, until its time limit. Only what
    says it may be (`Response.stoppable`): an answer of Apple's can be the
    only copy of what it just made."""
    sock = _reading.get(thread)
    if sock is None:
        return
    try:
        # The plain socket's: a TLS socket's own would take the TLS object from the thread reading it.
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except OSError:
        pass


def cause(e):
    """What went wrong, in words."""
    if isinstance(e, HttpError):
        return str(e)
    if isinstance(e, socket.gaierror):
        return "DNS lookup failed (%s)" % (e.strerror or e)
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "it did not answer in time"
    if isinstance(e, ConnectionRefusedError):
        return "connection refused"
    if isinstance(e, ConnectionResetError):
        return "connection reset"
    if isinstance(e, ssl.SSLCertVerificationError):
        return "TLS certificate not trusted (%s)" % e.verify_message
    if isinstance(e, ssl.SSLError):
        return "TLS failed (%s)" % (e.reason or e)
    if isinstance(e, (http.client.RemoteDisconnected, http.client.IncompleteRead)):
        return "the server closed the connection"
    if isinstance(e, OSError) and e.strerror:
        return e.strerror
    return str(e) or type(e).__name__


class Headers:
    """Header fields in order; names compare without case."""

    def __init__(self, pairs=()):
        self.pairs = []
        if isinstance(pairs, Headers):
            pairs = pairs.pairs
        for k, v in (pairs.items() if isinstance(pairs, dict) else pairs):
            self[k] = v

    def get(self, name, default=None):
        low = name.lower()
        for k, v in self.pairs:
            if k.lower() == low:
                return v
        return default

    def __contains__(self, name):
        return self.get(name) is not None

    def __setitem__(self, name, value):
        value = str(value).replace("\r", " ").replace("\n", " ")
        low = name.lower()
        self.pairs = [(k, v) for k, v in self.pairs if k.lower() != low] + [(name, value)]

    def update(self, other):
        for k, v in (other.pairs if isinstance(other, Headers) else other.items()):
            self[k] = v

    def copy(self):
        return Headers(self.pairs)


class Response:
    def __init__(self, raw, conn, url, release, sock=None):
        self.raw = raw
        self._sock, self._reader = sock, None
        self.status = raw.status
        self.url = url
        self.headers = Headers(raw.getheaders())
        self._conn = conn
        self._release = release
        encoding = (self.headers.get("Content-Encoding") or "").lower()
        self._inflate = zlib.decompressobj(47) if encoding in ("gzip", "x-gzip", "deflate") else None
        self._done = False

    @property
    def ok(self):
        return 200 <= self.status < 300

    def content_length(self):
        if self._inflate is not None:
            return None
        try:
            return int(self.headers.get("Content-Length"))
        except (TypeError, ValueError):
            return None

    def chunk(self, size=1 << 20):
        """The next piece of the body as the server meant it (b"" at its
        end)."""
        while not self._done:
            try:
                data = self.raw.read1(size) if hasattr(self.raw, "read1") else self.raw.read(size)
            except Exception as e:
                self.close(False)
                raise HttpError("the answer broke off: %s" % cause(e), isinstance(e, socket.timeout)) from e
            if not data:
                self._done = True
                tail = self._inflate.flush() if self._inflate is not None else b""
                self.close(not self.raw.will_close)
                return tail
            if self._inflate is not None:
                data = self._inflate.decompress(data)
                if not data:
                    continue
            return data
        return b""

    def read(self):
        parts = []
        while True:
            piece = self.chunk()
            if not piece:
                return b"".join(parts)
            parts.append(piece)

    def text(self):
        return self.read().decode("utf-8", "replace")

    def json(self):
        try:
            return _json.loads(self.read() or b"null")
        except ValueError as e:
            raise HttpError("the answer is not JSON (%s)" % e) from e

    def stoppable(self):
        """A download, which `hang_up` may end from here on."""
        if self._conn is not None and self._sock is not None:
            self._reader = threading.get_ident()
            _reading[self._reader] = self._sock

    def patience(self, seconds):
        """How long a read waits for more of the body."""
        if self._sock is not None:
            self._sock.settimeout(seconds)

    def close(self, keep=False):
        if self._reader is not None:
            _reading.pop(self._reader, None)
            self._reader = None
        if self._conn is not None:
            if not self._done:
                self.raw.close()        # it may hold the socket by itself (Connection: close)
            self._release(self._conn, keep and self._done)
            self._conn = None


def _proxy_for(scheme, host):
    if urllib.request.proxy_bypass(host):
        return None
    proxy = urllib.request.getproxies().get(scheme)
    if not proxy:
        return None
    p = urllib.parse.urlsplit(proxy if "://" in proxy else "http://" + proxy)
    return p.hostname, p.port or 80


class Client:
    """`fresh`: a new connection for every request. Thread-safe."""

    def __init__(self, timeout=30.0, user_agent=None, fresh=False):
        self.timeout = timeout
        self.user_agent = user_agent
        self.fresh = fresh
        self._idle = {}
        self._lock = threading.Lock()

    def _connect(self, scheme, host, port, timeout):
        proxy = _proxy_for(scheme, host)
        if scheme == "https":
            if proxy:
                c = http.client.HTTPSConnection(proxy[0], proxy[1], timeout=timeout, context=tls_context())
                c.set_tunnel(host, port)
            else:
                c = http.client.HTTPSConnection(host, port, timeout=timeout, context=tls_context())
        elif proxy:
            c = http.client.HTTPConnection(proxy[0], proxy[1], timeout=timeout)
            c.set_tunnel(host, port)
        else:
            c = http.client.HTTPConnection(host, port, timeout=timeout)
        return c

    def _take(self, key, timeout):
        if not self.fresh:
            with self._lock:
                pool = self._idle.get(key, [])
                while pool:
                    conn, since = pool.pop()
                    if time.monotonic() - since < IDLE:
                        conn.timeout = timeout
                        if conn.sock is not None:
                            conn.sock.settimeout(timeout)
                        return conn, True
                    conn.close()
        return self._connect(key[0], key[1], key[2], timeout), False

    def _release_to(self, key):
        def release(conn, keep):
            if keep and not self.fresh:
                with self._lock:
                    self._idle.setdefault(key, []).append((conn, time.monotonic()))
            else:
                conn.close()
        return release

    def request(self, method, url, headers=None, body=None, json=None, timeout=None, redirects=10, follow=True):
        """The answer's head; read its body with `read`, `json`, `chunk`.
        `follow=False` answers a redirect itself (its Location). `headers`:
        Headers, a dict or pairs (the caller's are never changed). A JSON
        request's Headers were once made again from Headers, which couldn't
        go through them: every text-message or call code (PUT and POST
        /auth/verify/phone…) failed with "'Headers' object is not iterable"
        (BariStore 1.3.1)."""
        headers = headers.copy() if isinstance(headers, Headers) else Headers(headers or {})
        if json is not None:
            body = _json.dumps(json, separators=(",", ":")).encode()
            if "Content-Type" not in headers:
                headers["Content-Type"] = "application/json"
        if self.user_agent and "User-Agent" not in headers:
            headers["User-Agent"] = self.user_agent
        if "Accept-Encoding" not in headers:
            headers["Accept-Encoding"] = "gzip, deflate"
        timeout = self.timeout if timeout is None else timeout
        if isinstance(body, str):
            body = body.encode()
        for _ in range(redirects + 1):
            u = urllib.parse.urlsplit(url)
            if u.scheme not in ("http", "https") or not u.hostname:
                raise HttpError("not a web address: %s" % url[:80])
            port = u.port or (443 if u.scheme == "https" else 80)
            key = (u.scheme, u.hostname, port)
            target = (u.path or "/") + ("?" + u.query if u.query else "")
            resp = self._send(key, method, target, headers, body, timeout, url)
            if follow and resp.status in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
                location = urllib.parse.urljoin(url, resp.headers.get("Location"))
                resp.read()
                if resp.status == 303 or (resp.status in (301, 302) and method == "POST"):
                    method, body = "GET", None
                url = location
                continue
            return resp
        raise HttpError("too many redirects")

    def _send(self, key, method, target, headers, body, timeout, url):
        for attempt in range(2):
            conn, kept = self._take(key, timeout)
            try:
                conn.putrequest(method, target, skip_accept_encoding=True)
                for k, v in headers.pairs:
                    conn.putheader(k, v)
                if body is not None or method in ("POST", "PUT", "PATCH"):
                    conn.putheader("Content-Length", str(len(body or b"")))
                conn.endheaders(body)
                sock = conn.sock
                raw = conn.getresponse()
            except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError) as e:
                conn.close()
                if kept and attempt == 0:
                    continue        # a kept connection the server closed: once more on a new one
                raise HttpError(cause(e)) from e
            except Exception as e:
                conn.close()
                raise HttpError(cause(e), isinstance(e, (socket.timeout, TimeoutError))) from e
            return Response(raw, conn, url, self._release_to(key), sock)
        raise HttpError("no answer")

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def head(self, url, **kw):
        return self.request("HEAD", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)

    def put(self, url, **kw):
        return self.request("PUT", url, **kw)

    def patch(self, url, **kw):
        return self.request("PATCH", url, **kw)


class RangeFile:
    """A remote file read a piece at a time, as a seekable file object:
    only the pieces read are asked for (HTTP Range), never the whole
    file. A server that answers a range with the whole file (200) is
    refused without its body being read, so this can't turn into a
    download. Pieces are cached in blocks, and how much may be fetched
    in all is capped. For reading an IPA's icon out of a package that
    hasn't been downloaded: its directory, Info.plist and icon are a
    few pieces of a file of many megabytes."""

    BLOCK = 32768
    MAX_FETCHED = 8 << 20
    MAX_REQUESTS = 128

    def __init__(self, url, client):
        self.url, self.client = url, client
        self.pos, self.blocks = 0, {}
        self.fetched, self.requests = 0, 0
        self.refreshed = False
        self.final, self.total, self.etag = self._probe()

    @staticmethod
    def _said(r):
        """A 206 answer's Content-Range as (first, last, total), or None."""
        m = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", (r.headers.get("Content-Range") or "").strip())
        return tuple(int(g) for g in m.groups()) if m else None

    def _probe(self):
        """Where the file is (after redirects), how big, and its ETag:
        by HEAD, or by asking for its first byte where HEAD says
        nothing useful."""
        try:
            # Ask for the same representation the pieces will be read
            # as: some servers (raw.githubusercontent) answer a plain
            # HEAD with a weak ETag and an identity Range with a
            # strong one, and the two never match.
            r = self.client.head(self.url, headers={"Accept-Encoding": "identity"})
        except HttpError:
            r = None
        if r is not None:
            try:
                if r.ok and r.content_length():
                    return r.url, r.content_length(), r.headers.get("ETag")
            finally:
                r.close()
        r = self.client.get(self.url, headers={"Accept-Encoding": "identity", "Range": "bytes=0-0"})
        try:
            said = self._said(r) if r.status == 206 else None
            if not said or said[0] != 0 or not said[2]:
                raise HttpError("that link won't be read a piece at a time (HTTP %d)" % r.status)
            return r.url, said[2], r.headers.get("ETag")
        finally:
            r.close()

    def _fetch(self, first, last):
        """The file's bytes `first`..`last`, exactly, or HttpError."""
        while True:
            if self.requests >= self.MAX_REQUESTS or \
                    self.fetched + (last - first + 1) > self.MAX_FETCHED:
                raise HttpError("reading that file a piece at a time asked for too much")
            self.requests += 1
            r = self.client.get(self.final, headers={
                "Accept-Encoding": "identity", "Range": "bytes=%d-%d" % (first, last)})
            try:
                if r.status in (401, 403, 404, 410) and not self.refreshed and self.final != self.url:
                    # A signed storage link that has expired: ask where
                    # the file is again, once, and go on from there --
                    # only while it's still the same file.
                    self.refreshed = True
                    final, total, etag = self._probe()
                    if total != self.total or (self.etag and etag and etag != self.etag):
                        raise HttpError("that file changed while it was being read")
                    self.final, self.etag = final, etag or self.etag
                    continue
                if r.status != 206 or self._said(r) != (first, last, self.total):
                    raise HttpError("that link won't be read a piece at a time (HTTP %d)" % r.status)
                etag = r.headers.get("ETag")
                if self.etag and etag and etag != self.etag:
                    raise HttpError("that file changed while it was being read")
                if (r.headers.get("Content-Encoding") or "identity").lower() != "identity":
                    raise HttpError("that link answers compressed, so its pieces don't line up")
                if r.content_length() not in (None, last - first + 1):
                    raise HttpError("that link answered a piece of the wrong size")
                data = r.read()
                if len(data) != last - first + 1:
                    raise HttpError("that link answered a piece of the wrong size")
                self.fetched += len(data)
                return data
            finally:
                r.close()

    def _block(self, at):
        if at not in self.blocks:
            first = at * self.BLOCK
            self.blocks[at] = self._fetch(first, min(first + self.BLOCK, self.total) - 1)
        return self.blocks[at]

    def read(self, size=-1):
        if self.pos >= self.total:
            return b""
        if size is None or size < 0:
            size = self.total - self.pos
        size = min(size, self.total - self.pos)
        out = []
        while size > 0:
            block = self._block(self.pos // self.BLOCK)
            within = self.pos % self.BLOCK
            piece = block[within:within + size]
            out.append(piece)
            self.pos += len(piece)
            size -= len(piece)
        return b"".join(out)

    def seek(self, offset, whence=0):
        self.pos = max(0, (0, self.pos, self.total)[whence] + offset)
        return self.pos

    def tell(self):
        return self.pos

    def readable(self):
        return True

    def seekable(self):
        return True

    def close(self):
        self.blocks = {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class WebSocket:
    """A WebSocket's text messages (RFC 6455, client side)."""

    def __init__(self, sock, rest):
        self.sock = sock
        self.buf = bytearray(rest)

    def _read(self, n):
        while len(self.buf) < n:
            data = self.sock.recv(65536)
            if not data:
                raise HttpError("the WebSocket closed")
            self.buf += data
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def _send(self, opcode, payload):
        mask = os.urandom(4)
        n = len(payload)
        head = bytes((0x80 | opcode,))
        if n < 126:
            head += bytes((0x80 | n,))
        elif n < 65536:
            head += bytes((0x80 | 126,)) + struct.pack(">H", n)
        else:
            head += bytes((0x80 | 127,)) + struct.pack(">Q", n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(head + mask + masked)

    def send_text(self, text):
        self._send(1, text.encode())

    def next_text(self, timeout):
        """The next text message (pings answered); None once it closed."""
        self.sock.settimeout(timeout)
        message, kind = bytearray(), None
        try:
            while True:
                b0, b1 = self._read(2)
                n = b1 & 0x7F
                if n == 126:
                    n = struct.unpack(">H", self._read(2))[0]
                elif n == 127:
                    n = struct.unpack(">Q", self._read(8))[0]
                mask = self._read(4) if b1 & 0x80 else None
                payload = self._read(n)
                if mask:
                    payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
                opcode = b0 & 0x0F
                if opcode == 8:
                    return None
                if opcode == 9:
                    self._send(10, payload)
                    continue
                if opcode == 10:
                    continue
                if opcode in (1, 2):
                    kind = opcode
                message += payload
                if b0 & 0x80:
                    if kind == 1:
                        return message.decode("utf-8", "replace")
                    message, kind = bytearray(), None
        except (socket.timeout, TimeoutError) as e:
            raise HttpError("the WebSocket did not answer in time", True) from e
        except OSError as e:
            raise HttpError(cause(e)) from e

    def close(self):
        try:
            self._send(8, b"\x03\xe8")
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def websocket(url, timeout=30.0):
    u = urllib.parse.urlsplit(url)
    secure = u.scheme == "wss"
    port = u.port or (443 if secure else 80)
    try:
        proxy = _proxy_for("https" if secure else "http", u.hostname)
        if proxy:
            raw = socket.create_connection(proxy, timeout=timeout)
            raw.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % (u.hostname, port, u.hostname, port)).encode())
            reply = b""
            while b"\r\n\r\n" not in reply:
                data = raw.recv(4096)
                if not data:
                    raise HttpError("the proxy closed the connection")
                reply += data
            if b" 200" not in reply.split(b"\r\n", 1)[0]:
                raise HttpError("the proxy refused: %s" % reply.split(b"\r\n", 1)[0].decode("latin-1"))
        else:
            raw = socket.create_connection((u.hostname, port), timeout=timeout)
        sock = tls_context().wrap_socket(raw, server_hostname=u.hostname) if secure else raw
        key = base64.b64encode(os.urandom(16)).decode()
        target = (u.path or "/") + ("?" + u.query if u.query else "")
        host = u.hostname if u.port in (None, 443 if secure else 80) else "%s:%d" % (u.hostname, port)
        sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (target, host, key)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            data = sock.recv(4096)
            if not data:
                raise HttpError("the server closed the WebSocket before answering")
            head += data
    except HttpError:
        raise
    except Exception as e:
        raise HttpError(cause(e), isinstance(e, (socket.timeout, TimeoutError))) from e
    end = head.index(b"\r\n\r\n") + 4
    status = head.split(b"\r\n", 1)[0]
    if b" 101" not in status:
        sock.close()
        raise HttpError("no WebSocket: %s" % status.decode("latin-1"))
    return WebSocket(sock, head[end:])

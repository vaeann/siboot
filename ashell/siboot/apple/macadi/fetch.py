"""Downloading Apple's ADI program from Apple's servers, verified.

Only a byte range of an Apple installer/package is fetched (about 3.5 MB),
inflated, and the program sliced out of it (about 1.7 MB). Every stage is
pinned by exact length and SHA-256 in `SOURCES`, so what runs is exactly
what was pinned, whichever of the two sources answered. The download is
counted as it arrives and cut off the moment it passes its pinned length;
it lands in temporary files and is renamed into the cache only after the
sliced program matches its pinned length and hash. A cache file that does
not match (half-written, truncated, another version) is never used.

The pins were measured from Apple's own files (2026-12-30): each range
is the CoreADI package's gzip payload inside an official iTunes disk
image, inflating to its cpio archive, and the extract window is the
x86_64 slice of CoreADI.framework/Versions/A/CoreADI inside it. Both
ranges were re-fetched over HTTP Range and matched their hashes."""

import hashlib
import os
import re
import shutil
import urllib.parse
from dataclasses import dataclass

from ... import http, state

# Apple's own download hosts. A pinned source anywhere else is not pinned,
# however good its hashes look: the point is fetching Apple's program from
# Apple, not a copy of it from somebody else.
APPLE_HOSTS = ("apple.com", "cdn-apple.com")
COMPRESSIONS = ("zlib", "gzip", "xz", "bz2", "none")
# Room left over besides the two temporary files, so filling the cache
# never fills the phone.
SPACE_MARGIN = 1 << 20
CHUNK = 1 << 16


class FetchError(RuntimeError):
    """The program could not be fetched and verified."""


class NotPinned(FetchError):
    """No source has its pins filled in yet (see the TODO above)."""


class Cancelled(Exception):
    """The caller cancelled while fetching. Not a FetchError: no other
    source is tried, and nothing half-fetched is left behind."""


def _check(cancel):
    if cancel is not None and cancel.is_set():
        raise Cancelled("fetching Apple's program was cancelled")


@dataclass(frozen=True)
class Source:
    """One pinned place to fetch the program from.

    `range_start`..`range_end` (inclusive) of `url` is downloaded:
    `download_size` bytes hashing to `download_sha256`. Inflating those
    (`compression`) gives exactly `inflated_size` bytes, of which
    [`extract_offset`, `extract_offset` + `extract_size`) is the program,
    hashing to `extract_sha256`. A field left None is a pin still to fill.
    """

    name: str
    url: str = None
    range_start: int = None
    range_end: int = None
    download_size: int = None
    download_sha256: str = None
    compression: str = None
    inflated_size: int = None
    extract_offset: int = None
    extract_size: int = None
    extract_sha256: str = None

    def problems(self):
        """Why this source cannot be used yet: [] when fully pinned."""
        out = []
        for field in ("url", "range_start", "range_end", "download_size", "download_sha256",
                      "compression", "inflated_size", "extract_offset", "extract_size",
                      "extract_sha256"):
            if getattr(self, field) is None:
                out.append("%s: %s still to fill" % (self.name, field))
        if out:
            return out
        u = urllib.parse.urlsplit(self.url)
        host = u.hostname or ""
        if u.scheme != "https" or not any(host == h or host.endswith("." + h) for h in APPLE_HOSTS):
            out.append("%s: not an https Apple address" % self.name)
        if not 0 <= self.range_start <= self.range_end:
            out.append("%s: bad byte range" % self.name)
        elif self.range_end - self.range_start + 1 != self.download_size:
            out.append("%s: range length is not download_size" % self.name)
        if self.compression not in COMPRESSIONS:
            out.append("%s: unknown compression %r" % (self.name, self.compression))
        if self.inflated_size <= 0 or self.extract_size <= 0 or self.extract_offset < 0 \
                or self.extract_offset + self.extract_size > self.inflated_size:
            out.append("%s: extract window outside the inflated bytes" % self.name)
        for field in ("download_sha256", "extract_sha256"):
            if not re.fullmatch(r"[0-9a-f]{64}", getattr(self, field) or ""):
                out.append("%s: %s is not a SHA-256" % (self.name, field))
        return out

    @property
    def pinned(self):
        return not self.problems()


# The two official sources, tried in order: iTunes 12.8.3, then 12.8.2
# (see the module docstring for what the ranges are).
SOURCES = (
    Source(
        "itunes-12.8.3",
        url="https://secure-appldnld.apple.com/itunes12/"
            "041-56365-20210413-79A5AC6D-6B0A-46EC-B399-5A381183E3BE/iTunes12.8.3.dmg",
        range_start=184678769, range_end=188150363,
        download_size=3471595,
        download_sha256="8a6c068c95036326eb2d2885fa60912ed0f7229d0939ae92934a70a3bb6cf025",
        compression="gzip", inflated_size=5105664,
        extract_offset=3428561, extract_size=1676560,
        extract_sha256="2eafc3c79c7f41a8afbfbeaaf23ee5dab5ad5bda55ec8e54dbc0ddf1d20ce630",
    ),
    Source(
        "itunes-12.8.2",
        url="https://updates.cdn-apple.com/2019/cert/"
            "041-88776-20191023-0597F90B-921F-459B-91CA-34108771225E/iTunes.dmg",
        range_start=177521061, range_end=180993092,
        download_size=3472032,
        download_sha256="5c067c89e9cb6adfafccce22e150471c42e4f259a7809ec1d3f92294d94ab072",
        compression="gzip", inflated_size=5107200,
        extract_offset=1716061, extract_size=1676592,
        extract_sha256="5518e14e7056955f909447c054dc3c616924dc52c5ba3fa711ae22d73962dd52",
    ),
)


def cache_dir_default():
    """The program cache: shared by every account (it is Apple's program,
    not an identity), beside siboot's other files. Resetting an identity
    never touches it (`identity.reset`)."""
    return state.path("macadi")


def cache_path(cache_dir=None):
    return os.path.join(cache_dir or cache_dir_default(), "apple-adi.bin")


def _matches(path, size, sha256):
    """Whether the file at `path` is exactly `size` bytes hashing to
    `sha256`. Anything else -- missing, half, another version -- is not
    the pinned program and must not be used."""
    try:
        if os.path.getsize(path) != size:
            return False
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                piece = f.read(CHUNK)
                if not piece:
                    break
                h.update(piece)
        return h.hexdigest() == sha256
    except OSError:
        return False


def cached(sources=SOURCES, cache_dir=None):
    """The cached program's path when it matches a pinned source's extract
    pins, else None. Never returns a half or unverified cache."""
    path = cache_path(cache_dir)
    for source in sources:
        if source.pinned and _matches(path, source.extract_size, source.extract_sha256):
            return path
    return None


def _free_space(directory):
    return shutil.disk_usage(directory).free


def _default_opener(url, headers):
    # identity encoding: the Range must address the file as stored, and
    # the bytes counted must be the bytes pinned.
    return http.Client().get(url, headers=dict(headers, **{"Accept-Encoding": "identity"}),
                             timeout=120)


def _header(response, name):
    headers = getattr(response, "headers", None)
    if headers is None:
        return None
    if hasattr(headers, "get"):
        return headers.get(name) or headers.get(name.lower())
    return None


def _pieces(response):
    """The body a piece at a time, from siboot's own client (`chunk`) or
    any stand-in with `read` (tests inject an opener)."""
    read = getattr(response, "chunk", None) or response.read
    while True:
        piece = read(CHUNK)
        if not piece:
            return
        yield piece


def _download(source, target, opener, cancel=None):
    """Streams the pinned range to `target`, counting as it goes: one byte
    past the pinned length and the answer is cut off, not read to the end.
    The file is verified (length, SHA-256) before this returns. With
    `cancel` (a threading.Event) the download is stoppable, so the page's
    cancel hangs it up at once (http.hang_up, as catalog downloads do),
    and a cancelled download raises Cancelled, never a FetchError the
    next source would be tried for."""
    _check(cancel)
    headers = {"Range": "bytes=%d-%d" % (source.range_start, source.range_end)}
    try:
        response = opener(source.url, headers)
    except Exception as e:
        _check(cancel)
        raise FetchError("%s: %s" % (source.name, http.cause(e))) from e
    try:
        if getattr(response, "status", None) != 206:
            raise FetchError("%s: answered HTTP %s, not the range asked for"
                             % (source.name, getattr(response, "status", "?")))
        said = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+|\*)",
                            (_header(response, "Content-Range") or "").strip())
        if not said or (int(said[1]), int(said[2])) != (source.range_start, source.range_end):
            raise FetchError("%s: Content-Range %r is not the range asked for"
                             % (source.name, _header(response, "Content-Range")))
        encoding = (_header(response, "Content-Encoding") or "identity").strip().lower()
        if encoding != "identity":
            raise FetchError("%s: answered %s-encoded, not the stored bytes"
                             % (source.name, encoding))
        length = _header(response, "Content-Length")
        if length is not None and str(length).strip() != str(source.download_size):
            raise FetchError("%s: Content-Length %s is not the pinned %d"
                             % (source.name, length, source.download_size))
        _check(cancel)
        if cancel is not None:
            # In this order, as catalog._fetch: a cancel from here on
            # finds the download to end, and a quiet server holds the
            # read 30 s at most, not the opener's 120.
            stoppable = getattr(response, "stoppable", None)
            if stoppable is not None:
                stoppable()
            patience = getattr(response, "patience", None)
            if patience is not None:
                patience(30)
        h, seen = hashlib.sha256(), 0
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            for piece in _pieces(response):
                _check(cancel)
                seen += len(piece)
                if seen > source.download_size:
                    raise FetchError("%s: sent more than the pinned %d bytes; cut off"
                                     % (source.name, source.download_size))
                h.update(piece)
                f.write(piece)
            f.flush()
            os.fsync(f.fileno())
    except Cancelled:
        raise
    except FetchError:
        _check(cancel)      # a hang-up can look like a short answer
        raise
    except Exception as e:
        _check(cancel)      # the hang-up itself, read as a broken answer
        raise FetchError("%s: %s" % (source.name, http.cause(e))) from e
    finally:
        close = getattr(response, "close", None)
        if close is not None:
            try:
                close()
            except Exception:
                pass
    _check(cancel)
    if seen != source.download_size:
        raise FetchError("%s: sent %d bytes, not the pinned %d"
                         % (source.name, seen, source.download_size))
    if h.hexdigest() != source.download_sha256:
        raise FetchError("%s: download does not match its pinned SHA-256" % source.name)


def _inflater(compression):
    if compression == "none":
        return None
    if compression in ("zlib", "gzip"):
        import zlib
        return zlib.decompressobj(31 if compression == "gzip" else 15)
    if compression == "xz":
        import lzma
        return lzma.LZMADecompressor()
    import bz2
    return bz2.BZ2Decompressor()


def _extract(source, downloaded, target, cancel=None):
    """Inflates `downloaded` (bounded by the pinned inflated length: one
    byte past it and it is refused) and writes only the extract window to
    `target`, verified against the pinned length and SHA-256. Cancelled
    between pieces, as the download is."""
    window = (source.extract_offset, source.extract_offset + source.extract_size)
    h, inflated, written = hashlib.sha256(), 0, 0
    try:
        inflater = _inflater(source.compression)
    except ImportError as e:
        raise FetchError("%s: this Python cannot inflate %s" % (source.name, source.compression)) from e

    def emit(piece, out):
        """Counts inflated bytes and writes the part inside the window."""
        nonlocal inflated, written
        inflated += len(piece)
        if inflated > source.inflated_size:
            raise FetchError("%s: inflates past the pinned %d bytes"
                             % (source.name, source.inflated_size))
        start = max(window[0], inflated - len(piece))
        end = min(window[1], inflated)
        if end > start:
            cut = piece[start - (inflated - len(piece)):end - (inflated - len(piece))]
            h.update(cut)
            out.write(cut)
            written += len(cut)

    def feed(data, out):
        if inflater is None:
            emit(data, out)
            return
        while True:
            # Ask for at most one byte past the pinned inflated length,
            # so an over-long stream is caught without holding it.
            room = source.inflated_size + 1 - inflated
            piece = inflater.decompress(data, room)
            if piece:
                emit(piece, out)
            # zlib hands back what it did not consume; xz/bz2 keep it and
            # say needs_input False, and are asked again with nothing.
            if hasattr(inflater, "unconsumed_tail"):
                data = inflater.unconsumed_tail
                if not data:
                    break
            elif inflater.eof or inflater.needs_input:
                break
            else:
                data = b""

    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as out, open(downloaded, "rb") as f:
            while True:
                _check(cancel)
                piece = f.read(CHUNK)
                if not piece:
                    break
                feed(piece, out)
            if inflater is not None:
                tail = inflater.flush() if hasattr(inflater, "flush") else b""
                if tail:
                    emit(tail, out)     # already inflated; count and cut it
                if not inflater.eof:
                    raise FetchError("%s: the download ends inside the %s stream"
                                     % (source.name, source.compression))
                if inflater.unused_data:
                    raise FetchError("%s: bytes after the %s stream"
                                     % (source.name, source.compression))
            out.flush()
            os.fsync(out.fileno())
    except Cancelled:
        raise
    except FetchError:
        raise
    except Exception as e:
        raise FetchError("%s: cannot inflate the download (%s)" % (source.name, e)) from e
    _check(cancel)
    if inflated != source.inflated_size:
        raise FetchError("%s: inflates to %d bytes, not the pinned %d"
                         % (source.name, inflated, source.inflated_size))
    if written != source.extract_size or h.hexdigest() != source.extract_sha256:
        raise FetchError("%s: the sliced program does not match its pinned SHA-256" % source.name)


def _remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


def ensure(sources=SOURCES, cache_dir=None, opener=None, free_space=None,
           cancel=None):
    """The verified program's path, from the cache when it already matches
    a pin, else downloaded from the first pinned source that answers
    correctly. `opener(url, headers)` and `free_space(dir)` are injectable
    for tests; the defaults are siboot's HTTP client and the real disk.

    Raises NotPinned when no source is pinned yet, FetchError when every
    pinned source failed or there is not room, Cancelled when `cancel`
    is set while fetching (no other source is tried then). A failed or
    cancelled run leaves no cache behind: the temporary files are removed
    and an unverified cache is deleted up front, so nothing half-made is
    ever picked up later, and a later run simply fetches again."""
    pinned = [s for s in sources if s.pinned]
    if not pinned:
        problems = [p for s in sources for p in s.problems()]
        raise NotPinned("Apple's ADI program has no pinned source yet: " + "; ".join(problems))
    directory = cache_dir or cache_dir_default()
    os.makedirs(directory, exist_ok=True)
    path = cache_path(directory)
    hit = cached(pinned, directory)
    if hit:
        return hit
    _remove(path)                       # half or foreign: never used, never kept
    download_tmp, extract_tmp = path + ".download.tmp", path + ".tmp"
    _remove(download_tmp)               # leftovers of an interrupted run
    _remove(extract_tmp)
    need = max(s.download_size + s.extract_size for s in pinned) + SPACE_MARGIN
    free = (free_space or _free_space)(directory)
    if free < need:
        raise FetchError("not enough room for Apple's ADI program: %d bytes free, %d needed"
                         % (free, need))
    opener = opener or _default_opener
    errors = []
    for source in pinned:
        try:
            _download(source, download_tmp, opener, cancel)
            _extract(source, download_tmp, extract_tmp, cancel)
        except Cancelled:
            _remove(download_tmp)
            _remove(extract_tmp)
            raise
        except FetchError as e:
            errors.append(str(e))
            _remove(download_tmp)
            _remove(extract_tmp)
            continue
        try:
            _check(cancel)
        except Cancelled:
            _remove(download_tmp)
            _remove(extract_tmp)
            raise
        # Verified whole: only now does it become the cache.
        os.replace(extract_tmp, path)
        _remove(download_tmp)
        return path
    raise FetchError("could not fetch Apple's ADI program: " + "; ".join(errors))

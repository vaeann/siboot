"""One log for everything: timestamped lines in ~/.siboot/siboot.log
(its newest part only, see `trim`), and the last lines in memory for the
page and `siboot log`."""

import collections
import os
import re
import sys
import threading
import time

from . import state
from .redact import redact

KEEP = 400
MAX_FILE = 2 << 20          # a log file longer than this ...
TRIMMED = 512 << 10         # ... is cut to its last this many bytes

_lock = threading.Lock()
_recent = collections.deque(maxlen=KEEP)
_file = None
_written = 0
_scrubbed = False

# A whole file in base64, as an export once wrote into the log entire
# (redact.py keeps new lines clean; this cleans the old ones on disk).
_FILE_RUN = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")


def _scrub():
    """Runs the log on disk through redact.py in place, so lines written
    before a rule existed (a whole file in base64 once, the claimed
    client's machine and build) don't stay readable in it. With the lock;
    the append handle is closed first, as the file is replaced under it."""
    global _file, _scrubbed
    _scrubbed = True
    if _file is not None:
        _file.close()
        _file = None
    path = state.path("siboot.log")
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return
    cleaned = redact(_FILE_RUN.sub("‹removed›", text))
    if cleaned != text:
        try:
            state.write_private(path, cleaned)
        except OSError:
            pass


def read():
    """The log on disk, old whole-file lines taken out first: what
    `siboot log` and the page's log show and copy."""
    with _lock:
        _scrub()
    return state.read_text("siboot.log")


def trim(path):
    """Cuts a log that grew past MAX_FILE to its last lines: it is only
    ever appended to."""
    try:
        size = os.path.getsize(path)
        if size <= MAX_FILE:
            return
        with open(path, "rb") as f:
            f.seek(size - TRIMMED)
            tail = f.read()
    except OSError:
        return
    start = tail.find(b"\n") + 1
    try:
        state.write_private(path, tail[start:])
    except OSError:
        pass


def stamp():
    now = time.time()
    return time.strftime("%H:%M:%S", time.gmtime(now)) + ".%03dZ" % int(now % 1 * 1000)


def line(text):
    """One line, written whole (two threads' lines never run into each
    other), without what a shared log shouldn't carry (redact.py)."""
    global _file, _written
    entry = "%s %s" % (stamp(), redact(text))
    if os.environ.get("SIBOOT_ECHO"):
        print(entry, file=sys.stderr, flush=True)
    with _lock:
        if not _scrubbed:
            _scrub()
        path = state.path("siboot.log")
        if _written % 1000 == 0:
            if _file is not None:
                _file.close()
                _file = None
            trim(path)
        _written += 1
        try:
            if _file is None:
                os.makedirs(state.home(), exist_ok=True)
                _file = open(path, "a", encoding="utf-8")
            _file.write(entry + "\n")
            _file.flush()
        except OSError:
            _file = None
        _recent.append(entry)


def recent():
    with _lock:
        return list(_recent)


def clear():
    """日志删除（Ann 的）：内存与文件一起清。"""
    global _file, _written, _scrubbed
    with _lock:
        _scrubbed = True
        _recent.clear()
        if _file is not None:
            _file.close(); _file = None
        _written = 0
        try:
            state.write_private(state.path("siboot.log"), b"")
        except OSError:
            pass

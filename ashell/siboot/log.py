"""One log for everything: timestamped lines in ~/.siboot/siboot.log
(its newest part only, see `trim`), and the last lines in memory for the
page and `siboot log`."""

import collections
import os
import sys
import threading
import time

from . import state

KEEP = 400
MAX_FILE = 2 << 20          # a log file longer than this ...
TRIMMED = 512 << 10         # ... is cut to its last this many bytes

_lock = threading.Lock()
_recent = collections.deque(maxlen=KEEP)
_file = None
_written = 0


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
    other)."""
    global _file, _written
    entry = "%s %s" % (stamp(), text)
    if os.environ.get("SIBOOT_ECHO"):
        print(entry, file=sys.stderr, flush=True)
    with _lock:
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
    """Deletes the log, file and memory alike (Settings › 日志 › 删除日志).
    Under the same lock `line` writes with, so a line being written lands
    either before the delete (and goes with it) or after (and starts the
    new log); the open file is closed first, or the next line would go on
    appending to a deleted file nobody can read."""
    global _file, _written
    with _lock:
        _recent.clear()
        if _file is not None:
            try:
                _file.close()
            except OSError:
                pass
            _file = None
        _written = 0
        try:
            os.remove(state.path("siboot.log"))
        except OSError:
            pass

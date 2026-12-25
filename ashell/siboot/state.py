"""Where siboot keeps its files, its settings, and how secrets are written.

a-Shell's $HOME is the app's container and can't be written; its Documents
folder can (the terminal starts there). Everything lives in
~/Documents/.siboot, which the Files app doesn't show; what the user should
see (exports) goes to ~/Documents/siboot."""

import json
import os
import re
import threading


def home():
    """`$SIBOOT_HOME`, else ~/Documents/.siboot (a-Shell), else ~/.siboot."""
    if os.environ.get("SIBOOT_HOME"):
        return os.environ["SIBOOT_HOME"]
    base = os.path.expanduser("~")
    docs = os.path.join(base, "Documents")
    return os.path.join(docs if os.path.isdir(docs) else base, ".siboot")


def path(name):
    return os.path.join(home(), name)


def exports():
    """A folder the Files app shows (On My iPhone › a-Shell › siboot): what
    the user saves when the page can't hand a file over."""
    d = os.path.join(os.path.dirname(home()), "siboot")
    os.makedirs(d, exist_ok=True)
    return d


def remove_tree(path):
    """Deletes a folder and everything in it, one name at a time. Not
    shutil.rmtree: in a-Shell it never answered and the whole program stopped
    (BariStore 1.2.4-alpha.1); its dir_fd calls (openat, unlinkat, fdopendir)
    are what nothing else here does."""
    for root, dirs, files in os.walk(path, topdown=False):
        for name in files + dirs:
            p = os.path.join(root, name)
            try:
                if name in dirs and not os.path.islink(p):
                    os.rmdir(p)
                else:
                    os.remove(p)
            except OSError:
                pass
    try:
        os.rmdir(path)
    except OSError:
        pass


def write_private(target, data):
    """Writes `data` whole or not at all (pairing records, sessions, keys):
    to a file beside it, then in its place, readable by this user only."""
    os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
    tmp = target + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data if isinstance(data, (bytes, bytearray)) else data.encode())
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, target)


def read_text(name, default=""):
    try:
        with open(path(name), encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return default


# What settings.json may hold, with the defaults (BariStore's state.settings,
# as siboot X keeps it): the JIT script picked for each app (Tools › JIT; an
# app inside LiveContainer under "lc:" and its identifier), the page's theme
# (Ann's mist by default) and its two colors, six hex digits each ("": the
# theme's own), Pause to switch VPNs, and 后台保活.
DEFAULTS = {"jit_scripts": {}, "theme": "mist", "keepalive": True,
            "pause_for_vpn": False, "main_color": "", "secondary_color": "",
            "auto_hotspot": False, "hotspot_delay": 5}

_settings_lock = threading.Lock()


def _merge(into, patch):
    """Known keys of `patch` with the same type replace the saved ones."""
    if isinstance(patch, dict):
        for k, v in patch.items():
            if k in into and type(into[k]) is type(v):
                into[k] = v


def settings():
    s = json.loads(json.dumps(DEFAULTS))
    try:
        with open(path("settings.json"), "rb") as f:
            _merge(s, json.load(f))
    except (OSError, ValueError):
        pass
    s["jit_scripts"] = {k: v for k, v in s["jit_scripts"].items() if isinstance(k, str) and isinstance(v, str)}
    if s["theme"] not in ("warm", "mist", "cocoa"):
        s["theme"] = "mist"
    for k in ("main_color", "secondary_color"):
        s[k] = s[k].upper() if re.fullmatch("[0-9A-Fa-f]{6}", s[k]) else ""
    return s


def save_settings(patch):
    with _settings_lock:
        s = settings()
        _merge(s, patch)
        write_private(path("settings.json"), json.dumps(s))
    return s

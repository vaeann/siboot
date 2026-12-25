"""What siboot asks of a-Shell itself, through its own commands (Python's
subprocess runs them in a-Shell; read in holzschu/a-shell, 2026-11-30):

* `internalbrowser URL`: a-Shell's own web view, where the page lives. It
  must: a-Shell keeps running only while it is in front, or while media
  it plays plays (the pairing's Picture in Picture), and Safari would leave
  it in the background with nothing playing.
* `openurl URL`: UIApplication.open, for another app's URL scheme
  (livecontainer://, shortcuts://). a-Shell's web view loads every address
  itself and opens no other app, so the page cannot.
* `pbcopy`: the clipboard (the web view's clipboard API does not work in
  a-Shell's browser; the pairing lab used pbcopy on the device).
* `isForeground`: 0 while this window's scene is in front. Run from one of
  Python's threads it finds no window session and answers 0 every time
  (ExtraCommands.swift: `guard … else { return 0 }`), so it is no proof.

After openurl, a-Shell leaving the front is how siboot knows the app
opened: the page says when it went hidden (a beacon on visibilitychange),
and a gap in time says iOS stopped a-Shell meanwhile (BariStore 1.2.4-alpha.1
and alpha.3: LiveContainer opened, siboot said it did not)."""

import os
import subprocess
import time


def is_ashell():
    """a-Shell names itself in TERM_PROGRAM (Util/CommandEnvironment.swift),
    a-Shell mini too."""
    return os.environ.get("TERM_PROGRAM") == "a-Shell"


def app_name():
    """The app as the iPhone names it (Files, Settings, Shortcuts): a-Shell
    or a-Shell mini (APPNAME, its bundle name: a-Shell or a-Shell-mini; read
    in holzschu/a-shell by BariStore 1.3.0). Both build the same Swift and
    ship Python with `cryptography`, all siboot needs."""
    return "a-Shell mini" if os.environ.get("APPNAME") == "a-Shell-mini" else "a-Shell"


def ios_version():
    """This iPhone's iOS as (major, minor), from the Darwin kernel a-Shell
    runs on (`os.uname`): Darwin 23 is iOS 17, 24 is 18, 25 is 26 (Apple
    skipped 19 to 25), and from 27 on it has the system's own number (macOS
    27.3 runs Darwin 27.3.0; siboot 2.4.0 read that as 28.3). Its minor is
    iOS's (Darwin 25.4.0 is iOS 26.4). `$SIBOOT_IOS` ("26.3") stands in for
    it in tests. None when it can't be told."""
    text = os.environ.get("SIBOOT_IOS")
    try:
        if text:
            parts = [int(p) for p in text.split(".")[:2]]
            return parts[0], parts[1] if len(parts) > 1 else 0
        u = os.uname()
        if u.sysname != "Darwin":
            return None
        parts = [int(p) for p in u.release.split(".")[:2]]
    except (ValueError, OSError, AttributeError):
        return None
    major, minor = parts[0], parts[1] if len(parts) > 1 else 0
    return (major - 6 if major <= 24 else major + 1 if major <= 26 else major), minor


def ios_text():
    """This iPhone's iOS for the page and messages ("26.3"), or ""."""
    v = ios_version()
    return "%d.%d" % v if v else ""


def about_device():
    """This iPhone's model and iOS for the log's first line ("iPhone17,3, iOS
    27.3"): most problems turn on one of the two, and it's there before
    anything connects (SideInstaller's problem reports)."""
    try:
        model = os.uname().machine
    except (OSError, AttributeError):
        model = ""
    return ", ".join(t for t in (model, "iOS %s" % ios_text() if ios_text() else "") if t) or "an unknown device"


def _run(args, timeout=10, data=None):
    """The command's exit status, or None outside a-Shell (tests, a
    computer). a-Shell's commands are no files on a PATH: they are run
    through subprocess by name, as `ifconfig` was on the device."""
    if not is_ashell():
        return None
    try:
        return subprocess.run(args, input=data, capture_output=True, timeout=timeout).returncode
    except (OSError, subprocess.SubprocessError):
        return None


def copy(text):
    """Puts `text` on the clipboard; whether it could."""
    return _run(["pbcopy"], data=text.encode()) == 0


def show_page(url):
    """Opens the page in a-Shell's own web view; whether it could."""
    return _run(["internalbrowser", url]) == 0


def open_url(url, hidden_at=lambda: 0.0):
    """Hands `url` to iOS; whether the app it names opened: within four
    seconds the page went hidden (`hidden_at()`: when it last did, wall
    time), isForeground said a-Shell is not in front, or a-Shell was stopped
    meanwhile."""
    sent = time.time()
    if _run(["openurl", url]) is None:
        return False
    last = time.monotonic()
    for _ in range(16):
        time.sleep(0.25)
        if hidden_at() >= sent:
            return True
        now = time.monotonic()
        if now - last > 1.5 or _run(["isForeground"]) == 1 or time.monotonic() - now > 1.5:
            return True
        last = time.monotonic()
    return hidden_at() >= sent

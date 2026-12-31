"""Open siboot V when a-Shell opens (Ann): a line in ~/Documents/.profile,
which a-Shell runs in every new window. The line is `sibootv --opening`:
main.py starts siboot only in the first window of an a-Shell run, and not
in a window a Shortcut or link opened. The switch's state is the line
itself, so a .profile edited by hand is never fought."""

import os

from . import state

LINE = "sibootv --opening"


def profile_path():
    return os.path.join(os.path.dirname(state.home()), ".profile")


class Unreadable(Exception):
    """.profile is there but can't be read as UTF-8 text: it is the
    user's file, so nothing is written over it."""


def _lines():
    try:
        with open(profile_path(), encoding="utf-8") as f:
            return f.read().splitlines()
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as e:
        raise Unreadable(str(e)) from e


def status():
    """True/False, or None when .profile can't be read: then whether
    the line is in it is unknown -- it may well be starting siboot V
    already -- and the switch shows that instead of a false off."""
    try:
        return any(line.strip() == LINE for line in _lines())
    except Unreadable:
        return None


def set_enabled(on):
    """Adds or removes our line, leaving the rest of .profile as it was.
    Whether it could. Unreadable when .profile can't be read: the file
    is left exactly as it was, never rewritten from an empty guess."""
    lines = [line for line in _lines() if line.strip() != LINE]
    if on:
        lines.append(LINE)
    # Beside it first, then in its place: a write that fails half way
    # (a full iPhone) leaves the user's .profile whole, not truncated.
    path = profile_path()
    tmp = path + ".siboot-tmp"
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            if lines:
                f.write("\n".join(lines) + "\n")
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp, os.stat(path).st_mode & 0o777)
        except OSError:
            pass                    # no .profile yet: the default mode
        os.replace(tmp, path)
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return False
    return True


def claim():
    """True once per a-Shell run: the first window to ask. The run is told
    by its process number, kept in .siboot/opening; a new a-Shell run has
    a new number and claims again, later windows of the same run don't."""
    pid = str(os.getpid())
    if state.read_text("opening").strip() == pid:
        return False
    try:
        state.write_private(state.path("opening"), pid)
    except OSError:
        return True
    return True

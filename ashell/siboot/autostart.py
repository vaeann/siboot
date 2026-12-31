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


def _lines():
    try:
        with open(profile_path(), encoding="utf-8") as f:
            return f.read().splitlines()
    except (OSError, UnicodeDecodeError):
        return []


def enabled():
    return any(line.strip() == LINE for line in _lines())


def set_enabled(on):
    """Adds or removes our line, leaving the rest of .profile as it was.
    Whether it could."""
    lines = [line for line in _lines() if line.strip() != LINE]
    if on:
        lines.append(LINE)
    try:
        os.makedirs(os.path.dirname(profile_path()) or ".", exist_ok=True)
        with open(profile_path(), "w", encoding="utf-8") as f:
            if lines:
                f.write("\n".join(lines) + "\n")
    except OSError:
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

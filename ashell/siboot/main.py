"""The `sibootv` command in a-Shell.

    siboot             open siboot V
    siboot refresh     refresh the apps siboot installed
    siboot refresh ID  refresh one (its bundle ID)
    siboot openjit APP open APP with JIT
    siboot openjit lc APP
                       open an app inside LiveContainer with JIT
    siboot apps, install, location, places, route, pairing, devmode, loopback
                       what SideInstaller's Shortcuts actions do (commands.py)
    siboot update      update siboot V
    siboot log         print the log
    siboot --version

sibootv runs in the a-Shell window it was started in and shows its page there,
full screen in a view of its own (bridge.py), or in that window's browser
where that can't be (`internalbrowser`): a-Shell keeps running only while
it's in front, or while a Picture in Picture it plays is shown (pairing), and
Safari would leave it in the background with nothing playing. Typed in that
window while it runs: `quit` quits, `log` prints the log, and every other
command is done there; an empty line does nothing. `siboot` typed in another window finds
the running one and shows its page there, and `siboot refresh`
(a Shortcut's Execute Long Command, README) has it refresh, or refreshes
without the page when none runs, answering in one line as BariStore's
`baristore refresh` does; `siboot openjit` (siboot X's) opens an app with JIT
the same way, and without the page serves it until it lets go. What a
Shortcut's command needs besides is in `Shortcut`. As BariStore does, siboot
makes its page's listener again when iOS took it (web.py), and starts again
into a new build after an update, at the same address (the page reloads by
itself)."""

import contextlib
import os
import queue
import shlex
import socket
import sys
import threading
import time

from . import BETA_PUSH, BRANCH, VERSION, ashell, autostart, held, language, state
from . import log as log_mod
from .log import line as log

UPDATED = 75        # main()'s answer when siboot is to start again into a new build
RESTART = 76        # ...or again as it is (the quit popup's Restart)

USAGE = """sibootv         open siboot V
sibootv apps     your apps' days
sibootv refresh  refresh your apps
sibootv refresh BUNDLE-ID
                refresh one app
sibootv install APP [nightly]
                sidestore,
                livecontainer,
                livecontainer-only
                madeira,
                altstore or
                sideinstaller
sibootv install FILE or LINK
                install an .ipa
sibootv openjit APP [script]
                open APP with JIT
                (its bundle id)
sibootv openjit lc APP [script]
                open APP with JIT
                in LiveContainer
                (its identifier)
sibootv location PLACE
                set the location:
                a saved place, an
                address or 45, 9
sibootv location where it's set
sibootv location reset
sibootv places   your saved places
sibootv places add NAME PLACE
sibootv places remove NAME
sibootv route FILE [SPEED]
                go along a GPX
                file: walk, cycle,
                drive or recorded
sibootv route from PLACE to PLACE
                [walk, cycle or
                drive]
sibootv route to PLACE
sibootv route stop
sibootv pairing save [FOLDER]
sibootv pairing import FILE
sibootv pairing apps
                write it into apps
sibootv devmode  show Developer
                Mode in Settings
sibootv loopback is it on
sibootv update   update siboot V
sibootv log      print the log
sibootv --version"""

BOLD, DIM, GREEN, RED, CYAN, PINK = "1", "2", "32", "31", "36", "38;5;211"
# Terminal lines are 34 columns at most: the smallest iPhone upright.
COLUMNS = 34

# The language the terminal answers in (state.spoken_language): say() looks
# its line up in that language's table (language.py), as the page does. The
# banner and the window's own lines too (Ann, 2026-12-30: they stayed English
# while commands were translated). Only the log stays as it is (as_is).
spoken = None


def say(text="", as_is=False):
    """A line for the terminal; never fails (a closed window). `as_is`: already
    in the command's language (usage), not to be looked up again."""
    if spoken and text and not as_is and "\x1b[" not in text:
        text = language.translate(text, spoken)
    try:
        print(text, flush=True)
    except (OSError, ValueError):
        pass


def words(text):
    """`text` in the terminal's language, for a line say() can't look up
    whole because part of it is styled already."""
    return language.translate(text, spoken) if spoken else text


def style(code, text):
    return "\x1b[%sm%s\x1b[0m" % (code, words(text))


def usage():
    """USAGE in the language a command answers in: the command lines as typed,
    what each does under it. English keeps USAGE's own two columns."""
    if not spoken or spoken == "en":
        return USAGE
    lines = []
    for command, what in (
            ("sibootv", "open siboot V"),
            ("sibootv apps", "show your apps and their days left"),
            ("sibootv refresh", "refresh your apps"),
            ("sibootv refresh BUNDLE-ID", "refresh one app"),
            ("sibootv install APP [nightly]",
             "install SideStore, LiveContainer, LiveContainer only, Madeira, AltStore or SideInstaller"),
            ("sibootv install FILE or LINK", "install an .ipa file or link"),
            ("sibootv openjit APP [script]", "open an app with JIT (its bundle ID)"),
            ("sibootv openjit lc APP [script]", "open an app inside LiveContainer with JIT (its identifier)"),
            ("sibootv location PLACE", "set the location: a saved place, an address, or coordinates like 45, 9"),
            ("sibootv location", "show where the location is set"),
            ("sibootv location reset", "use this iPhone's own location again"),
            ("sibootv places", "list your saved places"),
            ("sibootv places add NAME PLACE", "save a place"),
            ("sibootv places remove NAME", "remove a saved place"),
            ("sibootv route FILE [SPEED]", "play a route from a GPX file: walk, cycle, drive or recorded"),
            ("sibootv route from PLACE to PLACE", "play a route from one place to another: walk, cycle or drive"),
            ("sibootv route to PLACE", "play a route to a place"),
            ("sibootv route stop", "stop the route"),
            ("sibootv pairing save [FOLDER]", "save the pairing file"),
            ("sibootv pairing import FILE", "import a pairing file"),
            ("sibootv pairing apps", "write the pairing file into your apps"),
            ("sibootv devmode", "show Developer Mode in Settings"),
            ("sibootv loopback", "say whether Loopback is on"),
            ("sibootv update", "update siboot V"),
            ("sibootv log", "print the log"),
            ("sibootv --version", "")):
        lines.append(command)
        if what:
            lines.append("  " + language.translate(what, spoken))
    return "\n".join(lines)


def _width(text):
    return sum(2 if ord(c) > 0x2E7F else 1 for c in text)


def wrapped(text, width=COLUMNS):
    """`text` in lines of `width` terminal columns: a Chinese character is
    two, and a line may break between two of them (no spaces to break at)."""
    out, line = [], ""
    for word in text.split(" "):
        while _width(word) > width:
            cut = 0
            while cut < len(word) and _width(word[:cut + 1]) <= width:
                cut += 1
            if line:
                out.append(line)
                line = ""
            out.append(word[:cut])
            word = word[cut:]
        if line and _width(line) + 1 + _width(word) > width:
            out.append(line)
            line = word
        else:
            line = line + " " + word if line else word
    if line or not out:
        out.append(line)
    return out


def lines(text, how=None):
    if spoken:
        text = language.translate(text, spoken)
    for line in wrapped(text):
        say(style(how, line) if how else line, as_is=True)


# What to set once, before the first start: lines of 34 columns at most. The
# README says the same in more words. An iPhone on iOS 27 pairs with itself
# and is reached through Loopback; below it a computer makes the pairing file,
# and siboot asks for a network once it knows which one that takes.
def checklist(app=None):
    from .pairing import flow
    app = app or ashell.app_name()
    connection = ["2. Loopback: On, on Wi-Fi",
                  "   (in WireGuard:",
                  "   siboot V shows how)"] if flow.can_self_pair() else \
                 ["2. Wi-Fi, and a pairing file",
                  "   made on a computer",
                  "   (siboot V says which)"]
    keep_text = ("Keep %s open while siboot V works. While you pair, a Picture in Picture keeps "
                 "it running and shows the code." % app)
    if spoken:
        keep_text = language.translate(keep_text, spoken)
    keep = wrapped(keep_text, COLUMNS - 3)
    return ["Before you start:",
            "",
            "1. Developer Mode: On",
            "   Settings › Privacy & Security",
            "   (not there? it shows once",
            "   siboot V starts pairing)"] + connection + [
            "3. Local Network: Allow",
            "   (when %s asks)" % app] + ["4. " + keep[0]] + ["   " + l for l in keep[1:]]


def read_line():
    """A line typed in the window, None at the input's end."""
    try:
        line = sys.stdin.readline()
    except (OSError, ValueError, KeyboardInterrupt):
        return None
    return line if line else None


def first_start():
    """The checklist, the first time siboot starts, until Return."""
    seen = state.path("welcomed")
    if os.path.exists(seen):
        return
    for i, line in enumerate(checklist()):
        say(style(BOLD + ";" + CYAN, line) if i == 0 else line)
    say()
    say(style(BOLD, "Press Return to open siboot V."))
    read_line()
    try:
        state.write_private(seen, b"")
    except OSError:
        pass
    say()


def local_network_first():
    """Before the page opens, while a-Shell is in front: iOS lets it use the
    local network only once the user allowed it, and asks that at the first
    try. Pairing announces siboot there, and a pairing file that needs no VPN
    connects to this iPhone's own address on it, which iOS blocks without a
    word. So one mDNS question to that address makes iOS ask now; refused,
    the window says where to allow it and waits for Return (BariStore's
    way). Not for a pairing that goes through the loopback: it's done, and
    needs nothing else there."""
    from .pairing import flow, netinfo
    record = flow.load_record()
    if record is not None and not flow.opens_directly(record):
        return
    if flow.ask_local_network() is not False:
        return
    say(style(BOLD + ";" + CYAN, "Local Network"))
    lines("%s needs it: tap Allow, or turn it on in Settings › Privacy & Security › Local Network."
          % ("Pairing" if record is None else "Connecting to this iPhone"))  # %# in the tables
    say()
    say(style(BOLD, "Then press Return."))
    read_line()
    if flow.ask_local_network() is not False:
        log("network: Local Network allowed")
    else:
        say(style(RED, "! Still off: %s can't work." % ("pairing" if record is None else "connecting")))
    say()


class Running:
    """Where siboot answers: "<port> <key>" in ~/Documents/.siboot/running,
    kept from one run to the next (while the port is free), so a page left
    open, or restored by a-Shell after iOS ended it, finds the next run.
    While one runs, its process's number comes third (`task_taker`)."""

    def __init__(self, port, key, pid=None):
        self.port, self.key, self.pid = port, key, pid
        self.front = False      # its page is shown (`task_taker`)
        self.show = lambda: show_page(self.url())       # brings its page in front

    @classmethod
    def load(cls):
        parts = state.read_text("running").split()
        try:
            if len(parts) in (2, 3) and len(parts[1]) == 32:
                return cls(int(parts[0]), parts[1], int(parts[2]) if len(parts) == 3 else None)
        except ValueError:
            pass
        return None

    def save(self, pid=None):
        self.pid = pid
        try:
            state.write_private(state.path("running"), "%d %s%s" % (self.port, self.key, " %d" % pid if pid else ""))
        except OSError:
            pass

    def url(self):
        return "http://127.0.0.1:%d/%s/" % (self.port, self.key)

    def answers(self):
        """Whether a siboot answers here (one running in another window)."""
        return (self.ask("api/ping") or {}).get("siboot") is True

    def ask(self, path, body=None, timeout=4):
        """The running siboot's JSON answer (a POST of `body`, else a GET),
        or None."""
        from . import http
        try:
            c = http.Client(timeout=timeout, fresh=True)
            r = c.post(self.url() + path, json=body) if body is not None else c.get(self.url() + path)
            return r.json() if r.ok else None
        except Exception:
            return None


def free_port(saved):
    """A port nothing on the iPhone listens on: the last one while it's free,
    so a page left open finds siboot again."""
    def taken(p):
        # Bound as the page's server binds (SO_REUSEADDR): the last run's
        # closed connections on that port don't make it taken.
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", p))
            return False
        except OSError:
            return True
        finally:
            s.close()

    if saved and not taken(saved):
        return saved
    while True:
        p = 49200 + int.from_bytes(os.urandom(2), "big") % 12000
        if p != 62078 and not taken(p):
            return p


def show_page(url):
    if not ashell.show_page(url):
        say("Open this address in a browser:")
        say(url)


def leave_group_folder():
    """A command a Shortcut runs starts in a-Shell's shared App Group folder:
    the window then stays there after siboot. Documents instead, where the
    terminal starts. Whether a Shortcut ran it."""
    try:
        if "/Shared/AppGroup/" in os.getcwd():
            os.chdir(os.path.dirname(state.home()))
            return True
    except OSError:
        pass
    return False


class Shortcut:
    """The Shortcuts action that runs this command, if one does, and what a
    task followed for it needs. a-Shell has two (read in its source, 1.17):

    * Execute Long Command (iOS 27) lets a command run for as long as it
      takes, but iOS may end one that reports no progress. `report` says
      what the task does, and a count that only grows, half of it at 30 s: a
      task can't say how much of it is left (BariStore 1.4.2's).
    * Execute Command, set not to open the app, has 10 s, a-Shell's start
      and Python's among them. After that Shortcuts says "The operation took
      too long to complete" and drops the answer, so `over` says when to
      give it. Set to open the app, it runs the command in a window, as if
      it was typed, and needs neither."""

    TOTAL = 100000
    LIMIT = 6.0         # s of Execute Command's 10: a-Shell and Python have started, and siboot still has to end

    def __init__(self, asked=False, context=""):
        self.started = time.monotonic()
        self.asked = asked
        self.brief = context == ashell.EXTENSION
        # No window of a-Shell's: no page to show a question on.
        self.away = self.brief or context.startswith(ashell.LONG_COMMAND) or (asked and not context)
        self.done, self.at = 0, None
        self.reports = self.away and not self.brief

    def over(self):
        return self.brief and time.monotonic() - self.started >= self.LIMIT

    def report(self, task=None):
        """From the command's own thread, at most once a second."""
        now = time.monotonic()
        if not self.reports or (self.at is not None and now - self.at < 1):
            return
        t = now - self.started
        self.done = min(max(self.done + 1, int(self.TOTAL * t / (t + 30))), self.TOTAL - 1)
        self.at = now
        task = task or {}
        said = one_line(task.get("status") or task.get("title") or "")
        self.reports = ashell.progress(self.done, self.TOTAL,
                                       language.translate(said, spoken) if spoken else said)


# What runs this command (main): nobody but the user, unless main says so.
shortcut = Shortcut()
handed = {}             # what goes from one build to the next (launcher.py)


def main(argv, restarted=False, kept=None):
    """The command's exit status, or UPDATED. Shortcuts drops the answer of a
    command that failed ("Command exited with status 1."), so one it runs
    without a window always ends well: its answer says what went wrong. A
    build that starts after an update opens siboot, whatever command had."""
    global shortcut, handed
    from . import commands
    os.makedirs(state.home(), exist_ok=True)
    handed = {} if kept is None else kept
    try:
        folder = os.getcwd()
    except OSError:
        folder = os.path.dirname(state.home())
    asked = leave_group_folder()
    argv = [] if restarted else argv
    if argv == ["--opening"]:
        # .profile's line (autostart.py): start only in the first window
        # of an a-Shell run, never in one a Shortcut or link opened, and
        # never over a siboot that's already running.
        context = ashell.context()
        if asked or context == ashell.EXTENSION or context.startswith(ashell.LONG_COMMAND):
            return 0
        if not autostart.claim():
            return 0
        running = Running.load()
        if running and running.answers():
            return 0
        argv = []
    if argv and (argv[0] in ("refresh", "openjit") or argv[0] in commands.KNOWN):
        shortcut = Shortcut(asked, ashell.context())
        try:
            code = run(argv, restarted, folder)
            return 0 if shortcut.away else code
        finally:
            shortcut = Shortcut()
    return run(argv, restarted, folder)


def run(argv, restarted, folder):
    global spoken
    from . import commands
    command = argv[0] if argv else None
    # A command answers in the page's language; printing the log doesn't go
    # through say()'s lookup.
    spoken = state.spoken_language() if command not in (None, "--version", "-V", "log") else None
    if command in ("--version", "-V"):
        say("siboot V %s" % VERSION)
        return 0
    lc = argv[1:2] == ["lc"]
    known = {None: 1, "update": 1, "log": 1, "refresh": 2, "openjit": 4 if lc else 3}
    if command in commands.KNOWN:
        shortcut.report()
        return commands.run(argv, folder, task_taker(Running.load()))
    if command in ("-h", "--help", "help") or command not in known or len(argv) > known[command] or \
            (command == "openjit" and len(argv) < (3 if lc else 2)):
        say(usage(), as_is=True)
        return 0 if command in ("-h", "--help", "help") else 2
    if command == "log":
        text = log_mod.read().rstrip()
        say(text or language.translate("siboot V hasn't run yet.", state.spoken_language()))
        return 0
    running = Running.load()
    if command in ("refresh", "openjit"):
        shortcut.report()
        there = task_taker(running)
        if command == "refresh":
            only = argv[1] if len(argv) > 1 else None
            return refresh_there(there, only) if there else refresh_here(only)
        if lc:
            return open_jit_lc(argv[2], argv[3] if len(argv) > 3 else None, there)
        return open_jit(argv[1], argv[2] if len(argv) > 2 else None, there)
    there = running if running and running.answers() else None
    if command == "update":
        if there:
            say(style(BOLD, "siboot V is running: update it"))
            say(style(BOLD, "from About › Check for updates."))
            show_page(there.url())
            return 0
        return update()
    if there and not restarted:
        say(style(BOLD, "siboot V is running already."))
        show_page(there.url())
        return 0
    return serve(running, restarted, handed)


def update():
    from . import update as updater
    said = []

    def progress(step):
        # The download reports every chunk with the same words; the terminal
        # says each step once, not once a chunk (Ann, 2026-12-30).
        if not said or said[-1] != step:
            said.append(step)
            say(step)

    try:
        version = updater.run(progress)
    except RuntimeError as e:
        say(style(RED, "! %s" % e))
        return 1
    if version is None:
        say("siboot V %s is the newest." % VERSION)
    else:
        say(style(GREEN, "✓") + " " + style(BOLD, "Updated to %s." % version))
        say("Type sibootv to open it.")
    return 0


FAILING = "Can't refresh"
# Execute Command's setting, as Shortcuts shows it (a-Shell's Intents.intentdefinition).
OPEN_THE_APP = "Open the app to execute the commands?"


def one_line(text):
    return " ".join(str(text).split())


def ended(task, asked=None, failing=FAILING, said=None):
    """A task's answer in one plain line (a Shortcut gets the command's
    output: BariStore 1.2.4-alpha.1); whether it went well. `said`: what to
    say instead when it did, nothing when that's empty."""
    error = one_line(task.get("error") or "")
    if asked:
        where = "then refresh from My apps" if failing == FAILING else "and try there"
        say("%s: %s needs an answer on siboot V's page. Type sibootv, %s." % (failing, asked, where))
    elif error:
        say("%s: %s" % (failing, error[:1].lower() + error[1:]))
    elif said is None:
        say(one_line(task.get("result") or "Done."))
    elif said:
        say(said)
    return not error and not asked


def task_taker(running):
    """The siboot that runs already and does this command's task, or None:
    the command does it itself. It has to go on running meanwhile: its page
    is in front, or it runs in this very process (a-Shell runs a Shortcut's
    command itself, so as long as that runs, siboot does), or silent audio
    keeps it running (awake.py: a location that's set, a JIT session). Behind
    another app iOS stops it within seconds otherwise, and the task with it
    (BariStore 1.4.1).

    A stopped siboot leaves a connection waiting: it gets 1.5 s to answer.
    One in this process gets a few tries, since iOS may have taken its
    listener while a-Shell was stopped, and it's making a new one
    (web.Web.watch)."""
    if running is None:
        return None
    here = running.pid is not None and running.pid == os.getpid()
    for attempt in range(6 if here else 1):
        if attempt:
            time.sleep(0.5)
        answer = running.ask("api/ping", timeout=1.5)
        if answer or shortcut.over():
            break
        shortcut.report()
    if not answer or answer.get("siboot") is not True:
        return None
    running.front = answer.get("front") is True
    # An older siboot says neither: it takes the task, as it did.
    if "pid" in answer and not running.front and answer["pid"] != os.getpid() and answer.get("awake") is not True:
        log("siboot V runs already, but not in front: the task runs here")
        return None
    return running


def the_task(s):
    return s.get("task")


def the_install(s):
    """An install, as `follow` reads a task."""
    r = s.get("run") or {}
    if not (r.get("running") or r.get("error") or r.get("done")):
        return None
    return {"title": "Installing", "running": r.get("running"), "status": r.get("status"), "error": r.get("error"),
            "result": "%s." % (r.get("done") or {}).get("title", "Installed")}


def follow(snapshot, on_question, failing=FAILING, said=None, what=the_task):
    """A task (a refresh, a JIT launch) followed to its end: its answer said;
    0 when it went well, None when Shortcuts won't wait for it any longer
    (`Shortcut.over`). `snapshot()`: siboot's state, None when it didn't
    answer. `on_question(question)`: what to do with a question it asks;
    the title to report it by when it was answered with Cancel. `said`: what
    to say once it went well, or a function of siboot's state that does, else
    the task's own answer. `what(state)`: what's followed."""
    lost, seen, asked = 0, None, None
    while True:
        time.sleep(0.5)
        s = snapshot()
        if shortcut.over() and (s is None or (what(s) or {}).get("running")):
            return None
        if s is None:
            lost += 1
            if lost == 20:
                say("%s: siboot V stopped answering." % failing)
                return 1
            shortcut.report()
            continue
        lost = 0
        q = s.get("question")
        if q and q.get("id") != seen:
            seen = q.get("id")
            asked = on_question(q) or asked
        task = what(s)
        if task is None:
            say("It ended: its answer is on siboot V's page.")
            return 0
        if not task.get("running"):
            return 0 if ended(task, asked, failing, said(s) if callable(said) else said) else 1
        shortcut.report(task)


def too_short(said, failing):
    """`said`, and why: Shortcuts' Execute Command waits 10 s. What to use
    instead: Execute Long Command for a refresh (iOS 27); for JIT, and
    before iOS 27, a-Shell in front."""
    if failing == FAILING and (ashell.ios_version() or (27, 0)) >= (27, 0):
        instead = "use %s's Execute Long Command" % ashell.app_name()
    else:
        instead = "set %s to yes" % OPEN_THE_APP
    return "%s: Shortcuts' Execute Command stops after 10 seconds. In the shortcut, %s." % (said, instead)


def run_there(running, request, failing, said=None, what=the_task):
    """A task of the siboot that runs already (`task_taker`): started there,
    its page showing it too. A question it asks is answered on its page,
    shown here; with no window to show it in and the page not in front, it's
    answered with Cancel, as without the page (`run_here`). `said`, `what`:
    `follow`'s."""
    alone = shortcut.away and not running.front
    reply = running.ask("api/action", dict(request, alone=True) if alone else request, timeout=8)
    if not reply or reply.get("ok") is not True:
        why = one_line((reply or {}).get("message") or "siboot V didn't answer.")
        say("%s: %s" % (failing, why if why.startswith("siboot") else why[:1].lower() + why[1:]))
        return 1
    if "message" in reply:          # done at once: there's no task to follow
        say(said if isinstance(said, str) else one_line(reply["message"] or "Done."))
        return 0

    def question(q):
        if alone:
            running.ask("api/action", {"action": "answer", "id": q.get("id"), "value": None})
            return q.get("title") or "A question"
        if not shortcut.away:
            running.show()

    code = follow(lambda: running.ask("api/state?command", timeout=8), question, failing, said, what)
    if code is None:
        say(too_short("Not done yet, and siboot V goes on while %s is open" % ashell.app_name(), failing))
        return 1
    return code


def refresh_there(running, only):
    """`siboot refresh` while siboot runs (in another window): that one
    refreshes."""
    request = {"action": "refresh", "bundle_id": only} if only else {"action": "refresh"}
    return run_there(running, request, FAILING)


def loopback(on):
    """siboot's WireGuard server (device/wireguard.py) while siboot runs: on
    with siboot, off as it quits or updates, so the next build can take the
    port. Not with a stand-in iPhone (SIBOOT_DEVICE: tests)."""
    from .device import session, wireguard
    if not on:
        wireguard.stop()
    elif not session.override_endpoint():
        wireguard.start()


def run_here(tool, title, job, failing, wait=lambda app: None, said=None):
    """A task with no siboot running: done in this window, without the page.
    A question it asks (a sign-in, a team, a download) needs the page: it's
    answered with Cancel, and said. Mobile Data Mode isn't offered
    (`headless`): on mobile data alone, it says so. `wait(app)`: what to wait
    for once it ended, before the tunnel closes (an app JIT serves, a
    location that's set). `said`: `follow`'s."""
    from . import app as app_mod
    held.start()
    loopback(True)
    app = app_mod.App()
    app.headless = True
    try:
        app.spawn_task(tool, title, job, alone=shortcut.asked)

        def cancel(q):
            app.answer(q.get("id"), None)
            return q.get("title") or "A question"

        code = follow(app.snapshot, cancel, failing, said)
        if code is None:
            app.cancel_task()
            say(too_short(failing, failing))
            return 1
        wait(app)
        return code
    finally:
        app.location.shut()
        if shortcut.brief:
            # Shortcuts waits for the command's end too: what's left ends by itself, WireGuard's port let go
            # first (a-Shell keeps running, and the next siboot needs it).
            t = threading.Thread(target=lambda: (loopback(False), held.stop(), app.drop_session()), daemon=True)
            t.start()
            t.join(0.7)
        else:
            app.drop_session()
            loopback(False)
            held.stop()


def refresh_here(only):
    """`siboot refresh` with no siboot running: refreshed in this window."""
    log("siboot V %s refreshing %s, without the page, on %s" % (VERSION, only or "every app", ashell.about_device()))
    return run_here("apps", "Refreshing", lambda x: x.refresh(only), FAILING)


@contextlib.contextmanager
def answering(app):
    """siboot's address answering for `app`, with no page opened, for as long
    as a command holds something (commands._hold): the next command finds it
    there. What Quit siboot V on its page sets."""
    from . import web
    saved = Running.load()
    running = Running(free_port(saved.port if saved else None), saved.key if saved else os.urandom(16).hex())
    over = threading.Event()
    server = web.Web(app, running.port, running.key, over.set)
    try:
        server.start()
    except OSError as e:
        log("siboot V can't answer on port %d: %s" % (running.port, e))
        yield over
        return
    running.save(os.getpid())
    threading.Thread(target=server.watch, daemon=True, name="watch").start()
    try:
        yield over
    finally:
        server.stop()
        running.save()


def _serving_ends(app):
    """Waits for the apps JIT serves (an emulator's JIT requests) to let go or
    quit: `siboot openjit` without the page ends with them. Shortcuts'
    Execute Command won't wait for that, and it's said."""
    from .device import jit
    for t in jit.serving():
        if shortcut.brief:
            say("It needs siboot V for as long as it runs: in the shortcut, set %s to yes." % OPEN_THE_APP)
            return
        while t.is_alive():
            shortcut.report({"title": "JIT is on until the app quits"})
            t.join(10)


def open_jit(name, script, there):
    """`siboot openjit APP [script]` (siboot X's): a Shortcut on the Home
    Screen opens an app with JIT, through the running siboot or here. Here,
    an app that is served is served until it lets go or quits, before the
    command ends. `script`: one of jit.SCRIPTS, else the app's saved or
    Auto one."""
    from . import app as app_mod
    from .device import jit
    if script is not None and script not in jit.SCRIPTS:
        say(usage(), as_is=True)
        return 2
    bundle_id, shown = app_mod.jit_target(name)
    failing = "Can't open %s with JIT" % shown
    if there:
        return run_there(there, {"action": "jit", "bundle_id": bundle_id, "name": shown, "script": script or ""},
                         failing)
    log("siboot V %s opening %s with JIT, without the page, on %s" % (VERSION, bundle_id, ashell.about_device()))
    return run_here("jit", "JIT for %s" % shown, lambda x: x.enable_jit(bundle_id, shown, script), failing,
                    _serving_ends)


def open_jit_lc(bundle_id, script, there):
    """`siboot openjit lc APP [script]` (siboot X's): an app inside
    LiveContainer, by its identifier (Tools › JIT › In LiveContainer), opened
    with JIT at once: no page, no LiveContainer screen."""
    from . import lcapps
    from .device import jit
    if script is not None and script not in jit.SCRIPTS:
        say(usage(), as_is=True)
        return 2
    bundle_id = bundle_id.strip()
    shown = lcapps.name_of(bundle_id)
    failing = "Can't open %s with JIT" % shown
    if there:
        return run_there(there, {"action": "jit", "lc": True, "bundle_id": bundle_id, "name": shown,
                                 "script": script or ""}, failing)
    log("siboot V %s opening %s in LiveContainer with JIT, without the page, on %s" % (VERSION, bundle_id,
                                                                                     ashell.about_device()))
    return run_here("jit", "JIT for %s" % shown, lambda x: x.enable_jit_lc(bundle_id, script), failing,
                    _serving_ends)


def typed(running, line):
    """A command typed in siboot's own window (`refresh`, `siboot refresh`…):
    done by this siboot, as one typed in another window is, and its answer
    said here at its end, in the page's language. False when it's no command."""
    global spoken
    from . import commands
    spoken = state.spoken_language()
    try:
        return _typed(running, line)
    finally:
        spoken = state.spoken_language()


def _typed(running, line):
    from . import commands
    try:
        words = shlex.split(line)
    except ValueError:
        words = line.split()
    if words[:1] == ["siboot"]:
        words = words[1:]
    if words == ["help"]:
        say(usage(), as_is=True)
    elif words[:1] == ["refresh"] and len(words) < 3:
        refresh_there(running, words[1] if len(words) > 1 else None)
    elif words[:2] == ["openjit", "lc"] and len(words) in (3, 4):
        open_jit_lc(words[2], words[3] if len(words) > 3 else None, running)
    elif words[:1] == ["openjit"] and len(words) in (2, 3):
        open_jit(words[1], words[2] if len(words) > 2 else None, running)
    elif words and words[0] in commands.KNOWN:
        commands.run(words, os.path.dirname(state.home()), running)
    else:
        return False
    return True


def done_here(running, line):
    if not typed(running, line):
        say(language.translate("siboot V runs here: quit closes it, log prints its log, refresh refreshes your apps. "
                               "help lists the rest.", state.spoken_language()))


def read_lines(read):
    """The window's lines into `read`, then None at the input's end."""
    while True:
        line = read_line()
        read.put(line)
        if line is None:
            return


def open_with(page, steps):
    """A command that takes a siboot that goes on running, when none does:
    opens it at `page` (web.html's routes), and has `steps(running)` ask it
    for the rest, as they'd ask one that ran already."""
    return serve(Running.load(), False, handed, page, steps)


def serve(saved, restarted, kept, page="", steps=None):
    """siboot: serves its page until it's quit (Settings › Quit siboot V, quit
    or Ctrl-C in its window), updated (then main() answers UPDATED) or
    restarted from its page (RESTART). What
    goes from one build to the next is in `kept` (launcher.py): the page's
    own view (bridge.py), closed however siboot ends but for an update, and
    the one reader of the window's lines (`serving`). `page`, `steps`:
    `open_with`'s."""
    global spoken
    spoken = state.spoken_language()       # the banner and window lines, in the page's language
    from . import app as app_mod
    from . import bridge as bridge_mod
    from . import sidebyside, web
    # From install.sh the title is already said there (its clean lines,
    # Ann 2027-01-01); saying it again would double it.
    from_install = os.environ.pop("SIBOOT_FROM_INSTALL", "") == "1"
    if not restarted and not from_install:
        say(style(BOLD, "siboot V") + " " + style(DIM, VERSION)
            + (" " + style(BOLD + ";" + PINK, "Beta build")
               + (style(BOLD + ";" + PINK, " %d" % BETA_PUSH) if BETA_PUSH else "")
               if BRANCH != "main" else ""))
        say(style(PINK, "━" * 24), as_is=True)
        first_start()
        local_network_first()
    port = free_port(saved.port if saved else None)
    running = Running(port, saved.key if saved else os.urandom(16).hex())
    held.start()
    loopback(True)
    app = app_mod.App()
    sidebyside.sweep()
    events = queue.Queue()
    app.on_updated = lambda: events.put("updated")
    app.on_restart = lambda: events.put("restart")
    bridge = bridge_mod.Bridge.make(kept.pop("own", None))
    try:
        server = web.Web(app, port, running.key, lambda: events.put("quit"), bridge)
        try:
            server.start()
        except OSError as e:
            loopback(False)
            say("siboot V can't serve its page on port %d: %s" % (port, e))
            return 1
        running.save(os.getpid())
        running.show = lambda: bridge.shown() or show_page(running.url())
        threading.Thread(target=server.watch, daemon=True, name="watch").start()
        log("siboot V %s %s on port %d, on %s" % (VERSION, "started again" if restarted else "starting", port,
                                                ashell.about_device()))
        open_page(bridge, running, restarted, moved=saved is None or port != saved.port, page=page)
        app.refresh_catalog()
        app.look_for_update()
        app.fetch_package_icons()
        if steps is not None:
            threading.Thread(target=begin, args=(steps, running), daemon=True, name="command").start()
        event = serving(running, events, kept)
        if event in ("updated", "restart"):
            own = bridge.hand_over()
            if own:
                kept["own"] = own
    finally:
        bridge.stop()
    server.stop()
    running.save()
    app.location.shut()
    app.drop_session()
    loopback(False)
    held.stop()
    if event == "updated":
        say(style(GREEN, "✓") + " " + words("siboot V updated; starting it."))
        return UPDATED
    if event == "restart":
        log("restarting")
        say(style(GREEN, "✓") + " " + words("siboot V restarting."))
        return RESTART
    log("quit")
    say("siboot V closed. Type sibootv to open it again.")
    return 0


def begin(steps, running):
    global spoken
    from . import commands
    spoken = state.spoken_language()
    try:
        steps(running)
    except commands.Refused as why:
        say(str(why))
    finally:
        spoken = state.spoken_language()


def open_page(bridge, running, restarted, moved, page=""):
    """The page, full screen, or in a-Shell's browser where that can't be.
    After an update it's there already, in the view the build before left or
    in the browser. The new build loads the address it was at (handed over
    with the view) at once: left to itself the page only notices the new
    boot on its next poll, and sits white meanwhile. A build before that
    used the browser: the page is full screen from now on."""
    url = running.url() + ("#" + page if page else "")
    if bridge.shown():
        if moved or restarted:
            here = getattr(bridge, "page_url", "")
            bridge.load(here if here.startswith(running.url()) and not page else url)
    elif not bridge.present(url, ashell.context()) and (moved or not restarted):
        show_page(url)
    if not restarted:
        say(style(GREEN, "▶") + " " + style(BOLD, "siboot V runs in this window."), as_is=True)
        say(style(DIM, "By FrizzleM · siboot V maintained by vaeann"), as_is=True)
        if not bridge.shown():
            lines("Type quit to close it, log for its log, refresh to refresh your apps, help for the rest.", DIM)


def serving(running, events, kept):
    """What ends siboot, once it does: "quit" or "updated". Meanwhile, what's
    typed in its window. The lines come from one reader kept across builds: a
    reader of the build before would take a Return meant for this one."""
    read = kept.get("lines")
    if read is None:
        read = kept["lines"] = queue.Queue()
        threading.Thread(target=read_lines, args=(read,), daemon=True, name="stdin").start()
    try:
        while True:
            try:
                return events.get(timeout=0.3)
            except queue.Empty:
                pass
            try:
                line = read.get_nowait()
            except queue.Empty:
                continue
            # "quit" quits, "log" prints the log, a command is done, other
            # words get a hint; an empty line and the input's end do nothing
            # (a Shortcut's Execute Command can send one: BariStore 1.2.4-alpha.1).
            if line is None or not line.strip():
                continue
            word = line.strip()
            if word in ("q", "quit", "exit"):
                return "quit"
            if word in ("log", "siboot log"):
                say(log_mod.read().rstrip(), as_is=True)
            else:
                threading.Thread(target=done_here, args=(running, word), daemon=True, name="typed").start()
    except KeyboardInterrupt:
        return "quit"

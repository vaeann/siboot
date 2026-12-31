"""Settings › Report a problem, SideInstaller's (ProblemReport.swift): what
the user wrote, where siboot stands (versions, iOS, model, how it connects,
the step that failed), the log and the crash logs picked. It's saved as a
file in the Files app, and opens as a GitHub issue that's filled in.

GitHub takes no file through a link, and its links have a limit: a browser
that isn't signed in is sent on to the sign-in page with the whole link in
it, which fails from about 6.6 KB. A log too long for that is copied, for the
user to paste below what the link fills in."""

import datetime
import os
import platform
import re
import time
import urllib.parse

from . import REPOSITORY, VERSION, ashell, catalog, owncert, state
from .apple import anisette
from .log import recent
from .pairing import netinfo
from .redact import mask_apple_id, redact

LONGEST_LINK = 6000             # as the sign-in page gets it
# GitHub stops at 65,536 characters; the rest is left for what the user adds.
LONGEST_BODY = 62000
KEPT = 5                        # saved report files


def details(app):
    """[(what, how it is)], in English, for the issue."""
    with app.lock:
        d, run, choice = dict(app.i["device"]), dict(app.i["run"]), app.i["choice"]
        mobile, account = app.i["mobile"]["on"], dict(app.i["account"])
    failed = next((s["title"] for s in run["steps"] if s["state"] == "failed"), "") if run["error"] else ""
    build = run["build"] or (choice or {}).get("build") or catalog.SIDEINSTALLER
    links, server = netinfo.links(), anisette.chosen()
    on = lambda v: "on" if v else "off"
    reach = {"direct": "with no VPN", "backup": "through the backup connection" if d.get("direct") else "through Loopback",
             "network": "no Wi-Fi or hotspot", "loopback": "Loopback is off", "failed": "couldn't connect"}
    try:
        model = os.uname().machine
    except (OSError, AttributeError):
        model = ""
    return [(k, v) for k, v in (
        ("siboot V", VERSION),
        ("Runs in", "%s, Python %s" % (ashell.app_name(), platform.python_version())),
        ("iOS", d.get("ios") or ashell.ios_text() or "unknown"),
        ("Device", model or d.get("model") or "unknown"),
        ("App", "imported IPA" if build == catalog.CUSTOM else catalog.name_of(build) if build else build),
        ("Stopped at", failed),
        ("Connection", reach.get(d.get("reach"), "not checked")),
        ("Loopback", "not checked" if d.get("vpn") is None else on(d["vpn"]) + (", " + d["via"] if d.get("via") else "")),
        ("Wi-Fi", on(links.wifi) if links.known else "unknown"),
        ("Mobile data", on(links.mobile) if links.known else "unknown"),
        ("Mobile Data Mode", on(mobile)),
        ("Device IP", state.settings()["device_ip"] or netinfo.VPN_PEER),
        ("Pairing file", "none" if not d.get("paired") else "imported" if d.get("imported") else "made on this iPhone"),
        ("Developer Mode", "unknown" if d.get("devmode") is None else on(d["devmode"])),
        ("Signs with", "an imported certificate" if owncert.chosen() else "a free Apple ID" if account["free"] else
         "a paid Apple ID" if account["free"] is False else "no Apple ID yet"),
        # A custom server can be someone's own.
        ("Anisette", "Auto rotate" if not server else urllib.parse.urlsplit(server).hostname
         if server in anisette.SERVERS else "custom server")) if v]


# --- crash logs -------------------------------------------------------------------

# The processes whose reports are read, and the app each belongs to: LiveProcess is LiveContainer's multitasking
# extension, MadeiraJITHelper Madeira's JIT extension. a-Shell's are siboot's own.
PROCESSES = {"SideInstaller": "SideInstaller", "SideStore": "SideStore", "LiveContainer": "LiveContainer",
             "LiveProcess": "LiveContainer", "Madeira": "Madeira", "MadeiraJITHelper": "Madeira", "AltStore": "AltStore"}
DAYS, PER_APP = 30, 3


def _parse(name):
    """`SideStore-2026-10-17-101010.ips`: (its app, when), or None."""
    m = re.match(r"(.+)-(\d{4}-\d{2}-\d{2}-\d{6})\.ips", name)
    app = m and ("a-Shell" if m[1].lower().startswith("a-shell") else PROCESSES.get(m[1]))
    if not app:
        return None
    try:
        return app, time.mktime(time.strptime(m[2], "%Y-%m-%d-%H%M%S"))
    except ValueError:
        return None


def pick(paths, now=None):
    """The paths of each app's newest reports, from what the crash folders
    list."""
    since, found, seen = (now or time.time()) - DAYS * 86400, {}, set()
    for path in paths:
        name = path.rsplit("/", 1)[-1]
        parsed = _parse(name)
        if parsed and parsed[1] >= since and name not in seen:
            seen.add(name)
            found.setdefault(parsed[0], []).append((parsed[1], path))
    newest = sorted((c for reports in found.values() for c in sorted(reports, reverse=True)[:PER_APP]), reverse=True)
    return [path for _, path in newest]


def crash(path, data):
    """A crash report as it's kept: without the device's stable keys and any
    address, still the JSON it was (it symbolicates)."""
    name = path.rsplit("/", 1)[-1]
    app, at = _parse(name)
    text = re.sub(r'"(crashReporterKey|deviceIdentifierForVendor)"\s*:\s*"[^"]*"', r'"\1":"‹redacted›"',
                  data.decode("utf-8", "replace"))
    text = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", lambda m: mask_apple_id(m[0]), text)
    return {"name": name, "app": app, "date": int(at), "text": text}


# --- the report -------------------------------------------------------------------

def _length(text):
    """As GitHub counts it: a browser sends a line break as two."""
    return len(text) + text.count("\n")


def _capped(text, limit):
    return text if len(text) <= limit else text[:max(0, limit)] + " …"


def _fenced(text):
    longest = max(map(len, re.findall("`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return "%stext\n%s\n%s\n" % (fence, text, fence)


def _folded(summary, content):
    for a, b in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;")):
        summary = summary.replace(a, b)
    return "<details><summary>%s</summary>\n\n%s\n</details>\n" % (summary, content)


class Report:
    def __init__(self, app, description="", crashes=()):
        with app.lock:
            run, task = app.i["run"], app.i["task"] or {}
            self.error = redact(run["error"] or task.get("error") or "")
        self.details = details(app)
        self.stopped_at = dict(self.details).get("Stopped at", "")
        self.lines = recent()
        self.written = redact(description.strip())
        self.crashes = list(crashes)
        self.created = datetime.datetime.now()

    @property
    def file_name(self):
        return "siboot-report-%s.txt" % self.created.strftime("%Y-%m-%d-%H%M%S")

    def text(self):
        """All of it, as the saved file has it."""
        out = "siboot V problem report\nCreated %s\n\n## What happened\n\n%s\n\n## Details\n\n" % (
            self.created.isoformat(timespec="seconds"), self.written)
        out += "".join("%s: %s\n" % d for d in self.details)
        if self.error:
            out += "Error: %s\n" % self.error
        out += "\n## Log (%d lines, redacted)\n\n%s\n" % (len(self.lines), "\n".join(self.lines))
        for c in self.crashes:
            out += "\n## %s crash log from this iPhone: %s\n\n%s\n" % (c["app"], c["name"], c["text"])
        return out

    def save(self):
        """The file in the Files app, the newest few kept: where Files shows
        it."""
        folder = os.path.join(state.exports(), "Reports")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, self.file_name), "w", encoding="utf-8") as f:
            f.write(self.text())
        for old in sorted((n for n in os.listdir(folder) if n.startswith("siboot-report-")), reverse=True)[KEPT:]:
            os.remove(os.path.join(folder, old))
        return "On My iPhone › %s › siboot › Reports" % ashell.app_name()

    # The issue. The log's end shortens first, then the description, the error and the title: Chinese text takes about
    # 15 characters of the sign-in link each, so all of them may have to go. The paste has whole whatever was cut.

    def issue(self):
        """(its link, what's to be pasted into it or None)."""
        if not self.crashes:
            link = self._link(self._title(), self._body(self.written, None))
            if _signed_in_length(link) <= LONGEST_LINK:
                return link, None
        tail, kept, error, title = min(15, len(self.lines)), len(self.written), None, 80
        while True:
            cut = kept < len(self.written)
            shown = self.written if not cut else self.written[:kept] + " … (all of it is pasted below)" if kept else \
                "(Too long for the link: it's pasted below.)"
            body = self._body(shown, tail, error)
            link = self._link(self._title(title), body)
            if _signed_in_length(link) <= LONGEST_LINK or title <= 30:
                lost = error is not None and len(self.error) > error
                return link, self._paste(cut, lost, LONGEST_BODY - _length(body))
            if tail:
                tail = max(0, tail - 5)
            elif kept:
                kept = kept // 2 if kept > 100 else 0
            elif self.error and error != 0:
                error = 150 if error is None or error > 150 else 0
            else:
                title = 30

    @staticmethod
    def _link(title, body):
        return "https://github.com/%s/issues/new?%s" % (REPOSITORY, urllib.parse.urlencode(
            {"title": title, "body": body, "labels": "bug"}, quote_via=urllib.parse.quote, safe=""))

    def _title(self, limit=80):
        """The first line written, after the step the install stopped at. A
        pasted log line says nothing as a title: the error's first sentence
        does then."""
        first = (self.written.splitlines() or [""])[0]
        if self.error and re.match(r"\s*\d{1,2}:\d{2}:\d{2}\.\d{3}", first):
            first = re.split(r"(?<=[.!?])\s|\n", self.error)[0].rstrip(".")
        first = first if len(first) <= limit else first[:limit - 1] + "…"
        return "Stopped at “%s”: %s" % (self.stopped_at, first) if self.stopped_at else first

    def _body(self, written, tail, error=None):
        """`tail`: how many of the log's last lines, the whole log being
        pasted; None for all of it, with nothing to paste."""
        out = "### What happened\n\n%s\n\n### Details\n\n" % written
        out += "".join("- **%s:** %s\n" % d for d in self.details)
        if self.error:
            said = self.error.replace("\n", " ")
            out += "- **Error:** %s\n" % ("(too long for the link: it's pasted below)" if error == 0 else
                                          said if error is None else _capped(said, error))
        out += "\n### Log\n\n"
        if tail is None:
            return out + _folded("%d lines, redacted" % len(self.lines), _fenced("\n".join(self.lines)))
        if tail:
            out += _folded("Last %d of %d lines" % (tail, len(self.lines)),
                           _fenced("\n".join(_capped(line, 300) for line in self.lines[-tail:]))) + "\n"
        n = len(self.crashes)
        copied = "the full log (%d lines)%s" % (len(self.lines), " and %d crash log%s" % (n, "" if n == 1 else "s") if n else "")
        return out + ("The report file, `%s`, has all of it too: Files › On My iPhone › %s › siboot › Reports.\n\n"
                      "📋 **siboot V copied %s. Paste below this line:**\n\n" % (self.file_name, ashell.app_name(), copied))

    def _paste(self, written, error, room):
        """What goes below the body, `room` long at most: the error and the
        description the link had to cut (a third of the room, if it's the
        log again), the log (its newest lines when all of them won't fit) and
        each crash log there's still room for."""
        parts = ["### Error, in full\n\n%s\n" % _capped(self.error, 4000)] if error else []
        if written:
            parts.append("### What happened, in full\n\n%s\n" % _capped(self.written, room // 3))
        left = room - 300 - sum(map(_length, parts))
        kept, size = [], 0
        for line in reversed(self.lines):
            if size + _length(line) + 2 > left:
                break
            kept.insert(0, line)
            size += _length(line) + 2
        log = "### Full log\n\n"
        if len(kept) < len(self.lines):
            log += "The first %d lines are left out for length; the report file has them.\n\n" % (len(self.lines) - len(kept))
        log += _folded("%d lines, redacted" % len(kept), _fenced("\n".join(kept)))
        left -= _length(log)
        parts.append(log)
        out = []
        for c in self.crashes:
            title = "%s crash (%s)" % (c["app"], time.strftime("%Y-%m-%d %H:%M", time.localtime(c["date"])))
            part = "### %s\n\n%s" % (title, _folded(c["name"], _fenced(c["text"])))
            if _length(part) <= left:
                parts.append(part)
                left -= _length(part)
            else:
                out.append(title)
        if out:
            parts.append("Left out for length, in the report file: %s.\n" % ", ".join(out))
        return "\n".join(parts)


def _signed_in_length(link):
    """How long the link of GitHub's sign-in page is for `link`: its path and
    query escaped into `return_to`, which lengthens each of these by two."""
    rest = link[len("https://github.com"):]
    return 60 + len(rest) + 2 * sum(map(rest.count, "%&=/?"))


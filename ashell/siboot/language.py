"""The page's languages, SideInstaller's nine and English.

siboot's texts are English, here and in web.html, and the page looks each one up as it draws it, in its language's
table: assets/lang/<code>.json, {"the English text": "its translation"}. A text that isn't there stays English, as the
log and the reports always do. What a command answers (the terminal, Shortcuts) is looked up the same way, in the
page's language (`state.spoken_language`), so it follows the page.

In a key, `%@` stands for a part that changes (a name, a number) and comes back as it is, `%#` for one that's looked up
too (why something failed). Its translation has the same ones, numbered (`%2$@`) where they come in another order. A
text of several sentences may be one key or a key for each. Apostrophes are straight in keys, whichever siboot writes.
"""

import json
import pkgutil
import re

# Settings' names for them. Every Chinese is Simplified and every Portuguese Brazilian, as in SideInstaller.
NAMES = {"en": "English", "es": "Español", "it": "Italiano", "vi": "Tiếng Việt", "fr": "Français", "zh-Hans": "简体中文",
         "ja": "日本語", "ko": "한국어", "pt-BR": "Português", "tr": "Türkçe"}


def asked(accept):
    """The first of the iPhone's languages that siboot has, from its browser's Accept-Language ("it-IT,it;q=0.9")."""
    for tag in accept.split(","):
        start = tag.split(";")[0].strip().split("-")[0].lower()
        for code in NAMES:
            if start == code.split("-")[0]:
                return code
    return "en"


def table(code):
    if code == "en" or code not in NAMES:
        return {}
    try:
        return json.loads(pkgutil.get_data(__package__, "assets/lang/%s.json" % code))
    except (OSError, TypeError, ValueError):
        # The build this runs from may be gone under it (an update placed
        # the next one and removed this zip before the handover line was
        # first translated, 2026-12-30): English, never a crash.
        return {}


class Translator:
    """web.html's `tr`, for what a command answers: a text whole, as a key with parts that change, as a list, or in
    pieces (its lines, its sentences). One that isn't in the table stays English."""

    def __init__(self, code):
        self.code = code
        self.whole, self.shapes, self.looked = {}, [], {}
        for key, to in table(code).items():
            parts = re.split(r"(%[@#])", key)
            if len(parts) == 1:
                self.whole[key] = to
                continue
            marks = parts[1::2]
            # A part that changes stays on its line: a command's answer may be several (apps), each its own.
            pattern = "".join(re.escape(p).replace("'", "['’]") if i % 2 == 0 else "([^\n]+?)"
                              for i, p in enumerate(parts))
            self.shapes.append((parts[0], len(key) - len(parts) + 1, marks, to, re.compile("^" + pattern + "$")))
        self.shapes.sort(key=lambda s: -s[1])

    def _shaped(self, text, loose=False):
        plain = text.replace("’", "'")
        for start, _, marks, to, pattern in self.shapes:
            m = pattern.match(text) if plain.startswith(start) else None
            if not m or not loose and any(mark == "%@" and re.search(r"[.!?…]\s+[^a-z\s]", part)
                                          for mark, part in zip(marks, m.groups())):
                continue
            following = iter(range(len(marks)))

            def put(mark):
                i = int(mark[1]) - 1 if mark[1] else next(following)
                part = m.groups()[i]
                if marks[i] != "%#":
                    return part
                # A command's answer joins a failure on lower-case ("Can't refresh: turn on Loopback."): its key is
                # the sentence as the page says it, capital first, unless the lower-case one has a key of its own.
                if part[:1].islower():
                    said = self.tr(part[:1].upper() + part[1:])
                    if said != part[:1].upper() + part[1:]:
                        return said
                return self.tr(part)
            return re.sub(r"%(?:(\d)\$)?[@#]", put, to)
        return None

    def _keyed(self, text):
        to = self.whole.get(text.replace("’", "'"))
        return to if to is not None else self._listed(text) or self._shaped(text)

    def _listed(self, text):
        parts = text.split(", ") if ", " in text else []
        out = [self._keyed(part) for part in parts]
        if not parts or None in out:
            return None
        return ("、" if re.match(r"ja|zh", self.code) else ", ").join(out)

    def _in_pieces(self, text):
        for cut in ("\n", " · "):
            if cut in text:
                return cut.join(self.tr(part) for part in text.split(cut))
        said = re.sub(r"([.!?…][”)]*)\s+(?=[^a-z\s])", r"\1\n", text).split("\n")
        out, i = [], 0
        while i < len(said):
            end = len(said)
            while end > i and self._keyed(" ".join(said[i:end])) is None:
                end -= 1
            if end == i:
                end = i + 1
                out.append(self._colon(said[i]) or said[i])
            else:
                out.append(self._keyed(" ".join(said[i:end])))
            i = end
        joined = " ".join(out)
        return re.sub(r"([。！？])\s+", r"\1", joined) if len(out) > 1 else None

    def _colon(self, text):
        """"Quick: turn on Loopback.", one of a refresh's failures: a short name, then why, which is looked up.
        Only where the why has a key, so a text that merely holds a colon stays as it is."""
        head, sep, tail = text.partition(": ")
        if not sep or not 0 < len(head.split()) <= 3 or re.search(r"[.!?…]", head) or \
                not all(re.search(r"[A-Z0-9]", word) for word in head.split()):
            return None
        said = self.tr(tail)
        if said == tail and tail[:1].islower():
            said = self.tr(tail[:1].upper() + tail[1:])
        if said == tail:
            return None
        return head + ("：" if re.match(r"ja|zh", self.code) else " : " if self.code == "fr" else ": ") + said

    def tr(self, text):
        if self.code == "en" or not re.search(r"[A-Za-z]{2}", text):
            return text
        if text not in self.looked:
            if len(self.looked) > 4000:
                self.looked.clear()
            before, core, after = re.match(r"(\s*)(.*?)(\s*)$", text, re.S).groups()
            to = self._keyed(core)
            if to is None:
                to = self._in_pieces(core)
            if to is None or to == core:
                to = self._shaped(core, loose=True)
            if to is None or to == core:
                to = self._colon(core)
            self.looked[text] = text if to is None else before + to + after
        return self.looked[text]


_translators = {}


def translate(text, code):
    """`text` in `code`'s language, as the page would say it; English where there's no key for it."""
    if code == "en" or code not in NAMES or not text:
        return text
    if code not in _translators:
        _translators[code] = Translator(code)
    return _translators[code].tr(str(text))

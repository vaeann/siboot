"""Where siboot keeps its files, its settings, and how secrets are written.

a-Shell's $HOME is the app's container and can't be written; its Documents
folder can (the terminal starts there). Everything lives in
~/Documents/.siboot, which the Files app doesn't show; what the user should
see (exports) goes to ~/Documents/siboot."""

import json
import math
import os
import re
import threading

from . import language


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
# app inside LiveContainer under "lc:" and its identifier), Pause to switch
# VPNs, the page's two colors, six hex digits each ("": siboot's own blue), and
# the anisette client config (anisette.CLIENT_FIELDS), and the imported
# certificate installs sign with (owncert; "": the Apple ID), and where the
# loopback finds this iPhone ("": session.LOOPBACK), for a LocalDevVPN whose
# addresses were changed, and the email of the Apple ID in use
# (apple/accounts.py; "": the first), and the page's language (language.py; "": the iPhone's).
DEFAULTS = {"jit_scripts": {}, "theme": "mist", "appearance": "system", "keepalive": True,
            "pause_for_vpn": False, "main_color": "", "secondary_color": "",
            "saved_themes": [], "saved_theme": "",
            "auto_hotspot": False, "hotspot_tip": True, "anisette_client": {}, "anisette_local": False,
            "signing_certificate": "", "device_ip": "", "apple_id": "",
            "side_app": "", "language": "", "ignored_updates": {},
            "notify_expiry": False, "notify_leads": [24, 6]}

_settings_lock = threading.Lock()

# The built-in themes' page colours (web.html's --page), light and dark.
PAGE_COLOURS = {"original": {"light": (238, 244, 255), "dark": (5, 11, 24)},
                "mist": {"light": (247, 238, 241), "dark": (43, 28, 36)}}
# And their card and glow colours (web.html's --card-c and --glow): the
# glow is the gradient across the top of the page, so the first paint
# needs it too -- page ground alone left the top mist pink until the
# page's own script repainted it in the picked colours.
CARD_COLOURS = {"original": {"light": (255, 255, 255), "dark": (13, 21, 36)},
                "mist": {"light": (255, 255, 255), "dark": (59, 38, 49)}}
GLOW_COLOURS = {"original": {"light": (185, 211, 249), "dark": (9, 50, 143)},
                "mist": {"light": (232, 162, 180), "dark": (176, 72, 108)}}


def _luminance(c):
    return sum(w * ((v / 255) / 12.92 if v / 255 <= .04045 else ((v / 255 + .055) / 1.055) ** 2.4)
               for w, v in zip((.2126, .7152, .0722), c))


def _toned(c, like):
    """`c`'s hue as bright and strong as `like` (web.html's toned)."""
    low, span = min(c), max(c) - min(c)
    saturation = span / max(c) if max(c) else 0
    strength = (max(like) - min(like)) / max(like) * min(saturation / .6, 1) if max(like) else 0
    for value in range(255, -1, -1):
        t = tuple(math.floor(value * (1 - strength * (1 - (v - low) / span if span else 1)) + .5) for v in c)
        if _luminance(t) <= _luminance(like):
            return t
    return (0, 0, 0)


def page_colour(saved, scheme):
    """The page ground in effect: the built-in theme's, or drawn from the
    picked secondary colour as web.html's shadesOf draws it, so the view
    behind the page (bridge.py) and the first paint match the saved theme
    instead of flashing the built-in pink."""
    base = PAGE_COLOURS.get(saved.get("theme"), PAGE_COLOURS["mist"])[scheme]
    secondary = saved.get("secondary_color") or ""
    if not re.fullmatch("[0-9A-Fa-f]{6}", secondary):
        return base
    sec = tuple(int(secondary[i:i + 2], 16) for i in (0, 2, 4))
    if scheme == "dark":
        return _toned(sec, base)
    return tuple(math.floor(c + (255 - c) * .9 + .5) for c in sec)


def _mix(c, to, percent):
    return tuple(math.floor(v + (to[k] - v) * percent / 100 + .5) for k, v in enumerate(c))


def _contrast(a, b):
    la, lb = _luminance(a), _luminance(b)
    return (max(la, lb) + .05) / (min(la, lb) + .05)


def glow_colour(saved, scheme):
    """The glow across the top of the page in effect, as web.html's
    shadesOf draws it (the picked main colour, moved until it reads on
    the card, then washed toward white), for the first paint."""
    theme = saved.get("theme") if saved.get("theme") in GLOW_COLOURS else "mist"
    main = saved.get("main_color") or ""
    if not re.fullmatch("[0-9A-Fa-f]{6}", main):
        return GLOW_COLOURS[theme][scheme]
    dark = scheme == "dark"
    card = CARD_COLOURS[theme][scheme]
    secondary = saved.get("secondary_color") or ""
    if re.fullmatch("[0-9A-Fa-f]{6}", secondary):
        sec = tuple(int(secondary[i:i + 2], 16) for i in (0, 2, 4))
        card = _toned(sec, card) if dark else _mix(sec, (255, 255, 255), 94)
    fill = tuple(int(main[i:i + 2], 16) for i in (0, 2, 4))
    toward = (255, 255, 255) if dark else (0, 0, 0)
    for percent in range(100):
        if _contrast(_mix(fill, toward, percent), card) >= 2:
            fill = _mix(fill, toward, percent)
            break
    else:
        fill = toward
    return _mix(fill, (255, 255, 255), 15 if dark else 45)


def _merge(into, patch):
    """Known keys of `patch` with the same type replace the saved ones."""
    if isinstance(patch, dict):
        for k, v in patch.items():
            if k in into and type(into[k]) is type(v):
                into[k] = v


def ipv4(text):
    """The IPv4 address typed ("10.7.0.1/32" too), or "". With commas too: in
    many countries that's all an iPhone's number keyboard has."""
    m = re.fullmatch(r"((?:\d{1,3}\.){3}\d{1,3})(?:/\d+)?", text.strip().replace(",", "."))
    return ".".join(str(int(n)) for n in m[1].split(".")) if m and max(map(int, m[1].split("."))) < 256 else ""


def _saved_themes(value):
    """The themes saved from picked colours, cleaned: each a name, the
    two colours and the built-in theme they were picked over. New saves
    stop at eight (web.html), but a list saved under the old fifty limit
    is kept whole, never trimmed down to eight. Anything else in the
    file is dropped, never a crash."""
    out, seen = [], set()
    if not isinstance(value, list):
        return out
    for item in value:
        if len(out) >= 50 or not isinstance(item, dict):
            continue
        ident, name = item.get("id"), item.get("name")
        main, secondary = item.get("main_color"), item.get("secondary_color")
        if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ident) or ident in seen:
            continue
        if not isinstance(name, str) or not name.strip():
            continue
        if not all(isinstance(c, str) and re.fullmatch("[0-9A-Fa-f]{6}", c)
                   for c in (main, secondary)):
            continue
        seen.add(ident)
        out.append({"id": ident, "name": name.strip()[:40],
                    "main_color": main.upper(), "secondary_color": secondary.upper(),
                    "base": item.get("base") if item.get("base") in ("original", "mist") else "mist"})
    return out


# Ann: Warm grey pink and Milk-tea pink are no longer built in, but
# whoever is using one keeps it: it becomes a saved theme, selected, in
# colours as close as one main/secondary pair gets to the old palette in
# both schemes (the card ground follows Mist's brightness, so it is a
# touch lighter in the dark than the old themes' own cards were).
LEGACY_THEMES = {
    "warm": {"id": "warm-grey-pink", "main_color": "C46A84", "secondary_color": "D98AA0",
             "names": {"zh-Hans": "暖灰粉", "ja": "ウォームグレーピンク", "ko": "웜 그레이 핑크",
                       "es": "Rosa gris cálido", "fr": "Rose gris chaud", "it": "Rosa grigio caldo",
                       "pt-BR": "Rosa cinza quente", "tr": "Sıcak gri pembe", "vi": "Hồng xám ấm"}},
    "cocoa": {"id": "milk-tea-pink", "main_color": "D18A5F", "secondary_color": "E0A878",
              "names": {"zh-Hans": "奶茶粉", "ja": "ミルクティーピンク", "ko": "밀크티 핑크",
                        "es": "Rosa té con leche", "fr": "Rose thé au lait", "it": "Rosa tè al latte",
                        "pt-BR": "Rosa chá com leite", "tr": "Sütlü çay pembesi", "vi": "Hồng trà sữa"}},
}


def _legacy_theme(s, old_theme):
    """`old_theme` (warm/cocoa) as a saved theme, selected: the colours in
    use when there are picked ones, else the old palette's near colours.
    A saved theme already selected is the picture in use, so it stays and
    nothing is added. Full list (eight saved themes): nothing is added
    either, and the built-in underneath is Mist."""
    legacy = LEGACY_THEMES[old_theme]
    if s["saved_theme"] or len(s["saved_themes"]) >= 8:
        return
    lang = s["language"] or read_text("page-language").strip()
    if s["main_color"] or s["secondary_color"]:
        # Picked colours over the old theme: the picture is theirs, not
        # the old palette's, so it is saved under a plain name.
        name = {"zh-Hans": "我的主题", "ja": "マイテーマ", "ko": "내 테마", "es": "Mi tema",
                "fr": "Mon thème", "it": "Il mio tema", "pt-BR": "Meu tema",
                "tr": "Temam", "vi": "Chủ đề của tôi"}.get(lang, "My theme")
    else:
        name = legacy["names"].get(lang, "Warm grey pink" if old_theme == "warm" else "Milk-tea pink")
    taken = {t["name"] for t in s["saved_themes"]}
    unique, n = name, 2
    while unique in taken:
        unique = "%s %d" % (name, n)
        n += 1
    ident, n = legacy["id"], 2
    while ident in {t["id"] for t in s["saved_themes"]}:
        ident = "%s-%d" % (legacy["id"], n)
        n += 1
    s["main_color"] = s["main_color"] or legacy["main_color"]
    s["secondary_color"] = s["secondary_color"] or legacy["secondary_color"]
    s["saved_themes"].append({"id": ident, "name": unique, "main_color": s["main_color"],
                              "secondary_color": s["secondary_color"], "base": "mist"})
    s["saved_theme"] = ident


def _clean_settings(s, old_theme=None):
    for k in ("jit_scripts", "anisette_client", "ignored_updates"):
        s[k] = {name: v for name, v in s[k].items()
                if isinstance(name, str) and name and isinstance(v, str) and v}
    # Ann: only Native and Mist pink stay built in. Whoever is on Warm
    # grey pink or Milk-tea pink keeps it as a saved theme (below);
    # the built-in underneath becomes Mist either way.
    if s["theme"] not in ("original", "mist"):
        s["theme"] = "mist"
    if s["appearance"] not in ("system", "light", "dark"):
        s["appearance"] = "system"
    s["language"] = s["language"] if s["language"] in language.NAMES else ""
    for k in ("main_color", "secondary_color"):
        s[k] = s[k].upper() if isinstance(s[k], str) and re.fullmatch("[0-9A-Fa-f]{6}", s[k]) else ""
    s["saved_themes"] = _saved_themes(s["saved_themes"])
    if s["saved_theme"] not in {t["id"] for t in s["saved_themes"]}:
        s["saved_theme"] = ""
    if old_theme in LEGACY_THEMES:
        _legacy_theme(s, old_theme)
    s["device_ip"] = ipv4(s["device_ip"]) if isinstance(s["device_ip"], str) else ""
    # Refresh reminders (Ann): which lead times are picked, of 24/12/6/1
    # hours. At least one always: turning reminders off is the switch's
    # job, not an empty pick's.
    leads = s["notify_leads"] if isinstance(s["notify_leads"], list) else []
    s["notify_leads"] = [h for h in (24, 12, 6, 1) if h in leads] or [24, 6]
    return s


def settings():
    s = json.loads(json.dumps(DEFAULTS))
    saved = None
    try:
        with open(path("settings.json"), "rb") as f:
            saved = json.load(f)
            _merge(s, saved)
    except (OSError, ValueError):
        pass
    old_theme = saved.get("theme") if isinstance(saved, dict) else None
    _clean_settings(s, old_theme)
    if isinstance(saved, dict) and saved.get("appearance") not in ("system", "light", "dark"):
        # Before appearance existed each theme was one palette: mist light,
        # the others dark. A saved settings file without the key is an
        # old install, so it lands on that fixed scheme; no file at all is
        # a fresh install, following the system. Warm and cocoa keep
        # their picture as saved themes, in the dark they always were.
        s["appearance"] = "light" if old_theme == "mist" else "dark"
    return s


def save_settings(patch):
    with _settings_lock:
        s = settings()
        _merge(s, patch)
        _clean_settings(s, patch.get("theme") if isinstance(patch, dict) else None)
        write_private(path("settings.json"), json.dumps(s))
    return s


def remember_language(code):
    """The language the page last came in (web.page): what a command answers in
    while Settings' language is Auto, the page's own guess from the browser
    being the one a command has no browser to make."""
    if code in language.NAMES and read_text("page-language").strip() != code:
        try:
            write_private(path("page-language"), code)
        except OSError:
            pass


def spoken_language():
    """The language a command answers in: Settings' choice, else the page's
    (remembered), else this iPhone's as a-Shell reports it, else the
    terminal's ($LANG), else English."""
    chosen = settings()["language"]
    if chosen:
        return chosen
    remembered = read_text("page-language").strip()
    if remembered in language.NAMES:
        return remembered
    from . import ashell
    system = ashell.languages()
    if system:
        return language.asked(",".join(system))
    env = os.environ.get("LC_ALL") or os.environ.get("LANG") or ""
    return language.asked(env.replace("_", "-")) if env else "en"

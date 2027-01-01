"""Customize: what the user changes in an app before it's signed
(SideInstaller 2.6.0's `IPACustomization`, after Feather): its name, icon,
bundle identifier and version, frameworks, extensions and libraries left out,
tweaks put in (tweaks.py), entitlements of the user's own, and the Info.plist
switches free signing can carry.

The choices are kept for the app, by its own bundle identifier (or by which of
SideInstaller's builds it is), so a newer copy of it is signed the same way.
What an app was installed with is kept once more, by the identifier it was
installed under: a refresh that signs it again gives the same app, whatever
was changed on the page since."""

import base64
import hashlib
import json
import os
import plistlib
import re

from . import catalog, state, tweaks
from .sign import bundle, codesign, macho

# Each choice and what it's when nothing is changed. `version_of`: the version
# the IPA had when `version` was set, since a newer copy of the app keeps its
# own rather than wear the old one. `removed`: paths in the app
# ("Frameworks/Foo.framework"); `removed_dylibs`: what its executable no
# longer loads. `entitlements`: the picked file's name; `tweaks`: theirs, in
# the order they load.
FIELDS = {"name": "", "bundle_id": "", "version": "", "version_of": "", "icon": False, "removed": [],
          "removed_dylibs": [], "appearance": "", "minimum_os": "", "files_access": False, "document_browser": False,
          "promotion": False, "game_mode": False, "full_screen": False, "no_url_schemes": False,
          "rename_translations": True, "liquid_glass": "", "tweaks": [], "into_extensions": False, "entitlements": ""}
# The ones that say how others are done, and change nothing themselves.
HOW = ("version_of", "rename_translations", "into_extensions")
VALUES = {"appearance": ("", "Light", "Dark"), "liquid_glass": ("", "off", "on"),
          "minimum_os": ("", "18.0", "17.0", "16.0", "15.0", "14.0")}
# Info.plist keys a switch turns on, and what the log calls it.
SWITCHES = [("files_access", ("LSSupportsOpeningDocumentsInPlace", "UIFileSharingEnabled"), "shown in Files"),
            ("document_browser", ("UISupportsDocumentBrowser",), "document browser"),
            ("promotion", ("CADisableMinimumFrameDurationOnPhone",), "ProMotion"),
            ("game_mode", ("GCSupportsGameMode",), "Game Mode"),
            ("full_screen", ("UIRequiresFullScreen",), "iPad full screen")]
# An icon's files, by the name iOS looks for and their side in pixels.
ICON = "SibootIcon"
ICONS = [("60x60@2x.png", 120), ("60x60@3x.png", 180), ("76x76@2x~ipad.png", 152), ("83.5x83.5@2x~ipad.png", 167)]
# The profile alone decides these: an app signed with another App ID or team than its profile names doesn't install.
PROFILE_ONLY = ("application-identifier", "com.apple.developer.team-identifier")
NAME_KEYS = ("CFBundleDisplayName", "CFBundleName")
PNG = b"\x89PNG\r\n\x1a\n"


class CustomizeError(bundle.BundleError):
    pass


def is_bundle_id(text):
    """Letters, digits, hyphens and dots, as Apple allows in one."""
    return bool(re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*", text))


def clean(raw):
    """Choices with every field there, and none but what it may hold."""
    out = {k: list(v) if isinstance(v, list) else v for k, v in FIELDS.items()}
    for k, v in (raw if isinstance(raw, dict) else {}).items():
        if k not in FIELDS or type(v) is not type(FIELDS[k]) or v not in VALUES.get(k, (v,)):
            continue
        out[k] = list(dict.fromkeys(x for x in v if isinstance(x, str))) if isinstance(v, list) else \
            v.strip() if isinstance(v, str) else v
    if out["bundle_id"] and not is_bundle_id(out["bundle_id"]):
        out["bundle_id"] = ""
    return out


def plain(choices):
    """Whether an app signed with these comes out as it is."""
    return all(choices[k] == v for k, v in FIELDS.items() if k not in HOW)


def resolved(choices, name, bundle_id, version):
    """The choices for an app of this name, identifier and version: what only
    repeats its own is dropped, and so is a version set for another one."""
    out = dict(choices)
    if out["name"] == name:
        out["name"] = ""
    if out["bundle_id"] == bundle_id:
        out["bundle_id"] = ""
    if out["version"] == version or out["version_of"] != version:
        out["version"] = ""
    if not out["tweaks"]:
        out["into_extensions"] = False
    return out


def in_words(choices):
    """What the choices change, in a few words for the Install tab."""
    n = lambda what, count: "%d %s%s" % (count, what, "" if count == 1 else "s")
    left_out = len(choices["removed"]) + len(choices["removed_dylibs"])
    words = [w for w, on in (("name", choices["name"]), ("identifier", choices["bundle_id"]),
                             ("version", choices["version"]), ("icon", choices["icon"]),
                             (n("tweak", len(choices["tweaks"])), choices["tweaks"]),
                             ("%d left out" % left_out, left_out), ("entitlements", choices["entitlements"])) if on]
    switched = sum(1 for k in ("appearance", "minimum_os", "no_url_schemes", "liquid_glass") if choices[k]) + \
        sum(1 for k, _, _ in SWITCHES if choices[k])
    return ", ".join(words + ([n("setting", switched)] if switched else []))


def _safe(text):
    return re.sub(r"[^A-Za-z0-9.-]", "_", text) or "app"


def _file_name(name):
    """A picked file's name, as one siboot can keep it under."""
    return re.sub(r"[\0-\x1f/\\]", "_", os.path.basename(name)).lstrip(".")[-120:] or "tweak"


class Kept:
    """The choices for one app: a folder of `choices.json` and what was
    picked for them: the icon at each size, the entitlements file, and the
    tweaks."""

    def __init__(self, name):
        self.folder = state.path(os.path.join("customize", name))

    def path(self, *names):
        return os.path.join(self.folder, *names)

    def choices(self):
        try:
            with open(self.path("choices.json"), "rb") as f:
                return clean(json.load(f))
        except (OSError, ValueError):
            return clean({})

    def save(self, choices):
        """Keeps the choices, and forgets the app once they change nothing."""
        choices = clean(choices)
        if plain(choices) and all(choices[k] == FIELDS[k] for k in HOW if k != "version_of"):
            return self.forget()
        for name in self._tweak_files():
            if name not in choices["tweaks"]:
                os.remove(self.path("tweaks", name))
        state.write_private(self.path("choices.json"), json.dumps(choices, indent=2))

    def change(self, patch):
        self.save(dict(self.choices(), **patch))

    def forget(self):
        state.remove_tree(self.folder)

    def _read(self, *names):
        try:
            with open(self.path(*names), "rb") as f:
                return f.read()
        except OSError:
            return None

    def _tweak_files(self):
        try:
            return [n for n in os.listdir(self.path("tweaks")) if not n.startswith(".")]
        except OSError:
            return []

    def tweaks(self):
        """[(name, bytes)] of the ones kept, in the order they load."""
        out = [(n, self._read("tweaks", _file_name(n))) for n in self.choices()["tweaks"]]
        return [(n, data) for n, data in out if data is not None]

    def add_tweak(self, name, path):
        """Keeps the file at `path` as the tweak `name`, loaded last; one of
        the same name gives way."""
        name = _file_name(name)
        os.makedirs(self.path("tweaks"), exist_ok=True)
        os.replace(path, self.path("tweaks", name))
        self.change({"tweaks": [n for n in self.choices()["tweaks"] if n != name] + [name]})

    def icon(self, side=180):
        return self._read("icon-%d.png" % side) if self.choices()["icon"] else None

    def set_icon(self, pictures):
        """`pictures`: a PNG by its side in pixels, one for each of ICONS;
        {} for the app's own again."""
        for _, side in ICONS if pictures else ():
            data = pictures.get(side) or b""
            if data[:8] != PNG or data[16:24] != side.to_bytes(4, "big") * 2:
                raise CustomizeError("That picture couldn't be made into an icon.")
        for _, side in ICONS:
            if pictures:
                state.write_private(self.path("icon-%d.png" % side), pictures[side])
            elif os.path.isfile(self.path("icon-%d.png" % side)):
                os.remove(self.path("icon-%d.png" % side))
        self.change({"icon": bool(pictures)})

    def entitlements(self):
        return _entitlements(self._read("entitlements.plist") or b"") if self.choices()["entitlements"] else None

    def set_entitlements(self, name, data):
        """A file of entitlements, or the profile's alone again with no name."""
        if name:
            if _entitlements(data) is None:
                raise CustomizeError("%s isn't a list of entitlements." % name)
            state.write_private(self.path("entitlements.plist"), data)
        elif os.path.isfile(self.path("entitlements.plist")):
            os.remove(self.path("entitlements.plist"))
        self.change({"entitlements": name})

    def copy_to(self, other):
        """The same choices for `other`, in place of its own."""
        other.forget()
        choices = self.choices()
        if plain(choices):
            return
        files = ["entitlements.plist"] + ["icon-%d.png" % side for _, side in ICONS]
        for names in [(n,) for n in files] + [("tweaks", _file_name(n)) for n in choices["tweaks"]]:
            data = self._read(*names)
            if data is not None:
                state.write_private(other.path(*names), data)
        state.write_private(other.path("choices.json"), json.dumps(choices, indent=2))


def of_app(bundle_id, build=None):
    """The choices for an app by its own identifier; one of SideInstaller's
    builds has its own, whichever channel or file it comes from."""
    return Kept("build-" + build if build else "app-" + _safe(bundle_id))


def of_installed(bundle_id):
    """What the app installed as `bundle_id` was signed with."""
    return Kept("installed-" + _safe(bundle_id))


def _entitlements(data):
    try:
        found = plistlib.loads(data)
    except Exception:
        return None
    return found if isinstance(found, dict) and found else None


def told(value):
    """An entitlement's value, for the page."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        if value and all(isinstance(v, str) for v in value):
            return ", ".join(value)
        return "%d item%s" % (len(value), "" if len(value) == 1 else "s")
    if isinstance(value, dict):
        return "%d key%s" % (len(value), "" if len(value) == 1 else "s")
    return "%d bytes" % len(value) if isinstance(value, bytes) else str(value)


# ------------------------------------------------------- What an IPA holds

def _picture(z, files, base, loose=False):
    """The biggest PNG of an icon's name: "AppIcon60x60" is there as
    AppIcon60x60@2x.png, @3x, ~ipad… `loose`: any that starts with it, for an
    asset catalog's name."""
    stem = base[:-4] if base.lower().endswith(".png") else base
    if not stem:
        return ""
    fits = [i for path, i in files.items() if "/" not in path and path.startswith(stem) and
            path.lower().endswith(".png") and (loose or path[len(stem)] in "@~.") and i.file_size < 2 << 20]
    for info in sorted(fits, key=lambda i: -i.file_size):
        data = z.read(info)
        if data.startswith(PNG):
            return "data:image/png;base64," + base64.b64encode(data).decode()
    return ""


def _icon_names(info):
    """An app's primary icon names as its Info.plist lists them, and the
    asset-catalog names to try loosely after them."""
    a_dict = lambda v: v if isinstance(v, dict) else {}
    a_list = lambda v: [x for x in v if isinstance(x, str)] if isinstance(v, list) else []
    primary = a_dict(a_dict(info.get("CFBundleIcons")).get("CFBundlePrimaryIcon"))
    own = [n for n in a_list(primary.get("CFBundleIconFiles"))[::-1] + a_list(info.get("CFBundleIconFiles")) +
           [info.get("CFBundleIconFile")] if isinstance(n, str)]
    listed = [n for n in (primary.get("CFBundleIconName"), "AppIcon") if isinstance(n, str)]
    return own, listed


def ipa_icon(path):
    """The app's own icon PNG from the IPA at `path` -- a path, or a
    seekable file object reading one a piece at a time
    (http.RangeFile) -- or None."""
    return _ipa_icon(path)[0]


def ipa_icon_and_version(path):
    """(icon PNG or None, the version its Info.plist says or "") from
    the IPA at `path`, in the one reading of it: a package of the
    user's added by link shows the version read out of the package
    itself, never one made up from the link's file name (Ann)."""
    return _ipa_icon(path)


def _icon_width(name):
    """How wide an icon file's name says it is ("AppIcon60x60@3x" 180,
    "AppIcon@2x" 120), or None when it doesn't say."""
    m = re.search(r"(\d+(?:\.\d+)?)x\d+(?:\.\d+)?(?:@(\d+(?:\.\d+)?)x)?", name)
    if m:
        return round(float(m[1]) * float(m[2] or 1))
    m = re.search(r"@(\d+(?:\.\d+)?)x", name)
    if m:
        return round(60 * float(m[1]))
    return 76 if "~ipad" in name else None


def _ipa_icon(path):
    """The app's own icon PNG from the IPA at `path`, the smallest one at
    least 120px wide (My apps shows it at 28pt), else the biggest there is;
    None when the IPA holds no loose PNG icon (an asset catalog's alone).
    Candidates are tried in the order their names' sizes suggest, and
    reading stops at the first that is big enough, so an IPA read a
    piece at a time gives up its directory, its Info.plist and one
    icon, not every icon it holds. The version that same Info.plist
    says rides along: (icon, version)."""
    with bundle.archive(path) as z:
        names = z.namelist()
        plist_name = bundle.main_info_name(names)
        if plist_name is None:
            return None, ""
        plist = z.getinfo(plist_name)
        if plist.file_size >= 1 << 20:
            return None, ""
        root = plist_name[:-len("Info.plist")]
        info = plistlib.loads(z.read(plist))
        if not isinstance(info, dict):
            return None, ""
        version = next((info[k].strip()[:40] for k in
                        ("CFBundleShortVersionString", "CFBundleVersion")
                        if isinstance(info.get(k), str) and info[k].strip()), "")
        files = {i.filename[len(root):]: i for i in z.infolist() if i.filename.startswith(root) and not i.is_dir()}
        own, listed = _icon_names(info)
        found = []
        for base, loose in [(n, False) for n in own] + [(n, True) for n in listed]:
            stem = base[:-4] if base.lower().endswith(".png") else base
            if not stem:
                continue
            for name, i in files.items():
                if "/" not in name and name.startswith(stem) and name.lower().endswith(".png") and \
                        (loose or name[len(stem)] in "@~.") and i.file_size < 2 << 20 and \
                        all(i is not seen for _, seen in found):
                    found.append((name, i))
        # Big enough first, smallest of those first; then the rest,
        # biggest first; a name that says no size last of all.
        def order(item):
            width = _icon_width(item[0])
            if width is None:
                return (2, 0)
            return (0, width) if width >= 120 else (1, -width)
        sized = []
        for name, i in sorted(found, key=order):
            data = z.read(i)
            if data.startswith(PNG) and len(data) > 24:
                width = int.from_bytes(data[16:20], "big")
                sized.append((width, data))
                if width >= 120 and _icon_width(name) is not None:
                    return data, version
        if not sized:
            return None, version
        big_enough = [s for s in sized if s[0] >= 120]
        return (min(big_enough)[1] if big_enough else max(sized)[1]), version


def _icon_cache(bundle_id, ipa_path):
    """Where an installed app's extracted icon is kept: named for the IPA it
    came from (its path, size and time), so a newer copy extracts again."""
    st = os.stat(ipa_path)
    mark = hashlib.sha256(("%s\0%d\0%d" % (os.path.abspath(ipa_path), st.st_size, st.st_mtime_ns)).encode())
    return state.path(os.path.join("icons", "%s-%s.png" % (_safe(bundle_id), mark.hexdigest()[:16])))


def _cached_icons(bundle_id):
    """This app's cached icon files. The name is matched whole, so an app
    whose identifier merely starts with this one's keeps its own."""
    folder = state.path("icons")
    pattern = re.compile(re.escape(_safe(bundle_id)) + r"-[0-9a-f]{16}\.png\Z")
    try:
        return [os.path.join(folder, n) for n in os.listdir(folder) if pattern.match(n)]
    except OSError:
        return []


def _keep_one_icon(bundle_id, keep=None):
    """One cached icon per app, never a pile: a newer IPA extracts to a new
    name, and the older copies go. `keep` is the current one; without it
    the newest stays, for when the IPA itself is gone."""
    cached = _cached_icons(bundle_id)
    if keep is None:
        try:
            keep = max(cached, key=os.path.getmtime)
        except ValueError:
            return
    for path in cached:
        if path != keep:
            try:
                os.remove(path)
            except OSError:
                pass


def installed_icon(bundle_id, ipa_path):
    """An installed app's icon for My apps, as a data URI, or "": the icon it
    was customized with, else its own from the IPA siboot kept (extracted
    once and cached; an empty cache file remembers an IPA with none, so a
    big IPA isn't reopened on every load)."""
    changed = of_installed(bundle_id).icon(120)
    if changed:
        _keep_one_icon(bundle_id)
        return "data:image/png;base64," + base64.b64encode(changed).decode()
    if not ipa_path or not os.path.isfile(ipa_path):
        # The kept IPA may be deleted from Downloads; its icon stays.
        try:
            newest = max(_cached_icons(bundle_id), key=os.path.getmtime)
            with open(newest, "rb") as f:
                data = f.read()
        except (OSError, ValueError):
            return ""
        _keep_one_icon(bundle_id, newest)
        return "data:image/png;base64," + base64.b64encode(data).decode() if data else ""
    cache = _icon_cache(bundle_id, ipa_path)
    try:
        with open(cache, "rb") as f:
            data = f.read()
    except OSError:
        try:
            data = _ipa_icon(ipa_path)[0] or b""
        except Exception:
            return ""
        try:
            state.write_private(cache, data)
        except OSError:
            return "data:image/png;base64," + base64.b64encode(data).decode() if data else ""
    _keep_one_icon(bundle_id, cache)
    return "data:image/png;base64," + base64.b64encode(data).decode() if data else ""


def forget_installed_icon(bundle_id):
    """Drops an installed app's cached icons, for when it's forgotten."""
    for path in _cached_icons(bundle_id):
        try:
            os.remove(path)
        except OSError:
            pass


def contents(path):
    """What the Customize page shows of the IPA at `path`, read without
    unpacking it: the app's own values, its icon and the other icons it has
    as PNGs, what's in Frameworks/, PlugIns/ and Extensions/, and the
    libraries its executable loads from inside the app."""
    peek = bundle.peek(path)
    with bundle.archive(path) as z:
        names = z.namelist()
        plist_name = bundle.main_info_name(names)
        root = plist_name[:-len("Info.plist")]
        info = plistlib.loads(z.read(plist_name))
        files = {i.filename[len(root):]: i for i in z.infolist() if i.filename.startswith(root) and not i.is_dir()}
        a_dict = lambda v: v if isinstance(v, dict) else {}
        a_list = lambda v: [x for x in v if isinstance(x, str)] if isinstance(v, list) else []
        icons = a_dict(info.get("CFBundleIcons"))
        own, listed = _icon_names(info)
        first = lambda found: next((p for p in found if p), "")
        icon = first(_picture(z, files, n) for n in own) or first(_picture(z, files, n, True) for n in listed)
        others = []
        for name, value in sorted(a_dict(icons.get("CFBundleAlternateIcons")).items())[:60]:
            shown = first(_picture(z, files, n) for n in a_list(a_dict(value).get("CFBundleIconFiles"))[::-1])
            if shown:
                others.append({"name": name, "icon": shown})

        def items(folder, only=""):
            sizes = {}
            for p, i in files.items():
                top = p[len(folder) + 1:].split("/")[0] if p.startswith(folder + "/") else ""
                if top.endswith(only) and top:
                    sizes[top] = sizes.get(top, 0) + i.file_size
            return [{"path": "%s/%s" % (folder, n), "size": sizes[n]} for n in sorted(sizes, key=str.lower)]

        loads = []
        executable = info.get("CFBundleExecutable")
        if isinstance(executable, str) and executable in files:
            with z.open(files[executable]) as f:
                loads = macho.dylibs(codesign.first_head(f, files[executable].file_size)[0])
    return {"name": peek.name, "bundle_id": peek.id, "version": peek.version, "minimum_os": peek.minimum_os,
            "icon": icon, "icons": others, "frameworks": items("Frameworks"),
            "plugins": items("PlugIns") + items("Extensions", ".appex"),
            "dylibs": [p for p in loads if not p.startswith("/")],
            "system": sum(1 for p in loads if p.startswith("/")), "url_schemes": bool(info.get("CFBundleURLTypes"))}


# ------------------------------------------------------ Changing the app

def apply(ipa, kept):
    """Changes the app in `ipa` (a bundle.Ipa) as `kept` says, before it's
    signed: (what it changed, for the log; the entitlements to sign it with
    as well, or None). Nothing is asked of Apple before this has gone well."""
    main = ipa.main_app()
    c = resolved(kept.choices(), main.name, main.id, main.version)
    if plain(c):
        return [], None
    info, done = dict(main.info), []
    for path in c["removed"]:       # first, so nothing below changes what goes
        if ".." not in path.split("/") and path.strip("/") and ipa.remove(main.dir + "/" + path.strip("/")):
            done.append("removed %s" % path)
    if c["bundle_id"]:
        moved = _move_identifiers(ipa, main, c["bundle_id"])
        info["CFBundleIdentifier"] = c["bundle_id"]
        done.append("identifier %s → %s%s" % (main.id, c["bundle_id"], " (and %d extension%s)" % (
            moved, "" if moved == 1 else "s") if moved else ""))
    if c["name"]:
        info.update({k: c["name"] for k in NAME_KEYS})
        done.append("name → %s" % c["name"])
        renamed = _rename_translations(ipa, main.dir, c["name"]) if c["rename_translations"] else 0
        if renamed:
            done.append("name written over %d translation%s" % (renamed, "" if renamed == 1 else "s"))
    if c["version"]:
        info["CFBundleShortVersionString"] = info["CFBundleVersion"] = c["version"]
        done.append("version → %s" % c["version"])
    if c["icon"]:
        _new_icon(ipa, main.dir, info, kept)
        done.append("new icon")
    if c["appearance"]:
        info["UIUserInterfaceStyle"] = c["appearance"]
        done.append("appearance → %s" % c["appearance"])
    if c["minimum_os"]:
        info["MinimumOSVersion"] = c["minimum_os"]
        done.append("minimum iOS → %s" % c["minimum_os"])
    for key, names, what in SWITCHES:
        if c[key]:
            info.update({n: True for n in names})
            done.append(what)
    if c["no_url_schemes"] and info.pop("CFBundleURLTypes", None) is not None:
        done.append("URL schemes removed")
    # A list of devices keeps the app off any iPhone it doesn't name; Feather drops it every time.
    if info.pop("UISupportedDevices", None) is not None:
        done.append("device list removed")
    executable = main.dir + "/" + main.executable
    glass = c["liquid_glass"]
    if c["removed_dylibs"] or glass == "on":
        loaded = set(macho.dylibs(codesign.first_slice(ipa.files[executable].data)))
        ipa.change_binary(executable, remove=c["removed_dylibs"], sdk=26 if glass == "on" else None)
        done += ["no longer loads %s" % p for p in c["removed_dylibs"] if p in loaded]
    if glass:
        info["UIDesignRequiresCompatibility"] = glass == "off"
        done.append("Liquid Glass %s" % glass)
    ipa.write_info(main.dir, info)
    done += tweaks.inject(ipa, main, kept.tweaks(), c["into_extensions"])
    extra = kept.entitlements()
    if extra:
        done.append("the entitlements in %s" % c["entitlements"])
    return done, extra


def _move_identifiers(ipa, main, new):
    """Moves every app and extension inside the app from under its old
    identifier to `new`, with the keys that name the app they belong to; how
    many moved."""
    old, count = main.id, 0

    def moved(v):
        return new + v[len(old):] if isinstance(v, str) and (v == old or v.startswith(old + ".")) else v

    for b in ipa.bundles():
        if b.dir == main.dir or b.kind == bundle.FRAMEWORK:
            continue
        info = dict(b.info)
        for key in ("CFBundleIdentifier", "WKCompanionAppBundleIdentifier"):
            if key in info:
                info[key] = moved(info[key])
        extension = info.get("NSExtension")
        if isinstance(extension, dict):
            extension = info["NSExtension"] = dict(extension)
            attributes = extension.get("NSExtensionAttributes")
            if isinstance(attributes, dict) and "WKAppBundleIdentifier" in attributes:
                extension["NSExtensionAttributes"] = dict(
                    attributes, WKAppBundleIdentifier=moved(attributes["WKAppBundleIdentifier"]))
            group = extension.get("NSExtensionFileProviderDocumentGroup")
            if isinstance(group, str):
                extension["NSExtensionFileProviderDocumentGroup"] = group.replace(old, new)
        if info != b.info:
            count += info.get("CFBundleIdentifier") != b.id
            ipa.write_info(b.dir, info)
    return count


# A name's line in a .strings file that's text: `"CFBundleDisplayName" = "Maps";`
_NAME_LINE = re.compile(r'("?)(%s)\1(\s*=\s*)("(?:[^"\\]|\\.)*"|[\w./-]+)' % "|".join(NAME_KEYS))


def _rename_strings(data, name):
    """An InfoPlist.strings with the app's name in it replaced, as the plist
    or the text it is; None when it names no app."""
    if data.startswith((b"bplist00", b"<?xml")):
        try:
            table = plistlib.loads(data)
        except Exception:
            return None
        keys = [k for k in NAME_KEYS if k in table] if isinstance(table, dict) else []
        table.update({k: name for k in keys}) if keys else None
        return plistlib.dumps(table, fmt=plistlib.FMT_BINARY) if keys else None
    encoding = next((e for mark, e in ((b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"), (b"\xef\xbb\xbf", "utf-8-sig"))
                     if data.startswith(mark)), "utf-8")
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError:
        return None
    quoted = '"%s"' % name.replace("\\", "\\\\").replace('"', '\\"')
    out, count = _NAME_LINE.subn(lambda m: m[1] + m[2] + m[1] + m[3] + quoted, text)
    return out.encode(encoding) if count else None


def _rename_translations(ipa, app, name):
    """Writes the name over the one in each translation, which the Home Screen
    shows ahead of the app's own; how many had one."""
    count = 0
    for path in [p for p in ipa.files if p.startswith(app + "/") and p.endswith(".lproj/InfoPlist.strings")
                 and p.count("/") == app.count("/") + 2]:
        new = _rename_strings(ipa.read(path), name)
        if new is not None:
            ipa.put(path, new, ipa.files[path].mode)
            count += 1
    # Newer builds can keep every language in one table.
    table = app + "/InfoPlist.loctable"
    if table in ipa.files:
        try:
            languages = plistlib.loads(ipa.read(table))
        except Exception:
            return count
        named = [v for v in languages.values() if isinstance(v, dict) and any(k in v for k in NAME_KEYS)]
        for strings in named:
            strings.update({k: name for k in NAME_KEYS if k in strings})
        if named:
            ipa.put(table, plistlib.dumps(languages, fmt=plistlib.FMT_BINARY), ipa.files[table].mode)
    else:
        named = []
    return count + len(named)


def _new_icon(ipa, app, info, kept):
    """The icon's files, and the keys that point at them. Its name matches
    nothing in the asset catalog, so iOS takes the files; the app's alternate
    icons stay."""
    for name, side in ICONS:
        data = kept.icon(side)
        if data is None:
            raise CustomizeError("The icon picked for it is gone. Pick it again.")
        ipa.put("%s/%s%s" % (app, ICON, name), data)
    phone, pad = [ICON + "60x60"], [ICON + "60x60", ICON + "76x76", ICON + "83.5x83.5"]
    for key, files in (("CFBundleIcons", phone), ("CFBundleIcons~ipad", pad)):
        icons = dict(info[key]) if isinstance(info.get(key), dict) else {}
        icons["CFBundlePrimaryIcon"] = {"CFBundleIconFiles": files, "CFBundleIconName": ICON}
        info[key] = icons


def merge_entitlements(base, extra, team):
    """`extra`'s entitlements over the profile's `base`, but for its App ID
    and team. A team in front of a value becomes this one: Xcode's
    $(AppIdentifierPrefix), or another team's, as in a file taken from someone
    else's app. One the profile doesn't grant stops the app installing, which
    is the user's to weigh."""
    def ours(v):
        if isinstance(v, str):
            for prefix in ("$(AppIdentifierPrefix)", "$(TeamIdentifierPrefix)"):
                v = v.replace(prefix, team + ".")
            return re.sub(r"^[A-Z0-9]{10}\.(?=.)", team + ".", v)
        if isinstance(v, list):
            return [ours(x) for x in v]
        return {k: ours(x) for k, x in v.items()} if isinstance(v, dict) else v

    return dict(base, **{k: ours(v) for k, v in extra.items() if k not in PROFILE_ONLY})


# ------------------------------------------------------ The Customize page

class Editor:
    """The Customize page's hand in an app.App. `key` says which app: "custom"
    (the IPA picked), or one of SideInstaller's builds, whose choices are kept
    apart from any other app's."""

    def __init__(self, app):
        self.app = app
        self.read = {}      # path -> (its size and time, contents)
        self.tweaks = {}    # path -> (its size and time, tweaks.summary, which unpacks it)
        self.words = {}     # key -> (which app, what its choices change), for the page's state

    def kept(self, key):
        """The choices `key` is installed with."""
        if key != catalog.CUSTOM:
            return of_app("", key)
        custom = self.app.i["custom"]
        if custom is None:
            raise CustomizeError("Choose an IPA first.")
        return of_app(custom["bundle_id"], custom["recognized"])

    def changed(self):
        """{key: what its choices change, in words}, for the page's state."""
        out = {}
        for key in catalog.all_keys():
            custom = self.app.i["custom"] if key == catalog.CUSTOM else None
            if key == catalog.CUSTOM and custom is None:
                continue
            its = custom and (custom["bundle_id"], custom["name"], custom["version"])
            if key not in self.words or self.words[key][0] != its:
                choices = self.kept(key).choices()
                if custom:
                    choices = resolved(choices, custom["name"], custom["bundle_id"], custom["version"])
                self.words[key] = its, in_words(choices)
            if self.words[key][1]:
                out[key] = self.words[key][1]
        return out

    def ipa(self, key):
        """The IPA `key` would be installed from, or else any copy of that
        build kept; None when there's none yet."""
        if key == catalog.CUSTOM:
            custom = self.app.i["custom"]
            return custom["path"] if custom and os.path.isfile(custom["path"]) else None
        c = self.app._choice()
        if c["build"] == key:
            path = catalog.kept_path(key, c["channel"], c["version"].version if c["version"] else None)
            if catalog.kept(path):
                return path
        return next((p for p, k in catalog.all_kept() if k["build"] == key), None)

    def contents(self, path):
        mark = os.stat(path).st_size, os.stat(path).st_mtime
        if self.read.get(path, (None,))[0] != mark:
            self.read = {path: (mark, contents(path))}
        return self.read[path][1]

    def open(self, key):
        """What the page shows: the app's own values and what's changed in it.
        With no IPA yet, only that (`missing`): siboot gets the build first
        (`fetch`)."""
        path = self.ipa(key)
        if path is None:
            return {"missing": True}
        return dict(self.now(key), contents=self.contents(path), file=os.path.basename(path),
                    icon_sides=[side for _, side in ICONS])

    def now(self, key):
        kept = self.kept(key)
        choices, icon = kept.choices(), kept.icon()
        found = []
        for name in choices["tweaks"]:
            try:
                found.append(dict(self.summary(name, kept.path("tweaks", _file_name(name))), name=name))
            except (OSError, bundle.BundleError) as e:
                found.append({"name": name, "error": str(e)})
        return {"choices": choices, "tweaks": found,
                "icon": "data:image/png;base64," + base64.b64encode(icon).decode() if icon else "",
                "entitlements": [[k, told(v)] for k, v in sorted((kept.entitlements() or {}).items())]}

    def summary(self, name, path):
        """What the tweak in the file at `path` does to an app, read once."""
        mark = os.stat(path).st_size, os.stat(path).st_mtime
        if self.tweaks.get(path, (None,))[0] != mark:
            with open(path, "rb") as f:
                self.tweaks[path] = mark, tweaks.summary(name, f.read())
        return self.tweaks[path][1]

    def _change(self, key, change):
        """Not while an install reads them."""
        with self.app.lock:
            if self.app.i["run"]["running"]:
                raise CustomizeError("Wait for the install to end first.")
            change(self.kept(key))
            self.words.pop(key, None)
        return self.now(key)

    def set(self, key, patch):
        """Changes some of the choices. The version is remembered with the one
        it replaces."""
        patch = {k: v for k, v in patch.items() if k in FIELDS and k not in ("icon", "entitlements", "version_of")}
        if patch.get("bundle_id") and not is_bundle_id(str(patch["bundle_id"]).strip()):
            raise CustomizeError("An identifier has only letters, digits, hyphens and dots.")
        path = self.ipa(key)
        if patch.get("version") and path:
            patch["version_of"] = self.contents(path)["version"]
        return self._change(key, lambda kept: kept.change(patch))

    def set_icon(self, key, pictures):
        """`pictures`: {side in pixels: a PNG in base64}, or none for the app's
        own icon."""
        try:
            data = {int(side): base64.b64decode(v, validate=True) for side, v in pictures.items()}
        except (ValueError, TypeError):
            raise CustomizeError("That picture couldn't be made into an icon.")
        return self._change(key, lambda kept: kept.set_icon(data))

    def set_entitlements(self, key, name, data):
        try:
            raw = base64.b64decode(data, validate=True)
        except (ValueError, TypeError):
            raise CustomizeError("The file wasn't received whole.")
        return self._change(key, lambda kept: kept.set_entitlements(_file_name(name) if name else "", raw))

    def add_tweak(self, key, name, path):
        """Refuses what's no tweak. It's read before the app is locked: a big
        package takes a while to unpack, and the page keeps asking for
        siboot's state."""
        name = _file_name(name)
        self.summary(name, path)
        read = self.tweaks.pop(path)

        def keep(kept):
            kept.add_tweak(name, path)
            self.tweaks[kept.path("tweaks", name)] = read       # moved there, it has the same size and time

        return self._change(key, keep)

    def reset(self, key):
        return self._change(key, lambda kept: kept.forget())

    def fetch(self, key):
        """Gets the build to customize, as an install would."""
        c = self.app._choice()
        if key == catalog.CUSTOM or c["build"] != key:
            raise CustomizeError("Pick it on the Install tab first.")
        self.app.get_build(key, c, self.app.this_ios()[0])
        return ""

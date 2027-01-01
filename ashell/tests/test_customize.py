"""Customize: load commands changed before signing, tweaks from every kind of
file, what an app is changed to, and where the choices are kept. Mach-Os and
packages are built here; Apple's own dyld ran the same edits on a Mac."""

import base64
import bz2
import gzip
import http.client
import io
import json
import lzma
import os
import plistlib
import struct
import sys
import tarfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from helpers import fat, identity, macho as plain_macho, make_ipa, rmtree, scratch  # noqa: E402

from siboot import app as app_mod, catalog, customize, deb, state, tweaks, web, zstd  # noqa: E402
from siboot.sign import bundle, codesign, macho  # noqa: E402

SYSTEM = "/usr/lib/libSystem.B.dylib"


def binary(loads=(SYSTEM,), rpaths=(), sdk=0x120000, cpu=macho.ARM64, sub=0, room=0x4000):
    """A thin arm64 Mach-O that loads `loads`, its first section at `room`."""
    m = bytearray(plain_macho(0x8000))
    extra = b"".join(macho._dylib(p) for p in loads) + b"".join(macho._named(macho.LC_RPATH, b"", p) for p in rpaths)
    extra += struct.pack("<IIIIII", macho.LC_BUILD_VERSION, 24, 2, 0x110000, sdk, 0)
    at = 32 + struct.unpack_from("<I", m, 20)[0]
    m[at:at + len(extra)] = extra
    m[at + len(extra):0x4000] = b"\0" * (0x4000 - at - len(extra))
    struct.pack_into("<II", m, 4, cpu, sub)
    struct.pack_into("<II", m, 16, 2 + len(loads) + len(rpaths) + 1, at - 32 + len(extra))
    struct.pack_into("<I", m, 104 + 48, room)
    return bytes(m)


def sdk_of(data):
    return next(struct.unpack_from("<I", c, 16)[0] >> 16 for cmd, c in macho.commands(data)
                if cmd == macho.LC_BUILD_VERSION)


def package(files, kind="gz", links=()):
    """A .deb whose data.tar has `files` ({path: bytes})."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for path, data in files.items():
            i = tarfile.TarInfo("./" + path)
            i.size = len(data)
            t.addfile(i, io.BytesIO(data))
        for path in links:
            i = tarfile.TarInfo("./" + path)
            i.type, i.linkname = tarfile.SYMTYPE, "/etc/passwd"
            t.addfile(i)
    tar = out.getvalue()
    packed = {"tar": lambda: tar, "gz": lambda: gzip.compress(tar), "xz": lambda: lzma.compress(tar),
              "lzma": lambda: lzma.compress(tar, lzma.FORMAT_ALONE), "bz2": lambda: bz2.compress(tar)}[kind]()
    name = "data.tar" + ("" if kind == "tar" else "." + kind)
    return archive([("debian-binary", b"2.0\n"), ("control.tar.gz", b"x"), (name, packed)])


def archive(members):
    return deb.MAGIC + b"".join(("%-16s%-12d%-6d%-6d%-8s%-10d`\n" % (n, 0, 0, 0, "100644", len(d))).encode() + d +
                                b"\n" * (len(d) % 2) for n, d in members)


def png(side):
    return customize.PNG + b"\0\0\0\rIHDR" + struct.pack(">II", side, side) + b"\x08\x06\0\0\0"


PICTURES = {str(side): base64.b64encode(png(side)).decode() for _, side in customize.ICONS}
APP = "Payload/A.app/"


def app_files(executable=None, info=None, more=()):
    """The files of an app with a framework, an extension and a translation."""
    base = {"CFBundleIdentifier": "com.a", "CFBundleExecutable": "A", "CFBundleName": "Ay",
            "CFBundleShortVersionString": "1.0", "MinimumOSVersion": "17.0"}
    return [(APP + "Info.plist", plistlib.dumps(dict(base, **(info or {}))), 0o644),
            (APP + "A", executable or binary(["@rpath/F.framework/F", "@rpath/Old.dylib", SYSTEM]), 0o755),
            (APP + "Frameworks/F.framework/Info.plist", plistlib.dumps({"CFBundleIdentifier": "f",
                                                                        "CFBundleExecutable": "F"}), 0o644),
            (APP + "Frameworks/F.framework/F", binary(), 0o755),
            (APP + "Frameworks/Old.dylib", binary(), 0o755),
            (APP + "PlugIns/E.appex/Info.plist", plistlib.dumps({
                "CFBundleIdentifier": "com.a.ext", "CFBundleExecutable": "E", "NSExtension": {
                    "NSExtensionFileProviderDocumentGroup": "group.com.a",
                    "NSExtensionAttributes": {"WKAppBundleIdentifier": "com.a.watch"}}}), 0o644),
            (APP + "PlugIns/E.appex/E", binary(), 0o755)] + list(more)


class LoadCommands(unittest.TestCase):
    def test_reads(self):
        m = binary(["@rpath/A.dylib", SYSTEM], ["@executable_path/Frameworks"])
        self.assertEqual(macho.dylibs(m), ["@rpath/A.dylib", SYSTEM])
        self.assertEqual(macho.rpaths(m), ["@executable_path/Frameworks"])
        for cut in (0, 8, 31, 200):
            self.assertEqual(macho.dylibs(m[:cut]), [])

    def test_adds_last_and_takes_out_the_last(self):
        m = binary(["@rpath/A.dylib", SYSTEM])
        head = codesign.head_of(m)
        with_tweak = macho.changed(head, len(m), rpath="@executable_path/Frameworks", add=["@rpath/T.dylib"])
        self.assertEqual(len(with_tweak), len(head))
        self.assertEqual(macho.dylibs(with_tweak), ["@rpath/A.dylib", SYSTEM, "@rpath/T.dylib"])
        self.assertEqual(macho.rpaths(with_tweak), ["@executable_path/Frameworks"])
        # The same again changes nothing.
        self.assertEqual(macho.changed(with_tweak, len(m), rpath="@executable_path/Frameworks",
                                       add=["@rpath/T.dylib"]), with_tweak)
        without = macho.changed(with_tweak, len(m), remove=["@rpath/T.dylib"])
        self.assertEqual(macho.dylibs(without), ["@rpath/A.dylib", SYSTEM])

    def test_one_from_the_middle_keeps_its_place(self):
        """Symbols are bound by a library's place in the load order. And dyld
        refuses a binary that names a library twice."""
        m = binary(["@rpath/One.dylib", "@rpath/A.dylib", "@rpath/Two.dylib", SYSTEM])
        out = macho.changed_file(m, remove=["@rpath/One.dylib", "@rpath/Two.dylib", "@rpath/NotThere.dylib"])
        self.assertEqual(macho.dylibs(out), ["/-", "@rpath/A.dylib", "/./-", SYSTEM])
        weak = [cmd for cmd, c in macho.commands(out) if cmd == macho.LC_LOAD_WEAK_DYLIB]
        self.assertEqual((len(weak), len(out)), (2, len(m)))
        again = macho.changed_file(out, remove=["@rpath/A.dylib"])
        self.assertEqual(macho.dylibs(again), ["/-", "/././-", "/./-", SYSTEM])

    def test_two_that_become_one_are_written_apart(self):
        m = binary(["/usr/lib/libsubstrate.dylib", "/usr/lib/libhooker.dylib", SYSTEM])
        out = macho.changed_file(m, repoint=lambda p: tweaks.SUBSTRATE if p != SYSTEM else None)
        self.assertEqual(macho.dylibs(out), [tweaks.SUBSTRATE, "@rpath/./CydiaSubstrate.framework/CydiaSubstrate",
                                             SYSTEM])

    def test_sdk_goes_up_only(self):
        self.assertEqual(sdk_of(macho.changed_file(binary(), sdk=26)), 26)
        self.assertEqual(sdk_of(macho.changed_file(binary(sdk=0x1B0000), sdk=26)), 27)

    def test_no_room(self):
        """Commands never grow into the first section, or over bytes that are
        something already."""
        tight = binary(room=32 + struct.unpack_from("<I", binary(), 20)[0] + 16)
        with self.assertRaisesRegex(macho.NoRoom, "A has no room left"):
            macho.changed_file(tight, "A", add=["@rpath/T.dylib"])
        used = bytearray(binary())
        used[32 + struct.unpack_from("<I", used, 20)[0] + 3] = 1
        with self.assertRaises(macho.NoRoom):
            macho.changed_file(bytes(used), add=["@rpath/T.dylib"])

    def test_every_slice_and_the_one_an_app_loads(self):
        m = binary()
        self.assertEqual(macho.dylibs(macho.changed_file(fat(m), add=["@rpath/T.dylib"])[0x4000:]),
                         [SYSTEM, "@rpath/T.dylib"])
        self.assertEqual(macho.arm64(m), m)
        self.assertEqual(macho.arm64(fat(m)), m)
        self.assertIsNone(macho.arm64(binary(sub=0x80000002)), "arm64e")
        self.assertIsNone(macho.arm64(b"not a Mach-O at all"))
        cut = bytearray(fat(m))
        struct.pack_into(">I", cut, 20, 1 << 30)        # a slice longer than the file
        self.assertIsNone(macho.arm64(bytes(cut)))


class Packages(unittest.TestCase):
    FILES = {"Library/MobileSubstrate/DynamicLibraries/T.dylib": b"dylib" * 3000, "usr/share/x": b""}

    def test_every_compression(self):
        for kind in ("tar", "gz", "xz", "lzma", "bz2"):
            self.assertEqual(deb.files(package(self.FILES, kind, ["usr/lib/link.dylib"])), self.FILES, kind)

    def test_leaves_out_what_climbs_out_and_what_macos_adds(self):
        more = dict(self.FILES, **{"../escape": b"x", "Library/._T.dylib": b"x"})
        self.assertEqual(deb.files(package(more)), self.FILES)

    def test_errors(self):
        for data, why in ((b"PK\x03\x04", "isn't a .deb"), (archive([("debian-binary", b"2.0\n")]), "no data.tar"),
                          (archive([("data.tar.rar", b"x")]), ".rar"), (package(self.FILES)[:300], "cut short"),
                          (archive([("data.tar.gz", gzip.compress(b"x" * 99)[:20])]), "cut short"),
                          (archive([("data.tar.gz", b"garbage")]), "couldn't be decompressed")):
            with self.assertRaisesRegex(deb.DebError, why):
                deb.files(data)

    def test_zstd(self):
        """What the zstd tool made: raw, repeated and compressed blocks, with
        its tables given and its own (levels 3 and 19)."""
        text = b"".join(b"tweak %d loads %d\n" % (n, n * n % 97) for n in range(400))
        for frame, whole in (("KLUv/SQAAQAAmenYUQ==", b""), ("KLUv/QRYCQAAeCMRBIM=", b"x")):
            self.assertEqual(zstd.decompress(base64.b64decode(frame)), whole)
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "tweak.zst"), "rb") as f:
            packed = f.read()
        self.assertEqual(zstd.decompress(packed), text)
        with self.assertRaises(zstd.ZstdError):
            zstd.decompress(packed[:-9])
        with self.assertRaises(zstd.ZstdError):
            zstd.decompress(packed, 100)
        with self.assertRaises(zstd.ZstdError):
            zstd.decompress(b"nothing")


class Tweaks(unittest.TestCase):
    ROOTLESS = "var/jb/Library/MobileSubstrate/DynamicLibraries/T.dylib"

    def open(self, files):
        self.dir = scratch("tweaks")
        self.addCleanup(rmtree, self.dir)
        path = os.path.join(self.dir, "a.ipa")
        make_ipa(path, files)
        return bundle.Ipa(path)

    def test_a_rootless_package(self):
        """Its tweak is loaded, its library comes along, both cut to arm64 and
        pointed inside the app; ElleKit is added once."""
        loads = ["/var/jb/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate", "/usr/lib/libhooker.dylib",
                 "/var/jb/usr/lib/libhelp.dylib", "/var/jb/usr/lib/libgone.dylib", SYSTEM]
        data = package({self.ROOTLESS: fat(binary(loads)), "var/jb/usr/lib/libhelp.dylib": binary(),
                        "var/jb/usr/lib/libsubstrate.dylib": binary(),
                        "var/jb/Library/Application Support/T/T.bundle/en.lproj/x.strings": b"strings"})
        self.assertEqual(tweaks.summary("t.deb", data), {"loads": ["T.dylib"], "libraries": 1, "substrate": True,
                                                         "missing": ["libgone.dylib"]})
        ipa = self.open(app_files())
        done = tweaks.inject(ipa, ipa.main_app(), [("t.deb", data)], True)
        self.assertIn("T.dylib loads /var/jb/usr/lib/libgone.dylib, which no tweak added", done)
        self.assertIn("added ElleKit as CydiaSubstrate.framework", done)
        frameworks = APP + "Frameworks/"
        its = ipa.files[frameworks + "T.dylib"].data
        self.assertTrue(codesign.is_thin(its))
        self.assertEqual(macho.dylibs(its), [
            tweaks.SUBSTRATE, "@rpath/./CydiaSubstrate.framework/CydiaSubstrate", "@rpath/libhelp.dylib",
            "/var/jb/usr/lib/libgone.dylib", SYSTEM])
        self.assertEqual(ipa.files[APP + "T.bundle/en.lproj/x.strings"].data, b"strings")
        self.assertNotIn(frameworks + "libsubstrate.dylib", ipa.files)
        for path in (APP + "A", APP + "PlugIns/E.appex/E"):
            self.assertEqual(macho.dylibs(ipa.files[path].data)[-1], "@rpath/T.dylib")
        self.assertIn("@executable_path/../../Frameworks", macho.rpaths(ipa.files[APP + "PlugIns/E.appex/E"].data))
        ellekit = next(b for b in ipa.bundles() if b.id == "com.evelyneee.ellekit")
        its = ipa.files[ellekit.dir + "/CydiaSubstrate"].data
        self.assertIsNotNone(macho.arm64(its))
        self.assertTrue(all(p.startswith(("/usr/lib/", "/System/")) for p in macho.dylibs(codesign.head_of(its))))
        self.assertIn(ellekit.dir + "/LICENSE.txt", ipa.files)

    def test_a_zipped_framework_and_a_library(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("dir/K.framework/Info.plist", plistlib.dumps({"CFBundleExecutable": "Kay"}))
            z.writestr("dir/K.framework/Kay", binary())
            z.writestr("dir/K.framework/res/lib.dylib", binary())
            z.writestr("__MACOSX/dir/K.framework/._Kay", b"\x00\x05\x16\x07")
            z.writestr("dir/L.dylib", binary())
        self.assertEqual(tweaks.summary("k.zip", out.getvalue())["loads"], ["K.framework", "L.dylib"])
        ipa = self.open(app_files())
        tweaks.inject(ipa, ipa.main_app(), [("k.zip", out.getvalue()), ("Plain", binary())], False)
        self.assertEqual(macho.dylibs(ipa.files[APP + "A"].data)[-3:],
                         ["@rpath/K.framework/Kay", "@rpath/L.dylib", "@rpath/Plain.dylib"])
        self.assertEqual(macho.dylibs(ipa.files[APP + "PlugIns/E.appex/E"].data), [SYSTEM])

    def test_what_is_no_tweak(self):
        for name, data, why in (("a.txt", b"text", "isn't a .deb"), ("a.deb", b"!<arch>\ncut", "no data.tar"),
                                ("a.deb", package({"usr/bin/x": b"x"}), "no tweak library"),
                                ("a.zip", b"PK\x03\x04cut", "can't be read"),
                                ("e.dylib", binary(sub=2), r"isn't built for this iPhone \(arm64\)")):
            with self.assertRaisesRegex(tweaks.TweakError, why):
                tweaks.summary(name, data)


class Case(unittest.TestCase):
    """An App with an IPA of its own as Custom."""

    def setUp(self):
        rmtree(state.home())
        os.makedirs(catalog.downloads_dir())
        self.siboot = app_mod.App()
        self.editor = self.siboot.customizer

    def custom(self, files):
        part = os.path.join(catalog.downloads_dir(), app_mod.CUSTOM_PART)
        make_ipa(part, files)
        self.siboot.set_custom(part)
        return self.siboot.i["custom"]["path"]

    def act(self, action, **r):
        return web.action(self.siboot, dict(r, action=action, app=r.get("app", "custom")), None)

    def pick(self, name, data):
        path = state.path("tweak.part")
        state.write_private(path, data)
        return self.editor.add_tweak("custom", name, path)


class Page(Case):
    def test_what_an_ipa_holds(self):
        icons = {"CFBundleIcons": {"CFBundlePrimaryIcon": {"CFBundleIconFiles": ["I60x60"], "CFBundleIconName": "I"},
                                   "CFBundleAlternateIcons": {"Dark": {"CFBundleIconFiles": ["D"]},
                                                              "Gone": {"CFBundleIconFiles": ["G"]}}},
                 "CFBundleURLTypes": [{}]}
        self.custom(app_files(info=icons, more=[(APP + "I60x60@2x.png", png(120), 0o644),
                                                (APP + "I60x60@3x.png", png(180) + b"bigger", 0o644),
                                                (APP + "D@3x.png", png(60), 0o644)]))
        c = self.act("customize")["contents"]
        shown = lambda data: "data:image/png;base64," + base64.b64encode(data).decode()
        self.assertEqual((c["name"], c["bundle_id"], c["version"], c["minimum_os"]), ("Ay", "com.a", "1.0", "17.0"))
        self.assertEqual((c["icon"], c["icons"]), (shown(png(180) + b"bigger"), [{"name": "Dark",
                                                                                 "icon": shown(png(60))}]))
        self.assertEqual([f["path"] for f in c["frameworks"]], ["Frameworks/F.framework", "Frameworks/Old.dylib"])
        self.assertEqual([f["path"] for f in c["plugins"]], ["PlugIns/E.appex"])
        self.assertEqual((c["dylibs"], c["system"], c["url_schemes"]),
                         (["@rpath/F.framework/F", "@rpath/Old.dylib"], 1, True))

    def test_an_installed_apps_own_icon(self):
        """My apps: the icon from the kept IPA (the smallest at least 120px),
        cached; the customized one over it; none remembered as none."""
        shown = lambda data: "data:image/png;base64," + base64.b64encode(data).decode()
        icons = {"CFBundleIcons": {"CFBundlePrimaryIcon": {"CFBundleIconFiles": ["I60x60"]}}}
        path = os.path.join(scratch("icon"), "A.ipa")
        make_ipa(path, app_files(info=icons, more=[(APP + "I60x60@2x.png", png(120), 0o644),
                                                    (APP + "I60x60@3x.png", png(180) + b"bigger", 0o644)]))
        self.assertEqual(customize.installed_icon("com.a.TEAM", path), shown(png(120)))
        os.remove(path)     # cached: the IPA itself isn't reopened
        self.assertEqual(customize.installed_icon("com.a.TEAM", path), shown(png(120)))
        customize.forget_installed_icon("com.a.TEAM")
        self.assertEqual(customize.installed_icon("com.a.TEAM", path), "")
        # What it was customized with wins over the IPA's own.
        make_ipa(path, app_files(info=icons, more=[(APP + "I60x60@2x.png", png(120), 0o644)]))
        customize.of_installed("com.a.TEAM").set_icon({side: png(side) + b"mine" for _, side in customize.ICONS})
        self.assertEqual(customize.installed_icon("com.a.TEAM", path), shown(png(120) + b"mine"))
        customize.of_installed("com.a.TEAM").forget()
        # No loose PNG icon (an asset catalog's alone): "" and remembered.
        make_ipa(path, app_files())
        self.assertEqual(customize.installed_icon("com.b.TEAM", path), "")
        os.remove(path)
        self.assertEqual(customize.installed_icon("com.b.TEAM", path), "")

    def test_cached_icons_never_pile_up(self):
        """One cached icon per app: a newer IPA's replaces the older copies
        instead of joining them, and a same-prefix app keeps its own."""
        icons = {"CFBundleIcons": {"CFBundlePrimaryIcon": {"CFBundleIconFiles": ["I60x60"]}}}
        path = os.path.join(scratch("icon-pile"), "A.ipa")
        folder = state.path("icons")
        os.makedirs(folder, exist_ok=True)
        stray = os.path.join(folder, "com.pile.TEAM-0123456789abcdef.png")
        neighbour = os.path.join(folder, "com.pile.TEAM-x-0123456789abcdef.png")
        for p in (stray, neighbour):
            with open(p, "wb") as f:
                f.write(png(120))
        make_ipa(path, app_files(info=icons, more=[(APP + "I60x60@2x.png", png(120), 0o644)]))
        self.assertTrue(customize.installed_icon("com.pile.TEAM", path))
        mine = [n for n in os.listdir(folder) if n.startswith("com.pile.TEAM-")]
        self.assertEqual(len(mine), 2)          # the current one, and the neighbour's
        self.assertFalse(os.path.exists(stray))
        self.assertTrue(os.path.exists(neighbour))
        # A newer copy again: still one of its own.
        make_ipa(path, app_files(info=icons, more=[(APP + "I60x60@2x.png", png(120) + b"new", 0o644)]))
        self.assertTrue(customize.installed_icon("com.pile.TEAM", path))
        mine = [n for n in os.listdir(folder)
                if n.startswith("com.pile.TEAM-") and n != os.path.basename(neighbour)]
        self.assertEqual(len(mine), 1)

    def test_choices_are_kept_for_the_app(self):
        """By its own identifier: a newer copy has them, but for the version
        set for the older one; another app doesn't."""
        self.custom(app_files())
        self.assertEqual(self.siboot.snapshot()["customized"], {})
        r = self.act("customize_set", choices={"name": "Bee", "version": "9", "removed": ["Frameworks/Old.dylib"],
                                               "nonsense": 1, "game_mode": "yes"})
        self.assertEqual((r["choices"]["name"], r["choices"]["version_of"], r["choices"]["game_mode"]),
                         ("Bee", "1.0", False))
        self.assertEqual(self.siboot.snapshot()["customized"], {"custom": "name, version, 1 left out"})
        self.custom(app_files(info={"CFBundleShortVersionString": "2.0"}))
        self.assertEqual(self.siboot.snapshot()["customized"], {"custom": "name, 1 left out"})
        self.custom(app_files(info={"CFBundleIdentifier": "com.b"}))
        self.assertEqual(self.siboot.snapshot()["customized"], {})
        self.custom(app_files())
        r = self.act("customize_reset")
        self.assertEqual(r["choices"], customize.clean({}))
        self.assertEqual(os.listdir(state.path("customize")), [])

    def test_what_is_refused(self):
        self.custom(app_files())
        for r, why in ((self.act("customize_set", choices={"bundle_id": "com.a b"}), "only letters"),
                       (self.act("customize_icon", pictures={"180": "bm90IGE="}), "couldn't be made into an icon"),
                       (self.act("customize_entitlements", name="x.plist", data="bm90IGE="), "isn't a list")):
            self.assertFalse(r["ok"])
            self.assertIn(why, r["message"])
        with self.siboot.lock:
            self.siboot.i["run"]["running"] = True
        self.assertIn("Wait for the install", self.act("customize_set", choices={"name": "x"})["message"])

    def test_icon_entitlements_and_tweaks(self):
        self.custom(app_files())
        self.assertTrue(self.act("customize_icon", pictures=PICTURES)["icon"].startswith("data:image/png"))
        extra = base64.b64encode(plistlib.dumps({"b": [1, 2], "a": True, "c": ["x", "y"]})).decode()
        r = self.act("customize_entitlements", name="Mine.entitlements", data=extra)
        self.assertEqual(r["entitlements"], [["a", "true"], ["b", "2 items"], ["c", "x, y"]])
        r = self.pick("../My tweak.dylib", binary())
        self.assertEqual([(t["name"], t["loads"]) for t in r["tweaks"]], [("My tweak.dylib", ["My tweak.dylib"])])
        self.pick("B.dylib", binary())
        self.assertEqual(self.siboot.snapshot()["customized"], {"custom": "icon, 2 tweaks, entitlements"})
        # In the order asked for, then without one: its file goes.
        self.act("customize_set", choices={"tweaks": ["B.dylib", "My tweak.dylib"]})
        self.assertEqual([n for n, _ in self.editor.kept("custom").tweaks()], ["B.dylib", "My tweak.dylib"])
        self.act("customize_set", choices={"tweaks": ["B.dylib"]})
        self.assertEqual(os.listdir(self.editor.kept("custom").path("tweaks")), ["B.dylib"])
        with self.assertRaises(tweaks.TweakError):
            self.pick("no.dylib", b"no library")
        r = self.act("customize_icon", pictures={})
        self.assertEqual((r["icon"], r["choices"]["icon"]), ("", False))
        r = self.act("customize_entitlements", name="", data="")
        self.assertEqual((r["entitlements"], r["choices"]["entitlements"]), ([], ""))

    def test_a_build_has_its_own(self):
        """One of SideInstaller's builds is got first, and what's changed in it
        is for it alone, also when it comes as a file."""
        self.siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        self.assertEqual(self.act("customize", app="sidestore"), {"ok": True, "missing": True})
        self.assertNotIn("sidestore", self.siboot.snapshot()["customizable"])
        path = catalog.kept_path(catalog.SIDESTORE, catalog.STABLE)
        store = app_files(info={"CFBundleIdentifier": "com.SideStore.SideStore"})
        make_ipa(path, store)
        catalog.keep_info(path, {"build": "sidestore", "channel": "stable", "size": os.path.getsize(path)})
        self.assertIn("sidestore", self.siboot.snapshot()["customizable"])
        # A kept copy of another channel isn't the package picked: no button.
        self.siboot.choose_build(catalog.SIDESTORE, catalog.NIGHTLY)
        self.assertNotIn("sidestore", self.siboot.snapshot()["customizable"])
        self.siboot.choose_build(catalog.SIDESTORE, catalog.STABLE)
        self.assertIn("sidestore", self.siboot.snapshot()["customizable"])
        self.assertEqual(self.act("customize", app="sidestore")["contents"]["name"], "Ay")
        self.act("customize_set", app="sidestore", choices={"name": "Store"})
        self.assertEqual(self.siboot.snapshot()["customized"], {"sidestore": "name"})
        self.custom(store)
        self.assertEqual(self.siboot.snapshot()["customized"], {"sidestore": "name", "custom": "name"})
        self.assertIn("custom", self.siboot.snapshot()["customizable"])

    def test_a_tweak_is_sent_like_an_ipa(self):
        self.custom(app_files())
        page = web.Web(self.siboot, 0, "k" * 32, lambda: None)
        page.start()
        self.addCleanup(page.stop)
        page.port = page.server.server_address[1]
        answers = []
        for query, data in (("app=custom&name=T%20one.dylib", binary()), ("app=custom&name=x", b"nothing")):
            c = http.client.HTTPConnection("127.0.0.1", page.port, timeout=10)
            c.request("POST", "/%s/api/tweak?%s" % (page.key, query), data)
            answers.append(json.loads(c.getresponse().read()))
            c.close()
        self.assertEqual([t["name"] for t in answers[0]["tweaks"]], ["T one.dylib"])
        self.assertEqual((answers[1]["ok"], "isn't a .deb" in answers[1]["message"]), (False, True))
        self.assertFalse(os.path.exists(state.path("tweak.part")))


class Signed(Case):
    """The whole way: changed, signed, and read back."""

    @classmethod
    def setUpClass(cls):
        cls.id, _, _ = identity()

    def sign(self, path, kept):
        ipa = bundle.Ipa(path)
        done, extra = customize.apply(ipa, kept)
        main = ipa.main_app()
        plan = bundle.Plan(self.id, {b.dir: bundle.Signing(b.id, b"p", {"application-identifier": b.id})
                                     for b in ipa.bundles() if b.kind != bundle.FRAMEWORK})
        out = os.path.join(state.home(), "out.ipa")
        ipa.write(bundle.sign(ipa, plan, out))
        with zipfile.ZipFile(out) as z:
            self.assertIsNone(z.testzip())
            return done, extra, main, {n: z.read(n) for n in z.namelist()}

    def test_everything_at_once(self):
        strings = '"CFBundleDisplayName" = "Ah";\nCFBundleName = Ah;\n"Other" = "x";\n'
        path = self.custom(app_files(info={"UISupportedDevices": ["iPhone1,1"], "CFBundleURLTypes": [{}],
                                           "CFBundleIcons": {"CFBundleAlternateIcons": {"D": {}}}}, more=[
            (APP + "it.lproj/InfoPlist.strings", strings.encode("utf-16"), 0o644),
            (APP + "fr.lproj/InfoPlist.strings", plistlib.dumps({"CFBundleName": "Eh"}, fmt=plistlib.FMT_BINARY), 0o644),
            (APP + "InfoPlist.loctable", plistlib.dumps({"de": {"CFBundleDisplayName": "Oh"}, "LocProvenance": {}}), 0o644),
            (APP + "sub/InfoPlist.strings", b'"CFBundleName" = "stays";', 0o644)]))
        self.act("customize_icon", pictures=PICTURES)
        self.pick("T.dylib", binary(["/usr/lib/libsubstrate.dylib", SYSTEM]))
        self.act("customize_set", choices={
            "name": 'New "one"', "bundle_id": "net.b", "version": "9.9", "removed": ["Frameworks/Old.dylib", "../x"],
            "removed_dylibs": ["@rpath/Old.dylib"], "appearance": "Dark", "minimum_os": "15.0", "files_access": True,
            "document_browser": True, "promotion": True, "game_mode": True, "full_screen": True,
            "no_url_schemes": True, "liquid_glass": "on", "into_extensions": True})
        done, _, main, files = self.sign(path, self.editor.kept("custom"))
        self.assertEqual((main.name, main.id, main.version), ('New "one"', "net.b", "9.9"))
        info = plistlib.loads(files[APP + "Info.plist"])
        for key, value in {"CFBundleName": 'New "one"', "CFBundleVersion": "9.9", "UIUserInterfaceStyle": "Dark",
                           "MinimumOSVersion": "15.0", "UIFileSharingEnabled": True, "GCSupportsGameMode": True,
                           "LSSupportsOpeningDocumentsInPlace": True, "UISupportsDocumentBrowser": True,
                           "CADisableMinimumFrameDurationOnPhone": True, "UIRequiresFullScreen": True,
                           "UIDesignRequiresCompatibility": False}.items():
            self.assertEqual(info[key], value, key)
        self.assertNotIn("CFBundleURLTypes", info)
        self.assertNotIn("UISupportedDevices", info)
        self.assertEqual(info["CFBundleIcons"], {"CFBundleAlternateIcons": {"D": {}}, "CFBundlePrimaryIcon": {
            "CFBundleIconFiles": ["SibootIcon60x60"], "CFBundleIconName": "SibootIcon"}})
        self.assertEqual(files[APP + "SibootIcon60x60@3x.png"], png(180))
        extension = plistlib.loads(files[APP + "PlugIns/E.appex/Info.plist"])
        self.assertEqual((extension["CFBundleIdentifier"], extension["NSExtension"]), ("net.b.ext", {
            "NSExtensionFileProviderDocumentGroup": "group.net.b",
            "NSExtensionAttributes": {"WKAppBundleIdentifier": "net.b.watch"}}))
        self.assertEqual(files[APP + "it.lproj/InfoPlist.strings"].decode("utf-16"), strings.replace(
            '"Ah"', '"New \\"one\\""').replace("= Ah", '= "New \\"one\\""'))
        self.assertEqual(plistlib.loads(files[APP + "fr.lproj/InfoPlist.strings"]), {"CFBundleName": 'New "one"'})
        self.assertEqual(plistlib.loads(files[APP + "InfoPlist.loctable"])["de"], {"CFBundleDisplayName": 'New "one"'})
        self.assertEqual(files[APP + "sub/InfoPlist.strings"], b'"CFBundleName" = "stays";')
        self.assertNotIn(APP + "Frameworks/Old.dylib", files)
        self.assertEqual(macho.dylibs(files[APP + "A"]), ["@rpath/F.framework/F", "/-", SYSTEM, "@rpath/T.dylib"])
        self.assertEqual(sdk_of(files[APP + "A"]), 26)
        self.assertEqual(macho.dylibs(files[APP + "PlugIns/E.appex/E"])[-1], "@rpath/T.dylib")
        self.assertIn(APP + "Frameworks/CydiaSubstrate.framework/_CodeSignature/CodeResources", files)
        self.assertIn("name written over 3 translations", done)
        # The code and what it loads are what was signed.
        thin = codesign.Thin(files[APP + "A"], len(files[APP + "A"]))
        self.assertEqual(sum(thin.signature[1:]), len(files[APP + "A"]))

    def test_an_app_with_nothing_changed_is_signed_as_it_is(self):
        path = self.custom(app_files(info={"UISupportedDevices": ["iPhone1,1"]}))
        self.act("customize_set", choices={"name": "Ay", "rename_translations": False})
        done, extra, main, files = self.sign(path, self.editor.kept("custom"))
        self.assertEqual((done, extra, main.name), ([], None, "Ay"))
        self.assertIn("UISupportedDevices", plistlib.loads(files[APP + "Info.plist"]))

    def test_a_refresh_signs_what_was_installed(self):
        """Whatever the page says since: the choices an app was installed with
        are kept by the identifier it has there."""
        self.custom(app_files())
        self.act("customize_set", choices={"name": "First"})
        self.pick("T.dylib", binary())
        self.editor.kept("custom").copy_to(customize.of_installed("com.a.TEAM"))
        self.act("customize_set", choices={"name": "Second", "tweaks": []})
        kept = customize.of_installed("com.a.TEAM")
        self.assertEqual((kept.choices()["name"], [n for n, _ in kept.tweaks()]), ("First", ["T.dylib"]))
        self.act("customize_reset")
        self.editor.kept("custom").copy_to(kept)
        self.assertFalse(os.path.exists(kept.folder))

    def test_entitlements_over_the_profiles(self):
        base = {"application-identifier": "TEAMID1234.com.a", "get-task-allow": True, "keychain-access-groups": ["x"]}
        extra = {"application-identifier": "ABCDE12345.com.b", "com.apple.developer.team-identifier": "ABCDE12345",
                 "keychain-access-groups": ["ABCDE12345.shared", "$(AppIdentifierPrefix)more"], "new": {"k": "ABCDE12345."}}
        self.assertEqual(customize.merge_entitlements(base, extra, "TEAMID1234"), {
            "application-identifier": "TEAMID1234.com.a", "get-task-allow": True, "new": {"k": "ABCDE12345."},
            "keychain-access-groups": ["TEAMID1234.shared", "TEAMID1234.more"]})


if __name__ == "__main__":
    unittest.main()

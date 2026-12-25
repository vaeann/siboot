"""An IPA: find the bundles, rewrite identifiers, embed profiles, sign
deepest-first, seal CodeResources, check the result, write the IPA. The
archive stays in its file: only what signing changes is in memory, and the
binaries not even that: each one is read from the archive as it is signed,
into the signed IPA (`Packing`)."""

import hashlib
import plistlib
import struct
import zipfile
import zlib

from . import codesign
from .zipwriter import ZipWriter


class BundleError(Exception):
    pass


class Entry:
    """`data`: the bytes signing needs (empty for a file only hashed, the
    first bytes of a thin Mach-O); `raw`: its ZipInfo in the original while
    unchanged (copied over as it was); `digests`: (SHA-1, SHA-256) once
    known; `streamed`: a thin Mach-O's size, signed straight from the
    archive; `written`: in the signed IPA already, with `signature`."""

    __slots__ = ("data", "mode", "symlink", "raw", "_digests", "streamed", "written", "signature")

    def __init__(self, data, mode, symlink=False, raw=None, digests=None, streamed=None):
        self.data, self.mode, self.symlink, self.raw = data, mode, symlink, raw
        self._digests, self.streamed, self.written, self.signature = digests, streamed, False, b""

    def digests(self):
        if self._digests is None:
            self._digests = (hashlib.sha1(self.data).digest(), hashlib.sha256(self.data).digest())
        return self._digests


APP, EXTENSION, FRAMEWORK = "app", "extension", "framework"


def bundle_kind(name):
    if name.endswith(".app"):
        return APP
    if name.endswith(".appex"):
        return EXTENSION
    if name.endswith(".framework"):
        return FRAMEWORK
    return None


class Bundle:
    def __init__(self, dir, kind, id, name, version, executable, info):
        self.dir, self.kind, self.id, self.name = dir, kind, id, name
        self.version, self.executable, self.info = version, executable, info

    def depth(self):
        return self.dir.count("/")


class Signing:
    """What the portal produced for one app or extension bundle."""

    def __init__(self, new_id, profile, entitlements):
        self.new_id, self.profile, self.entitlements = new_id, profile, entitlements


class Plan:
    """`bundles`: Signing by bundle dir (frameworks need none); `info_edits`:
    extra Info.plist keys by bundle dir (ALTAppGroups, ALTCertificateID…);
    `add_files`: [(path, bytes)] to add or replace."""

    def __init__(self, identity, bundles=None, info_edits=None, add_files=None):
        self.identity, self.bundles = identity, bundles or {}
        self.info_edits, self.add_files = info_edits or {}, add_files or []


def archive(path):
    """The IPA's zip directory. Python's zipfile looks for it in the last
    64 KB only, so a file that is no zip is refused at once."""
    try:
        return zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError, ValueError):
        raise BundleError("此文件不是 IPA。")


def _mode(info):
    mode = info.external_attr >> 16
    return mode if mode else 0o644


def _head(z, info):
    """An entry's first 4 bytes."""
    with z.open(info) as f:
        return f.read(4)


def _plist(data):
    try:
        v = plistlib.loads(data)
    except Exception:
        return None
    return v if isinstance(v, dict) else None


def names(path):
    with archive(path) as z:
        return z.namelist()


APPLE_DOUBLE = b"\x00\x05\x16\x07"


def watch_app(name):
    """The Apple Watch app a path in an IPA is in (`Payload/<App>.app/Watch/<Watch>.app/…`), else None."""
    parts = name.split("/")
    if len(parts) > 3 and parts[0] == "Payload" and parts[1].endswith(".app") and parts[2] == "Watch":
        return parts[3]
    return None


def macos_leftover(z, info):
    """Whether an archive entry is something macOS put beside the app's own
    files: anything under __MACOSX/, or an AppleDouble file (`._<name>`, a
    file's extended attributes, written beside it on a volume that has
    none). Nightflix's newest IPA has a Payload/._Nightflix.app file beside
    its app, the one difference from 3.0.0, which installs; the newest
    failed to install."""
    name = info.filename
    if name.startswith("__MACOSX/"):
        return True
    return name.rsplit("/", 1)[-1].startswith("._") and _head(z, info) == APPLE_DOUBLE


def extension_counts(file_names):
    """From an IPA's file names: how many bundles besides the app need an App
    ID of their own (its extensions; a Watch app is left out when it's
    signed), and how many of them Remove extensions takes out (the app's
    PlugIns/ and Extensions/)."""
    dirs = sorted({n[:-len("/Info.plist")] for n in file_names if n.endswith("/Info.plist")
                   and n.startswith("Payload/") and not watch_app(n)
                   and bundle_kind(n[:-len("/Info.plist")].rsplit("/", 1)[-1]) in (APP, EXTENSION)})
    main = next((d for d in dirs if d.count("/") == 1), None)
    if main is None:
        return 0, 0
    removable = sum(1 for d in dirs if d.startswith(main + "/PlugIns/") or d.startswith(main + "/Extensions/"))
    return len(dirs) - 1, removable


def _main_info_name(file_names):
    return next((n for n in file_names if n.startswith("Payload/") and n.endswith(".app/Info.plist")
                 and n.count("/") == 2), None)


class Peek:
    """`minimum_os`: the first iOS the app says it runs on ("" when it doesn't)."""

    def __init__(self, name, id, version, extensions, removable, minimum_os=""):
        self.name, self.id, self.version = name, id, version
        self.extensions, self.removable = extensions, removable
        self.minimum_os = minimum_os


def peek(path):
    """The app an IPA file holds, read without unpacking it."""
    with archive(path) as z:
        file_names = z.namelist()
        extensions, removable = extension_counts(file_names)
        name = _main_info_name(file_names)
        if name is None:
            raise BundleError("此 IPA 的 Payload/ 中没有应用。")
        info = _plist(z.read(name))
    if info is None:
        raise BundleError("无法读取应用的 Info.plist。")
    text = lambda k: info.get(k) if isinstance(info.get(k), str) else ""
    if not text("CFBundleIdentifier"):
        raise BundleError("应用没有包标识符（Bundle ID）。")
    shown = text("CFBundleDisplayName") or text("CFBundleName") or text("CFBundleExecutable")
    return Peek(shown, text("CFBundleIdentifier"), text("CFBundleShortVersionString"), extensions, removable,
                text("MinimumOSVersion"))


def jit_requests(path):
    """The kinds of JIT request in the code of the app an IPA holds
    (codesign.jit_requests over its executable's __TEXT, read a piece at a
    time), read once at the app's first JIT (device/jit.py `choose`); a fat
    executable's first slice. From siboot X."""
    found = set()
    with archive(path) as z:
        info_name = _main_info_name(z.namelist())
        if info_name is None:
            raise BundleError("此 IPA 的 Payload/ 中没有应用。")
        info = _plist(z.read(info_name)) or {}
        exe = info.get("CFBundleExecutable")
        try:
            member = z.getinfo(info_name[:-len("Info.plist")] + exe)
        except (KeyError, TypeError):
            raise BundleError("应用的可执行文件缺失。")
        with z.open(member) as f:
            first, length = codesign.read_exact(f, 4), member.file_size
            if first in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
                fat = first + codesign.read_exact(f, 4 + 20)
                if len(fat) < 28:
                    raise BundleError("应用的可执行文件被截断。")
                at, length = struct.unpack_from(">II", fat, 16)
                codesign.read_exact(f, at - 28)
                first = codesign.read_exact(f, 4)
            head = codesign.read_head(f, length, first)
            try:
                text = codesign.Thin(head, length).text
            except codesign.SignError as e:
                raise BundleError(str(e)) from e
            start, limit = text.fileoff, text.fileoff + text.filesize

            def scan(piece, at):
                lo, hi = max(start - at, 0), min(limit - at, len(piece))
                if lo < hi:
                    codesign.jit_requests(piece[lo:hi], found)

            scan(head, 0)
            at = len(head)
            while at < limit and len(found) < len(codesign.JIT_REQUESTS):
                piece = codesign.read_exact(f, min(1 << 20, limit - at))
                if not piece:
                    break
                scan(piece, at)
                at += len(piece)
    return found


def profile_plist(profile):
    """The plist inside a .mobileprovision (CMS-wrapped)."""
    start = profile.find(b"<?xml")
    end = profile.rfind(b"</plist>")
    if start < 0 or end < 0:
        raise BundleError("profile has no plist")
    d = _plist(profile[start:end + 8])
    if d is None:
        raise BundleError("profile plist is not a dictionary")
    return d


class _Sealing:
    """What is written into the signed IPA, hashed on its way when a parent
    bundle seals it."""

    def __init__(self, out, sealed):
        self.out = out
        self.hashes = (hashlib.sha1(), hashlib.sha256()) if sealed else None

    def write(self, data):
        self.out.write(data)
        if self.hashes:
            self.hashes[0].update(data)
            self.hashes[1].update(data)


class Packing:
    """A signed IPA being written: its binaries as they are signed (`sign`),
    then the rest (`Ipa.write`)."""

    def __init__(self, out_path, source_path):
        self.reader = zipfile.ZipFile(source_path)
        self.source = open(source_path, "rb")
        self.zip = ZipWriter(out_path)

    def close(self):
        self.zip.abort()
        self.reader.close()
        self.source.close()


class Ipa:
    def __init__(self, path, progress=lambda done, total: None):
        """Reads the IPA at `path`. Only what signing changes or reads is kept
        in memory (plists, profiles, symlinks, fat binaries); a thin binary
        only by its first bytes, read whole as it is signed; every other file
        is hashed as it is read and later copied from the file as it was, so a
        big app needs neither its size nor its unpacked size in memory.
        `progress` gets the compressed bytes done and their total. The file
        must stay as it is until the IPA is written.

        Left out, so neither signed nor written: what macOS added to the
        archive (`macos_leftover`; counted in `leftovers`), and the app's
        Apple Watch app (named in `watch_apps`). A sideloaded app can't put
        its Watch app on the Watch (the profile lists only this iPhone), and
        the Watch app still names the app's old identifier
        (WKCompanionAppBundleIdentifier), which installd checks: IPAs with
        one failed until it was deleted by hand."""
        self.path = path
        self.files = {}
        self.order = []
        self.leftovers = 0
        self.watch_apps = []
        z = archive(path)
        try:
            infos = []
            for info in z.infolist():
                if info.is_dir():
                    continue
                name = info.filename
                if name.startswith("/") or ".." in name.split("/"):
                    raise BundleError("IPA 中有不安全的路径：%s" % name)
                if macos_leftover(z, info):
                    self.leftovers += 1
                    continue
                watch = watch_app(name)
                if watch:
                    if watch not in self.watch_apps:
                        self.watch_apps.append(watch)
                    continue
                infos.append(info)
                self.order.append(name)
            total = sum(i.compress_size for i in infos) or 1
            done = 0
            for info in infos:
                self.files[info.filename] = self._read_entry(z, info)
                done += info.compress_size
                progress(done, total)
        except (zipfile.BadZipFile, OSError, EOFError, zlib.error) as e:
            raise BundleError("无法读取 IPA：%s" % e)
        finally:
            z.close()

    @staticmethod
    def _read_entry(z, info):
        """One entry of the archive: kept whole when signing needs its bytes,
        else only hashed."""
        mode = _mode(info)
        symlink = mode & 0o170000 == 0o120000
        with z.open(info) as f:
            head = codesign.read_exact(f, 4)
            if not symlink and codesign.is_thin(head):
                first = codesign.read_head(f, info.file_size, head)
                return Entry(first, mode, raw=info, streamed=info.file_size)
            name = info.filename
            if symlink or codesign.is_macho(head) or name.endswith((".plist", ".mobileprovision")):
                return Entry(head + f.read(), mode, symlink, raw=info)
            sha1, sha256 = hashlib.sha1(head), hashlib.sha256(head)
            while True:
                piece = f.read(1 << 20)
                if not piece:
                    break
                sha1.update(piece)
                sha256.update(piece)
        return Entry(b"", mode, raw=info, digests=(sha1.digest(), sha256.digest()))

    def bundles(self):
        dirs = []
        for path in self.files:
            parts = path.split("/")
            for i in range(1, len(parts)):
                if bundle_kind(parts[i - 1]):
                    prefix = "/".join(parts[:i])
                    if prefix not in dirs:
                        dirs.append(prefix)
        out = []
        for d in sorted(dirs):
            entry = self.files.get(d + "/Info.plist")
            info = _plist(entry.data) if entry else None
            if info is None:
                continue
            text = lambda k: info.get(k) if isinstance(info.get(k), str) else ""
            executable = text("CFBundleExecutable")
            if not executable or d + "/" + executable not in self.files:
                continue
            out.append(Bundle(d, bundle_kind(d.rsplit("/", 1)[-1]), text("CFBundleIdentifier"),
                              text("CFBundleDisplayName") or text("CFBundleName") or executable,
                              text("CFBundleShortVersionString"), executable, info))
        if not any(b.kind == APP and b.dir.startswith("Payload/") and b.depth() == 1 for b in out):
            raise BundleError("在 Payload/ 中未找到应用")
        return out

    def main_app(self):
        return next(b for b in self.bundles() if b.kind == APP and b.depth() == 1)

    def put(self, path, data, mode=0o644, hashed=False):
        if path not in self.files:
            self.order.append(path)
        e = Entry(data, mode)
        if hashed:
            e.digests()
        self.files[path] = e

    def write_info(self, d, info):
        path = d + "/Info.plist"
        old = self.files.get(path)
        binary = bool(old and old.data.startswith(b"bplist00"))
        data = plistlib.dumps(info, fmt=plistlib.FMT_BINARY if binary else plistlib.FMT_XML)
        self.put(path, data, old.mode if old else 0o644)

    def code_resources(self, d, executable):
        prefix = d + "/"
        files, files2 = {}, {}
        for path in sorted(p for p in self.files if p.startswith(prefix)):
            entry = self.files[path]
            rel = path[len(prefix):]
            if rel.startswith("_CodeSignature/") or rel == executable:
                continue
            name = rel.rsplit("/", 1)[-1]
            omit_both = name == ".DS_Store" or rel.endswith(".lproj/locversion.plist")
            omit_v2 = rel in ("Info.plist", "PkgInfo")
            if entry.symlink:
                if not omit_v2 and not omit_both:
                    files2[rel] = {"symlink": entry.data.decode("utf-8", "replace")}
                continue
            if entry.streamed is not None and not entry.written:
                raise BundleError("%s is sealed before it is signed" % path)
            sha1, sha256 = entry.digests()
            if not omit_both:
                files[rel] = sha1
                if not omit_v2:
                    files2[rel] = {"hash2": sha256}
        t = True
        rules = {"^.*": t, "^.*\\.lproj/": {"optional": t, "weight": 1000.0},
                 "^.*\\.lproj/locversion.plist$": {"omit": t, "weight": 1100.0},
                 "^Base\\.lproj/": {"weight": 1010.0}, "^version.plist$": t}
        rules2 = {".*\\.dSYM($|/)": {"weight": 11.0}, "^(.*/)?\\.DS_Store$": {"omit": t, "weight": 2000.0},
                  "^.*": t, "^.*\\.lproj/": {"optional": t, "weight": 1000.0},
                  "^.*\\.lproj/locversion.plist$": {"omit": t, "weight": 1100.0},
                  "^Base\\.lproj/": {"weight": 1010.0}, "^Info\\.plist$": {"omit": t, "weight": 20.0},
                  "^PkgInfo$": {"omit": t, "weight": 20.0}, "^embedded\\.provisionprofile$": {"weight": 20.0},
                  "^version\\.plist$": {"weight": 20.0}}
        return codesign.plist_xml({"files": files, "files2": files2, "rules": rules, "rules2": rules2})

    def _sign_entry(self, packing, path, target, identity, sealed):
        """Signs the Mach-O at `path`: a thin one straight from the archive
        into the signed IPA (inflated, hashed and compressed on its way, never
        whole in memory), a fat one in memory. `sealed`: a parent bundle seals
        it, so its digests are kept."""
        entry = self.files[path]
        if entry.written:
            raise BundleError("signed twice")
        if entry.raw is None or entry.streamed is None:
            signed = codesign.sign_macho(entry.data, target, identity)
            self.put(path, signed, entry.mode, hashed=sealed)
            return
        with packing.reader.open(entry.raw) as f:
            out = packing.zip.start(path, entry.mode)
            to = _Sealing(out, sealed)
            signature = codesign.sign_thin(f, entry.streamed, target, identity, to)
            out.close()
            # What is left (an old signature) is read too: the archive's
            # checksum is checked at its end.
            while f.read(1 << 20):
                pass
        entry.raw, entry.written, entry.signature, entry.data = None, True, signature, b""
        if to.hashes:
            entry._digests = (to.hashes[0].digest(), to.hashes[1].digest())

    def write(self, packing):
        """Ends the signed IPA `sign` started: every entry not in it yet, in
        the archive's order; its size. Unchanged entries are copied over
        compressed as they were, new ones compressed (deflate, level 1)."""
        try:
            for path in self.order:
                entry = self.files.get(path)
                if entry is None or entry.written:
                    continue
                if entry.raw is not None:
                    packing.zip.copy_raw(packing.source, entry.raw)
                elif entry.symlink:
                    packing.zip.symlink(path, entry.data.decode("utf-8", "replace"))
                else:
                    packing.zip.add(path, entry.data, entry.mode)
            return packing.zip.finish()
        finally:
            packing.reader.close()
            packing.source.close()


def sign(ipa, plan, out_path, progress=lambda done, total: None):
    """Signs every bundle in `ipa` according to `plan`, then self-checks. The
    signed IPA is started at `out_path` with the binaries, written as they are
    signed; `Ipa.write` ends it (or Packing.close drops it)."""
    packing = Packing(out_path, ipa.path)
    try:
        _sign(ipa, plan, packing, progress)
    except BaseException:
        packing.close()
        raise
    return packing


def _sign(ipa, plan, packing, progress):
    for path, data in plan.add_files:
        ipa.put(path, data)
    bundles = ipa.bundles()
    # Identifier rewrites and Info.plist edits first: parents seal children.
    for b in bundles:
        info = dict(b.info)
        changed = False
        s = plan.bundles.get(b.dir)
        if s and b.id != s.new_id:
            info["CFBundleIdentifier"] = s.new_id
            tasks = info.get("BGTaskSchedulerPermittedIdentifiers")
            if isinstance(tasks, list):
                info["BGTaskSchedulerPermittedIdentifiers"] = [
                    t.replace(b.id, s.new_id, 1) if isinstance(t, str) else t for t in tasks]
            b.id = s.new_id
            changed = True
        edits = plan.info_edits.get(b.dir)
        if edits:
            info.update(edits)
            changed = True
        if changed:
            ipa.write_info(b.dir, info)
            b.info = info
    missing = next((b for b in bundles if b.kind != FRAMEWORK and b.dir not in plan.bundles), None)
    if missing:
        raise BundleError("未为 %s（%s）准备描述文件" % (missing.name, missing.id))
    dirs = [b.dir for b in bundles]
    total, done = len(bundles), 0
    # Deepest first (parents seal their children), a depth at a time: the
    # bundles of one depth never contain one another.
    for depth in sorted({b.depth() for b in bundles}, reverse=True):
        level = [b for b in bundles if b.depth() == depth]
        for b in level:
            s = plan.bundles.get(b.dir)
            if s:
                ipa.put(b.dir + "/embedded.mobileprovision", s.profile)
        # Loose Mach-O files (dylibs, helpers) of these bundles.
        loose = []
        for b in level:
            prefix = b.dir + "/"
            main = prefix + b.executable
            nested = [d + "/" for d in dirs if d.startswith(prefix)]
            for p in sorted(p for p in ipa.files if p.startswith(prefix)):
                e = ipa.files[p]
                if p != main and not e.symlink and not any(p.startswith(n) for n in nested) and \
                        codesign.is_macho(e.data):
                    loose.append(p)
        for path in loose:
            name = path.rsplit("/", 1)[-1]
            uuid = codesign.macho_uuid(ipa.files[path].data)
            target = codesign.Target("%s-%s" % (name, uuid) if uuid else name)
            try:
                ipa._sign_entry(packing, path, target, plan.identity, True)
            except (codesign.SignError, BundleError) as e:
                raise BundleError("%s: %s" % (path, e))
        # Each bundle's seal, then its executable (the app's own is sealed by
        # no one: not hashed).
        for b in level:
            resources = ipa.code_resources(b.dir, b.executable)
            info = ipa.files.get(b.dir + "/Info.plist")
            s = plan.bundles.get(b.dir)
            target = codesign.Target(b.id, s.entitlements if s else None, info.data if info else None, resources)
            main = b.dir + "/" + b.executable
            try:
                ipa._sign_entry(packing, main, target, plan.identity, depth > 1)
            except (codesign.SignError, BundleError) as e:
                raise BundleError("%s: %s" % (main, e))
            path = b.dir + "/_CodeSignature/CodeResources"
            old = ipa.files.get(path)
            ipa.put(path, resources, old.mode if old else 0o644, hashed=True)
        done += len(level)
        progress(done, total)
    verify(ipa)


def _thin_arm64(data):
    if data[:4] == codesign.THIN:
        return data
    if data[:4] != b"\xca\xfe\xba\xbe":
        return None
    for i in range(int.from_bytes(data[4:8], "big")):
        b = 8 + i * 20
        if int.from_bytes(data[b:b + 4], "big") == 0x0100000C:
            off, size = int.from_bytes(data[b + 8:b + 12], "big"), int.from_bytes(data[b + 12:b + 16], "big")
            return data[off:off + size]
    return None


def _code_directory_in(sb):
    """The CodeDirectory in a signature (SuperBlob)."""
    be = lambda o: int.from_bytes(sb[o:o + 4], "big") if o + 4 <= len(sb) else None
    count = be(8)
    for i in range(count or 0):
        if be(12 + i * 8) == 0:
            at = be(16 + i * 8)
            size = be(at + 4) if at is not None else None
            return sb[at:at + size] if size else None
    return None


def _code_directory_of(m):
    le = lambda o: int.from_bytes(m[o:o + 4], "little")
    off = 32
    for _ in range(le(16)):
        if le(off) == codesign.LC_CODE_SIGNATURE:
            dataoff, size = le(off + 8), le(off + 12)
            return _code_directory_in(m[dataoff:dataoff + size])
        off += le(off + 4)
    return None


def verify(ipa):
    """Checks the Info.plist and CodeResources slots of each main executable
    against the final bytes: a bundle edited after it was signed fails here,
    before an install. (Page hashes are not hashed a second time: on a big app
    that doubled the signing time.)"""
    for b in ipa.bundles():
        main = b.dir + "/" + b.executable
        entry = ipa.files[main]
        if entry.written:
            cd = _code_directory_in(entry.signature)
        else:
            thin = _thin_arm64(entry.data)
            if thin is None:
                raise BundleError("%s：没有 arm64 切片" % main)
            cd = _code_directory_of(thin)
        if not cd:
            raise BundleError("%s: no CodeDirectory" % main)
        hash_off, special = int.from_bytes(cd[16:20], "big"), int.from_bytes(cd[24:28], "big")
        slot = lambda n: cd[hash_off - n * 32:hash_off - n * 32 + 32] if n <= special else None
        info = ipa.files.get(b.dir + "/Info.plist")
        if slot(1) and info and hashlib.sha256(info.data).digest() != slot(1):
            raise BundleError("%s: Info.plist slot mismatch" % main)
        res = ipa.files.get(b.dir + "/_CodeSignature/CodeResources")
        if slot(3) and res and hashlib.sha256(res.data).digest() != slot(3):
            raise BundleError("%s: CodeResources slot mismatch" % main)

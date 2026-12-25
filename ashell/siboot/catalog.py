"""What the Install tab installs, as SideInstaller has it
(`SideStoreDownloader.swift`): SideInstaller itself, SideStore,
LiveContainer + SideStore, LiveContainer on its own, Madeira and
AltStore, each from where
SideInstaller gets it, and an IPA of the user's (Custom).

* SideInstaller, SideStore and both LiveContainers: their GitHub
  releases' direct download links, the stable one read off the redirect
  GitHub answers `releases/latest/download/…` with (no API, which is
  rate-limited), the nightly from the fixed `nightly` tag. SideStore and
  LiveContainer come from vaeann's repositories (her builds); SideInstaller
  from FrizzleM's official one.
* Madeira: its releases from 0.2.0 on (the first with the self-refresh
  SideInstaller hands its sign-in to) are its stable channel; its nightly is
  the newest CI build of `main`, fetched through nightly.link and taken only
  when it is the zip GitHub recorded the SHA-256 of.
* AltStore: AltStore Classic from its own source (apps.altstore.io), the
  newest version from 2.3 on that runs on this iPhone's iOS, checked against
  the SHA-256 the source lists.

Every download is kept in ~/Documents/.siboot/downloads with what it is in a
JSON beside it: a later run asks only where the newest build is, and
downloads nothing while the kept file is it. Settings › Downloaded IPAs
lists them."""

import hashlib
import json
import os
import zipfile

from . import VERSION, http, state
from .log import line as log


class CatalogError(RuntimeError):
    pass


SIDEINSTALLER, SIDESTORE, LIVECONTAINER, LIVECONTAINER_ONLY, MADEIRA, ALTSTORE, CUSTOM = (
    "sideinstaller", "sidestore", "livecontainer", "livecontainer-only", "madeira", "altstore", "custom")
# The picker's order. LIVECONTAINER is LiveContainer with SideStore built
# in; LIVECONTAINER_ONLY is LiveContainer alone (same bundle identifier, so
# the two replace each other on the iPhone).
ALL = (SIDEINSTALLER, LIVECONTAINER, LIVECONTAINER_ONLY, SIDESTORE, MADEIRA, ALTSTORE, CUSTOM)
STABLE, NIGHTLY = "stable", "nightly"

# Its full name, and what the Install button and the steps call it.
NAMES = {SIDEINSTALLER: "SideInstaller", SIDESTORE: "SideStore", LIVECONTAINER: "LiveContainer + SideStore",
         LIVECONTAINER_ONLY: "LiveContainer", MADEIRA: "Madeira", ALTSTORE: "AltStore", CUSTOM: "自定义 .ipa"}
SHORT = dict(NAMES, **{LIVECONTAINER: "SS + LiveContainer"})
# GitHub "owner/repo" each comes from, and the release asset for the builds
# that name it the same every time.
MADEIRA_REPO = "willfaust/Madeira"
REPOS = {SIDEINSTALLER: "FrizzleM/SideInstaller", SIDESTORE: "vaeann/SideStore",
         LIVECONTAINER: "vaeann/LiveContainer", LIVECONTAINER_ONLY: "vaeann/LiveContainer",
         MADEIRA: MADEIRA_REPO}
ASSETS = {SIDEINSTALLER: "SideInstaller.ipa", SIDESTORE: "SideStore.ipa",
          LIVECONTAINER: "LiveContainer+SideStore.ipa", LIVECONTAINER_ONLY: "LiveContainer.ipa"}
# The bundle identifier each is published under, before signing appends the
# team; the URL scheme that opens it, for the finished install's button.
BUNDLE_IDS = {SIDEINSTALLER: "com.frizzlem.sideinstaller", SIDESTORE: "com.SideStore.SideStore",
              LIVECONTAINER: "com.kdt.livecontainer", LIVECONTAINER_ONLY: "com.kdt.livecontainer",
              MADEIRA: "com.willfaust.madeora", ALTSTORE: "com.rileytestut.AltStore"}
URL_SCHEMES = {SIDEINSTALLER: "sideinstaller://", SIDESTORE: "sidestore://", LIVECONTAINER: "livecontainer://",
               LIVECONTAINER_ONLY: "livecontainer://", ALTSTORE: "altstore-classic://"}
# The start of every file a build is kept under.
STEMS = {SIDEINSTALLER: "SideInstaller", SIDESTORE: "SideStore", LIVECONTAINER: "LiveContainer+SideStore",
         LIVECONTAINER_ONLY: "LiveContainer", MADEIRA: "Madeira", ALTSTORE: "AltStore", CUSTOM: "Custom"}


# Madeira's nightly: what its CI uploads for every push to `main`; its
# releases before 0.2.0 predate the self-refresh.
MADEIRA_ARTIFACT = "Madeira-ipa"
MADEIRA_FIRST_STABLE = (0, 2, 0)

# AltStore Classic's source, and the oldest version offered: 2.3 is the first
# with a Remote AltServer, which refreshes apps without a computer.
ALTSTORE_SOURCE = "https://apps.altstore.io"
ALTSTORE_OLDEST = (2, 3, 0)


def from_key(key):
    return key if key in ALL else None


def channels(build, madeira_stable_released=False):
    """The channels the picker offers. Madeira's stable once a release from
    0.2.0 on is out."""
    if build in (SIDESTORE, LIVECONTAINER, LIVECONTAINER_ONLY):
        return [STABLE, NIGHTLY]
    if build == MADEIRA:
        return [STABLE, NIGHTLY] if madeira_stable_released else [NIGHTLY]
    return [STABLE]


def minimum_ios(build):
    """The oldest iOS it runs on, when newer than siboot needs: Madeira's JIT
    helper needs iOS 26."""
    return 26 if build == MADEIRA else None


def recognize(bundle_id, sidestore_inside):
    """Which of SideInstaller's builds an IPA is, by its main app's bundle
    identifier and whether SideStore is built in: one brought as a custom
    IPA is set up just like the download."""
    def base(b):
        i = BUNDLE_IDS[b]
        return bundle_id == i or bundle_id.startswith(i + ".")
    if bundle_id.startswith("com.rileytestut.AltStore.Beta"):
        return None
    if base(ALTSTORE):
        return ALTSTORE
    if base(SIDESTORE):
        return SIDESTORE
    if base(LIVECONTAINER):
        return LIVECONTAINER if sidestore_inside else LIVECONTAINER_ONLY
    if base(MADEIRA):
        return MADEIRA
    if base(SIDEINSTALLER):
        return SIDEINSTALLER
    return None


class Release:
    """One build to install: where it downloads from, and what it is.
    `version`: what the picker and the log call it (a tag, "nightly", a
    commit); `key`: what the kept file is compared with (a tag, an upload's
    id, a SHA-256); `sha256`: the SHA-256 the file must have, when known
    beforehand; `zipped`: a CI build, a zip holding the IPA; `date`."""

    def __init__(self, version, url, key, sha256=None, zipped=False, date=""):
        self.version, self.url, self.key, self.sha256, self.zipped, self.date = (
            version, url, key, sha256, zipped, date)

    def json(self):
        return {"version": self.version, "url": self.url, "key": self.key, "sha256": self.sha256,
                "zipped": self.zipped, "date": self.date}

    def __eq__(self, other):
        return isinstance(other, Release) and self.json() == other.json()


def downloads_dir():
    return state.path("downloads")


def kept_path(build, channel, picked=None):
    """Where `build` on `channel` is kept; `picked` names a version picked
    under Advanced (kept apart from the newest)."""
    suffix = "-nightly" if channel == NIGHTLY else ""
    if picked:
        name = "%s%s (%s).ipa" % (STEMS[build], suffix, picked.replace("/", "-").replace(" ", "-"))
    else:
        name = "%s%s.ipa" % (STEMS[build], suffix)
    return os.path.join(downloads_dir(), name)


def _info_path(ipa):
    return ipa[:-len(".ipa")] + ".json" if ipa.endswith(".ipa") else ipa + ".json"


def kept(ipa):
    """What is kept at `ipa` ({build, channel, version, key, size, sha256}),
    while the file is still whole."""
    try:
        with open(_info_path(ipa), "rb") as f:
            k = json.load(f)
        if isinstance(k, dict) and os.path.getsize(ipa) == k.get("size"):
            return k
    except (OSError, ValueError):
        pass
    return None


def all_kept():
    """Every kept download, for Settings › Downloaded IPAs: (path, kept)."""
    try:
        names = sorted(os.listdir(downloads_dir()))
    except OSError:
        return []
    out = []
    for n in names:
        if n.endswith(".ipa"):
            p = os.path.join(downloads_dir(), n)
            k = kept(p)
            if k and k.get("build") in ALL:
                out.append((p, k))
    return out


def delete_kept(name):
    """Deletes a kept download by its file name."""
    if "/" in name or not name.endswith(".ipa"):
        raise CatalogError("这不是 siboot V 保留的下载文件。")
    p = os.path.join(downloads_dir(), name)
    try:
        os.remove(p)
    except OSError as e:
        raise CatalogError("无法删除 %s：%s" % (name, e.strerror or e))
    try:
        os.remove(_info_path(p))
    except OSError:
        pass


def client(timeout):
    return http.Client(timeout=timeout, user_agent="siboot/%s" % VERSION)


def host_of(url):
    rest = url.split("://", 1)[1] if "://" in url else url
    for sep in "/:?":
        rest = rest.split(sep, 1)[0]
    return rest or url


def redirect_of(url):
    """Where a request for `url` is redirected to, without following it."""
    try:
        r = client(20).head(url, follow=False)
        r.read()
    except http.HttpError as e:
        if e.timeout:
            raise CatalogError("GitHub 在 20 秒内没有响应，就像在被屏蔽的地区一样（%s）" % e)
        raise CatalogError(str(e))
    location = r.headers.get("Location")
    if r.status in (301, 302, 303, 307, 308) and location:
        return "https://github.com" + location if location.startswith("/") else location
    if r.status == 404:
        raise CatalogError("%s 不存在（HTTP 404）" % url)
    raise CatalogError("%s 返回了 HTTP %d，而不是重定向" % (url, r.status))


def tag_of(url):
    """"v2.2.0" in ".../releases/download/v2.2.0/X.ipa" or ".../releases/tag/v2.2.0"."""
    path = url.split("?")[0].split("#")[0]
    parts = path.split("/")
    at = max((i for i, p in enumerate(parts) if p in ("download", "tag")), default=None)
    if at is None or at == 0 or parts[at - 1] != "releases" or at + 1 >= len(parts) or not parts[at + 1]:
        return None
    return parts[at + 1]


def upload_id(location):
    """The id of an upload in GitHub's release storage, which a fixed tag's
    newest asset is told apart by."""
    return location.split("?")[0].rsplit("/", 1)[-1]


def version_numbers(text):
    """"1.2.3" as numbers; the leading numbers of a version that says more."""
    core = text.strip().lstrip("v")
    for sep in "-+ ":
        core = core.split(sep, 1)[0]
    out = []
    for part in core.split("."):
        digits = ""
        for c in part:
            if not c.isdigit():
                break
            digits += c
        if not digits:
            break
        out.append(int(digits))
    return out


def at_least(version, minimum):
    for i in range(max(len(version), len(minimum))):
        have = version[i] if i < len(version) else 0
        need = minimum[i] if i < len(minimum) else 0
        if have != need:
            return have > need
    return True


def ios_problem(name, ios, minimum="", maximum="", major=False):
    """Why `name`, made for iOS `minimum` to `maximum` ("", or no version: no
    bound), can't run on `ios`, or None: iOS itself says so only once the app
    is signed and sent. `major`: only the first number of `ios` is sure, so
    only that is compared."""
    have, low, high = ([n for n in version_numbers(t or "")][:1 if major else None] for t in (ios, minimum, maximum))
    if not have:
        return None
    here = "本机运行的是 iOS %s。" % (have[0] if major else ios)
    if low and not at_least(have, low):
        return "%s 需要 iOS %s 或更高版本。%s" % (name, minimum, here)
    if high and not at_least(high, have):
        return "%s 适用于 iOS %s 及更低版本。%s" % (name, maximum, here)
    return None


def madeira_stable(tag):
    """Whether Madeira's release tagged `tag` is one its stable channel takes:
    0.2.0 or later, and not a pre-release of it."""
    version = tag.lstrip("v")
    return "-" not in version and bool(version_numbers(version)) and at_least(version_numbers(version),
                                                                              MADEIRA_FIRST_STABLE)


def madeira_stable_released():
    """Whether Madeira has a stable release yet; None when GitHub couldn't be
    asked."""
    try:
        t = tag_of(redirect_of("https://github.com/%s/releases/latest" % MADEIRA_REPO))
        return bool(t and madeira_stable(t))
    except CatalogError as e:
        return False if "404" in str(e) else None



def latest(build, channel, ios):
    """The newest `build` on `channel` that runs on iOS `ios` ("27.2"),
    without downloading it."""
    if build == ALTSTORE:
        found = altstore_versions(ios)
        if not found:
            raise CatalogError("%s 里没有适用于 iOS %s 的 AltStore 2.3 或更新版本。" % (ALTSTORE_SOURCE, ios))
        return found[0]
    if build == MADEIRA and channel == NIGHTLY:
        found = madeira_builds(1)
        if not found:
            raise CatalogError("Madeira 的 CI 现在没有可安装的 main 构建。请稍后再试。")
        return found[0]
    if build == MADEIRA:
        location = redirect_of("https://github.com/%s/releases/latest" % MADEIRA_REPO)
        tag = tag_of(location)
        if not tag:
            raise CatalogError("%s 里没有发布标签" % location)
        if not madeira_stable(tag):
            raise CatalogError("Madeira 还没有 0.2.0 或更新的正式版：请选择每夜版。")
        version = tag.lstrip("v")
        return Release(version, "https://github.com/%s/releases/download/%s/Madeira-%s.ipa" % (
            MADEIRA_REPO, tag, version), tag)
    if build == CUSTOM:
        raise CatalogError("自定义 IPA 不需要下载。")
    repo, asset = REPOS[build], ASSETS[build]
    if channel == STABLE:
        url = "https://github.com/%s/releases/latest/download/%s" % (repo, asset)
    else:
        url = "https://github.com/%s/releases/download/nightly/%s" % (repo, asset)
    location = redirect_of(url)
    if channel == STABLE:
        tag = tag_of(location)
        if not tag:
            raise CatalogError("%s 里没有发布标签" % location)
        return Release(tag.lstrip("v"), location, tag)
    return Release("nightly", location, upload_id(location))


def versions(build, channel, ios):
    """The versions the Advanced picker offers for `build` on `channel`,
    newest first."""
    if build == ALTSTORE:
        return altstore_versions(ios)
    if build == MADEIRA and channel == NIGHTLY:
        return madeira_builds(10)
    if build == CUSTOM or channel == NIGHTLY:
        return []
    listed = api("repos/%s/releases?per_page=20" % REPOS[build])
    out = []
    for r in listed if isinstance(listed, list) else []:
        tag = r.get("tag_name") if isinstance(r, dict) else None
        if not isinstance(tag, str) or r.get("draft") is True or tag == "nightly":
            continue
        if build == MADEIRA and not madeira_stable(tag):
            continue
        name = ASSETS.get(build)
        asset = next((a for a in r.get("assets") or [] if isinstance(a, dict) and (
            a.get("name") == name if name else
            str(a.get("name") or "").lower().startswith("madeira") and str(a.get("name") or "").endswith(".ipa"))),
            None)
        if asset is None or not isinstance(asset.get("browser_download_url"), str):
            continue
        digest = asset.get("digest") if isinstance(asset.get("digest"), str) else ""
        out.append(Release(tag.lstrip("v"), asset["browser_download_url"], tag,
                           digest[len("sha256:"):] if digest.startswith("sha256:") else None,
                           date=str(r.get("published_at") or "")[:10]))
    return out


def api(path):
    """GitHub's API, which allows 60 requests an hour without signing in."""
    try:
        r = client(20).get("https://api.github.com/" + path, headers={"Accept": "application/vnd.github+json"})
        if r.status in (403, 429):
            r.read()
            raise CatalogError("GitHub API 暂时限制了这个网络的请求。请过一会儿再试。")
        if not r.ok:
            r.read()
            raise CatalogError("GitHub API 返回了 HTTP %d" % r.status)
        return r.json()
    except http.HttpError as e:
        raise CatalogError("GitHub API：%s" % e)


def madeira_builds(count):
    """Madeira's newest CI builds of `main`, one per commit, newest first:
    only uploads by a run of the branch in the repository itself (a fork's
    pull request uploads the artifact too), and only those GitHub records a
    SHA-256 for, since nothing else vouches for what nightly.link hands
    over."""
    listed = api("repos/%s/actions/artifacts?name=%s&per_page=100" % (MADEIRA_REPO, MADEIRA_ARTIFACT))
    artifacts = [a for a in (listed.get("artifacts") or [] if isinstance(listed, dict) else []) if isinstance(a, dict)]
    artifacts.sort(key=lambda a: str(a.get("created_at") or ""), reverse=True)
    seen, out = set(), []
    for a in artifacts:
        run = a.get("workflow_run") if isinstance(a.get("workflow_run"), dict) else {}
        own = run.get("head_branch") == "main" and run.get("head_repository_id") == run.get("repository_id")
        digest = a.get("digest") if isinstance(a.get("digest"), str) else ""
        sha = digest[len("sha256:"):].lower() if digest.startswith("sha256:") else ""
        commit = run.get("head_sha") if isinstance(run.get("head_sha"), str) else ""
        if not own or a.get("expired") is True or a.get("name") != MADEIRA_ARTIFACT or not isinstance(a.get("id"), int) \
                or len(commit) < 7 or len(sha) != 64 or commit in seen:
            continue
        seen.add(commit)
        out.append(Release(commit[:7], "https://nightly.link/%s/actions/artifacts/%d.zip" % (MADEIRA_REPO, a["id"]),
                           sha, sha, True, str(a.get("created_at") or "")[:10]))
        if len(out) >= count:
            break
    return out


def altstore_versions(ios):
    """AltStore Classic's versions in its source that run on iOS `ios`,
    newest first: from 2.3 on, over HTTPS, inside the source's min/max iOS."""
    try:
        r = client(20).get(ALTSTORE_SOURCE)
        if not r.ok:
            r.read()
            raise CatalogError("AltStore 的软件源返回了 HTTP %d。" % r.status)
        doc = r.json()
    except http.HttpError as e:
        raise CatalogError("无法连接 AltStore 的软件源（%s）。" % e)
    app = next((a for a in (doc.get("apps") or [] if isinstance(doc, dict) else [])
                if isinstance(a, dict) and a.get("bundleIdentifier") == "com.rileytestut.AltStore"), None)
    if app is None:
        raise CatalogError("AltStore 的软件源里没有列出 AltStore。")
    os_version = version_numbers(ios)
    out = []
    for v in app.get("versions") or []:
        if not isinstance(v, dict):
            continue
        version, url = v.get("version"), v.get("downloadURL")
        if not isinstance(version, str) or not isinstance(url, str) or not url.startswith("https://"):
            continue

        def fits(bound, low):
            b = version_numbers(bound if isinstance(bound, str) else "")
            if not b or not os_version:
                return True
            return at_least(os_version, b) if low else at_least(b, os_version)

        if not at_least(version_numbers(version), ALTSTORE_OLDEST) or not fits(v.get("minOSVersion"), True) \
                or not fits(v.get("maxOSVersion"), False):
            continue
        sha = v.get("sha256").lower() if isinstance(v.get("sha256"), str) and len(v["sha256"]) == 64 else None
        out.append(Release(version, url, sha or url, sha, date=str(v.get("date") or "")[:10]))
    return out


def download(build, channel, release, dest, progress):
    """`release` as `dest`, unless the file kept there is it already; checked
    against its SHA-256 when one is known, and to be an IPA. `progress`: as
    `fetch`'s."""
    k = kept(dest)
    if k and k.get("key") == release.key:
        log("目录：%s 已是 %s %s，不再重复下载" % (dest, NAMES[build], k.get("version")))
        return dest
    try:
        os.makedirs(downloads_dir(), exist_ok=True)
    except OSError as e:
        raise CatalogError("无法创建 siboot V 的下载文件夹：%s" % e)
    part = dest[:-len(".ipa")] + ".part"
    size, sha256 = fetch(release.url, part, progress)
    if release.sha256 and release.sha256.lower() != sha256:
        _remove(part)
        raise CatalogError("下载到的不是预期的文件（SHA-256 为 %s，不是 %s），所以不会安装。"
                           % (sha256, release.sha256))
    if release.zipped:
        unpacked = dest[:-len(".ipa")] + ".unzipping"
        try:
            size = unzip_ipa(part, unpacked)
        finally:
            _remove(part)
        os.replace(unpacked, part)
        sha256 = hash_file(part)
    if not is_zip(part):
        _remove(part)
        raise CatalogError("从 %s 下载到的不是 IPA（可能是一个错误页面）。" % host_of(release.url))
    os.replace(part, dest)
    keep_info(dest, {"build": build, "channel": channel, "version": release.version, "key": release.key,
                     "size": size, "sha256": sha256})
    return dest


def keep_info(ipa, info):
    """What `ipa` is, in the JSON beside it."""
    try:
        state.write_private(_info_path(ipa), json.dumps(info, indent=2))
    except OSError:
        pass


def _remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


def amount(done, total):
    """How far a download is, in MB: how much has arrived when the server
    doesn't say how much there is (`total` 0)."""
    mb = done // 1000000
    return "%d / %d MB" % (mb, max(total // 1000000, mb)) if total > 0 else "%d MB" % mb


def fetch(url, dest, progress):
    """`url` into `dest`, written 4 MB at a time; its size and SHA-256.
    `progress` gets the bytes done and the total, 0 when the server doesn't
    say it. What ends it early, a cancel raised by `progress` included,
    leaves no part of a file behind."""
    try:
        r = client(20 * 60).get(url)
    except http.HttpError as e:
        raise CatalogError("无法从 %s 下载：%s" % (host_of(url), e))
    if not r.ok:
        r.read()
        raise CatalogError("%s 返回了 HTTP %d" % (host_of(url), r.status))
    total = r.content_length() or 0
    digest = hashlib.sha256()
    received = 0
    try:
        # In this order: a cancel from here on finds the download to end.
        r.stoppable()
        progress(0, total)
        with open(dest, "wb") as f:
            pending = []
            held = 0
            while True:
                piece = r.chunk()
                if not piece:
                    break
                digest.update(piece)
                received += len(piece)
                pending.append(piece)
                held += len(piece)
                if held >= 4 << 20:
                    f.write(b"".join(pending))
                    pending, held = [], 0
                progress(received, total)
            f.write(b"".join(pending))
        progress(received, total)       # a cancel looks like the end when the size isn't known
    except http.HttpError as e:
        _remove(dest)
        raise CatalogError("下载中断了：%s" % e)
    except OSError as e:
        _remove(dest)
        raise CatalogError("无法写入下载文件：%s" % (e.strerror or e))
    except BaseException:
        _remove(dest)
        raise
    finally:
        r.close()
    if total and received != total:
        _remove(dest)
        raise CatalogError("下载停在了 %d / %d 字节。" % (received, total))
    return received, digest.hexdigest()


def hash_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            piece = f.read(1 << 20)
            if not piece:
                return digest.hexdigest()
            digest.update(piece)


def unzip_ipa(zip_path, dest):
    """The IPA inside a CI build's zip, written to `dest`; its size."""
    try:
        z = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError):
        raise CatalogError("这个 CI 构建不是 zip 文件。")
    try:
        name = next((n for n in z.namelist() if n.lower().endswith(".ipa")), None)
        if name is None:
            raise CatalogError("这个 CI 构建里没有 IPA。")
        size = 0
        with z.open(name) as src, open(dest, "wb") as out:
            while True:
                piece = src.read(4 << 20)
                if not piece:
                    return size
                out.write(piece)
                size += len(piece)
    except (zipfile.BadZipFile, OSError, EOFError) as e:
        raise CatalogError("无法解包 %s：%s" % (name, e))
    finally:
        z.close()


def is_zip(path):
    """An IPA is a zip: an error page or a cut-off download isn't."""
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"PK\x03\x04"
    except OSError:
        return False

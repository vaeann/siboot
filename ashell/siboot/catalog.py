"""What the Install tab installs, as SideInstaller has it
(`SideStoreDownloader.swift`): SideInstaller itself, SideStore,
LiveContainer + SideStore, LiveContainer on its own, Madeira and AltStore, each from where
SideInstaller gets it, and an IPA of the user's (Custom).

* SideInstaller, SideStore and both LiveContainers: their GitHub
  releases' direct download links, the stable one read off the redirect
  GitHub answers `releases/latest/download/…` with (no API, which is
  rate-limited), the nightly from the fixed `nightly` tag. LiveContainer's
  repository was gone from GitHub for a while (October 2026): while it is,
  its last nightly comes from a copy, taken only by its SHA-256.
* Madeira: its releases from 0.2.0 on (the first with the self-refresh
  SideInstaller hands its sign-in to) are its stable channel; its nightly is
  the newest CI build of `main`, fetched through nightly.link and taken only
  when it is the zip GitHub recorded the SHA-256 of.
* AltStore: AltStore Classic from its own source (apps.altstore.io), the
  newest version from 2.3 on that runs on this iPhone's iOS, checked against
  the SHA-256 the source lists.
* A beta of siboot installs the SideInstaller beta on its own site (BETA)
  instead of the release, and never the release in its place.

Every download is kept in ~/Documents/.siboot/downloads with what it is in a
JSON beside it: a later run asks only where the newest build is, and
downloads nothing while the kept file is it. Settings › Downloaded IPAs
lists them."""

import hashlib
import json
import os
import re
import ssl
import threading
import time
import urllib.parse
import uuid
import zipfile

from . import BETA, VERSION, http, state
from .log import line as log


class CatalogError(RuntimeError):
    pass


class RateLimited(CatalogError):
    """GitHub's API limit is used up until `reset_at` (epoch seconds):
    asking again before then only spends nothing and learns nothing,
    so callers stop instead of walking into it package by package."""

    def __init__(self, reset_at):
        super().__init__("GitHub's API is limiting requests from this network "
                         "for now. Try again in a while.")
        self.reset_at = reset_at


SIDEINSTALLER, SIDESTORE, LIVECONTAINER, LIVECONTAINER_ONLY, MADEIRA, ALTSTORE, CUSTOM = (
    "sideinstaller", "sidestore", "livecontainer", "livecontainer-only", "madeira", "altstore", "custom")
# The picker's order. LIVECONTAINER is LiveContainer with SideStore built
# in; LIVECONTAINER_ONLY is LiveContainer alone (same bundle identifier, so
# the two replace each other on the iPhone). Both, and SideStore, are
# vaeann's builds (the picker's (v)).
ALL = (SIDEINSTALLER, LIVECONTAINER, LIVECONTAINER_ONLY, SIDESTORE, MADEIRA, ALTSTORE, CUSTOM)
STABLE, NIGHTLY = "stable", "nightly"

# Its full name, and what the Install button and the steps call it.
NAMES = {SIDEINSTALLER: "SideInstaller", SIDESTORE: "SideStore", LIVECONTAINER: "LiveContainer + SideStore",
         LIVECONTAINER_ONLY: "LiveContainer", MADEIRA: "Madeira", ALTSTORE: "AltStore", CUSTOM: "Custom .ipa"}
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
              MADEIRA: "com.willfaust.madeora",
              ALTSTORE: "com.rileytestut.AltStore"}
URL_SCHEMES = {SIDEINSTALLER: "sideinstaller://", SIDESTORE: "sidestore://", LIVECONTAINER: "livecontainer://",
               LIVECONTAINER_ONLY: "livecontainer://", ALTSTORE: "altstore-classic://"}
# The start of every file a build is kept under.
STEMS = {SIDEINSTALLER: "SideInstaller", SIDESTORE: "SideStore", LIVECONTAINER: "LiveContainer+SideStore",
         LIVECONTAINER_ONLY: "LiveContainer", MADEIRA: "Madeira", ALTSTORE: "AltStore", CUSTOM: "Custom"}

# LiveContainer's last nightly before its repository went (18 September
# 2026, 4dbe0f9), on someone else's repository: only this one file is taken
# from there, by the hash Atticus2077/lc-sidestore-nightly-source's CI
# recorded for the official asset before the takedown (SideInstaller's
# `InstallSource.mirror`).
LC_MIRROR = "https://github.com/LiveContainerMirror/LiveContainer/releases/download/nightly/LiveContainer+SideStore.ipa"
LC_MIRROR_SHA256 = "bec41bc21d75a0f2e85a0aa589ce5772e24e410deb017486758a3bc0503c8de7"

# Madeira's nightly: what its CI uploads for every push to `main`; its
# releases before 0.2.0 predate the self-refresh.
MADEIRA_ARTIFACT = "Madeira-ipa"
MADEIRA_FIRST_STABLE = (0, 2, 0)

# AltStore Classic's source, and the oldest version offered: 2.3 is the first
# with a Remote AltServer, which refreshes apps without a computer.
ALTSTORE_SOURCE = "https://apps.altstore.io"
ALTSTORE_OLDEST = (2, 3, 0)


NO_BETA = "Couldn't get the SideInstaller beta (%s). Try again in a few minutes."


# ---------------------------------------------------------- install packages
# The Install tab's list is the user's to arrange (Ann): every package
# on it can be edited and deleted, built-in ones included. In Edit
# install packages a divider separates the shown packages from the
# hidden ones below it (Ann): dragging a row across it hides or shows
# it again -- there is no restore button. Hidden packages stay out of
# the Install picker. A built-in edited onto another source
# is a package of the user's from then on, under its old key; editing
# it back onto its own source makes it the built-in again. Packages of
# their own are added from a GitHub repository (its stable release,
# and its nightly when it has one) or a fixed IPA link, and the list
# reordered. Custom .ipa -- picking a local file -- always stays,
# last. Kept in install-packages.json beside the sources list; nothing
# here needs a GitHub token (public releases).

PACKAGES_FILE = "install-packages.json"
_packages_lock = threading.Lock()
_packages_cache = [None, None]          # (file mark, normalized saved form)


def _clean_custom(item):
    if not isinstance(item, dict):
        return None
    key, name, kind = item.get("key"), item.get("name"), item.get("kind")
    if not isinstance(key, str) or not re.fullmatch(r"user-[0-9a-f]{6,32}", key):
        return None
    if not isinstance(name, str) or not name.strip() or kind not in ("repo", "link"):
        return None
    repo, url, asset = item.get("repo"), item.get("url"), item.get("asset")
    nightly_asset = item.get("nightly_asset")
    if kind == "repo" and not (isinstance(repo, str) and re.fullmatch(r"[\w.-]+/[\w.-]+", repo)):
        return None
    if kind == "link" and not (isinstance(url, str) and url.startswith(("https://", "http://"))):
        return None
    channels = [c for c in (STABLE, NIGHTLY) if c in (item.get("channels") or [])]
    if not channels:
        channels = [STABLE]
    version = item.get("version")
    bundle_id = item.get("bundle_id")
    return {"key": key, "name": name.strip()[:40], "kind": kind,
            "repo": repo if kind == "repo" else "", "url": url if kind == "link" else "",
            "asset": asset if isinstance(asset, str) else "",
            "nightly_asset": nightly_asset if isinstance(nightly_asset, str) else "",
            # A link package's version, read out of its IPA (app.py);
            # a repository's comes from its release tag instead.
            "version": version.strip()[:40] if kind == "link" and isinstance(version, str) else "",
            # Which app it is, when a source said or an install read it:
            # how its update prompt finds the copy on the iPhone (Ann).
            "bundle_id": bundle_id.strip()[:160] if isinstance(bundle_id, str)
            and re.fullmatch(r"[\w.-]+", bundle_id.strip()) else "",
            "channels": channels}


def _clean_edited(key, item):
    """A built-in as the user edited it: {name} alone for a rename (its
    own source, and everything special about it, stays), or a whole
    entry of their own once it points somewhere else."""
    if key not in ALL or key == CUSTOM or not isinstance(item, dict):
        return None
    name = item.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    if item.get("kind") not in ("repo", "link"):
        return {"name": name.strip()[:40]}
    entry = _clean_custom(dict(item, key="user-000000"))
    if entry is None:
        return None
    del entry["key"]
    entry["name"] = name.strip()[:40]
    return entry


def _saved_packages():
    """The saved list, normalized: {order, removed, hidden, edited,
    custom}. A missing or unreadable file is the built-in list as it
    always was. Order is the shown packages first, then the hidden
    ones below the divider, Custom .ipa last."""
    path = state.path(PACKAGES_FILE)
    try:
        st = os.stat(path)
        mark = st.st_size, st.st_mtime_ns
    except OSError:
        mark = None
    with _packages_lock:
        if _packages_cache[0] == mark and _packages_cache[1] is not None:
            return json.loads(json.dumps(_packages_cache[1]))
    saved = {}
    try:
        with open(path, "rb") as f:
            saved = json.load(f)
    except (OSError, ValueError):
        pass
    if not isinstance(saved, dict):
        saved = {}
    custom, seen = [], set()
    for item in (saved.get("custom") if isinstance(saved.get("custom"), list) else []):
        entry = _clean_custom(item)
        if entry and entry["key"] not in seen:
            seen.add(entry["key"])
            custom.append(entry)
    removed = []
    for k in (saved.get("removed") if isinstance(saved.get("removed"), list) else []):
        if k in ALL and k != CUSTOM and k not in removed:
            removed.append(k)
    edited = {}
    for key, item in (saved.get("edited") if isinstance(saved.get("edited"), dict) else {}).items():
        entry = _clean_edited(key, item)
        if entry and key not in removed:
            edited[key] = entry
    known = [k for k in ALL if k not in removed] + [e["key"] for e in custom]
    hidden = []
    for k in (saved.get("hidden") if isinstance(saved.get("hidden"), list) else []):
        if k in known and k != CUSTOM and k not in hidden:
            hidden.append(k)
    order = []
    for key in (saved.get("order") if isinstance(saved.get("order"), list) else []):
        if key in known and key not in order and key != CUSTOM:
            order.append(key)
    for key in known:
        if key != CUSTOM and key not in order:
            order.append(key)
    # Shown above the divider, hidden below it, each in its own order.
    order = [k for k in order if k not in hidden] + [k for k in order if k in hidden]
    hidden = [k for k in order if k in hidden]
    order.append(CUSTOM)
    out = {"order": order, "removed": removed, "hidden": hidden,
           "edited": edited, "custom": custom}
    with _packages_lock:
        _packages_cache[0], _packages_cache[1] = mark, json.loads(json.dumps(out))
    return out


def _write_packages(saved):
    state.write_private(state.path(PACKAGES_FILE), json.dumps(saved, indent=2))
    with _packages_lock:
        _packages_cache[0] = _packages_cache[1] = None


def _packages(madeira_stable_released, managed):
    saved = _saved_packages()
    own = {e["key"]: e for e in saved["custom"]}
    out = []
    for key in saved["order"]:
        hidden = key in saved["hidden"]
        if hidden and not managed:
            continue
        if key in own:
            e = own[key]
            out.append(dict(e, short=e["name"], builtin=False, edited=False,
                            own=True, hidden=hidden))
            continue
        entry = {"key": key, "name": NAMES[key], "short": SHORT[key],
                 "channels": _builtin_channels(key, madeira_stable_released),
                 "builtin": True, "edited": False, "own": False,
                 "kind": "repo" if key in REPOS else "link" if key == ALTSTORE else "builtin",
                 "repo": REPOS.get(key, ""), "url": ALTSTORE_SOURCE if key == ALTSTORE else "",
                 "asset": ASSETS.get(key, ""), "nightly_asset": ASSETS.get(key, ""),
                 "bundle_id": BUNDLE_IDS.get(key, ""), "version": "",
                 "hidden": hidden}
        edited = saved["edited"].get(key)
        if edited:
            entry.update(name=edited["name"], short=edited["name"], edited=True)
            if edited.get("kind") in ("repo", "link"):
                entry.update(edited, own=True)
        out.append(entry)
    return out


def packages(madeira_stable_released=False):
    """The shown install packages in the user's order (the picker):
    {key, name, short, channels, builtin, edited, own, kind, repo,
    url, hidden}. `own` is a package that comes from where the user
    pointed it -- one they added, or a built-in they edited onto
    another source; a built-in only renamed keeps its own source and
    `own` stays False. Hidden packages are left out."""
    return _packages(madeira_stable_released, False)


def managed_packages(madeira_stable_released=False):
    """Every package the management list shows, hidden ones included
    (below its divider), in order."""
    return _packages(madeira_stable_released, True)


def package(key):
    return next((p for p in managed_packages() if p["key"] == key), None)


def is_user(key):
    return isinstance(key, str) and key.startswith("user-") and package(key) is not None


def is_own(key):
    """A package from where the user pointed it (added, or a built-in
    edited onto another source): known by its IPA, not by its key."""
    p = package(key)
    return p is not None and p["own"]


def all_keys():
    return [p["key"] for p in packages()]


def name_of(key):
    p = package(key)
    return p["name"] if p else NAMES.get(key, key or "")


def short_of(key):
    p = package(key)
    return p["short"] if p else SHORT.get(key, key or "")


def _builtin_channels(build, madeira_stable_released=False):
    if build in (SIDESTORE, LIVECONTAINER, LIVECONTAINER_ONLY):
        return [STABLE, NIGHTLY]
    if build == MADEIRA:
        return [STABLE, NIGHTLY] if madeira_stable_released else [NIGHTLY]
    return [STABLE]


def channels(build, madeira_stable_released=False):
    """The channels the picker offers. Madeira's stable once a release from
    0.2.0 on is out; a package of the user's, the ones its repository was
    found to have when it was added."""
    p = package(build)
    if p is not None and p["own"]:
        return list(p["channels"])
    return _builtin_channels(build, madeira_stable_released)


def from_key(key):
    return key if key in ALL or is_user(key) else None


def package_icon_path(key):
    return state.path(os.path.join("icons", "package-%s.png" % key))


def package_icon(key):
    """Where the page gets an own package's icon (extracted from its IPA
    once downloaded), or "" while there is none."""
    if not is_own(key):
        return ""
    try:
        return "api/package-icon/%s.png?v=%d" % (key, os.stat(package_icon_path(key)).st_mtime_ns)
    except OSError:
        return ""


def set_package_version(key, version):
    """Remember a link package's version as read out of its IPA, for
    the Version choice card; "" until it has been read."""
    if not version:
        return
    saved = _saved_packages()
    for e in saved["custom"]:
        if e["key"] == key and e["kind"] == "link" and e.get("version") != version:
            e["version"] = version.strip()[:40]
            _write_packages(saved)
            return
    e = saved["edited"].get(key)
    if e and e.get("kind") == "link" and e.get("version") != version:
        e["version"] = version.strip()[:40]
        _write_packages(saved)


def set_package_bundle_id(key, bundle_id):
    """Remember which app a package of the user's is, once an install
    read it, so its update prompt can find the installed copy."""
    if not bundle_id or not re.fullmatch(r"[\w.-]+", bundle_id):
        return
    saved = _saved_packages()
    for e in saved["custom"]:
        if e["key"] == key and e.get("bundle_id") != bundle_id:
            e["bundle_id"] = bundle_id[:160]
            _write_packages(saved)
            return
    e = saved["edited"].get(key)
    if e and e.get("kind") in ("repo", "link") and e.get("bundle_id") != bundle_id:
        e["bundle_id"] = bundle_id[:160]
        _write_packages(saved)


def remove_package(key):
    """The edit list's minus: the package is deleted, built-in or not,
    shown or hidden. Its kept downloads stay in Downloads. Custom
    .ipa stays."""
    saved = _saved_packages()
    if any(e["key"] == key for e in saved["custom"]):
        saved["custom"] = [e for e in saved["custom"] if e["key"] != key]
    elif key in ALL and key != CUSTOM and key not in saved["removed"]:
        saved["removed"].append(key)
        saved["edited"].pop(key, None)
    else:
        return
    saved["order"] = [k for k in saved["order"] if k != key]
    saved["hidden"] = [k for k in saved["hidden"] if k != key]
    _write_packages(saved)
    try:
        os.remove(package_icon_path(key))
    except OSError:
        pass


def reorder_packages(keys, hidden=()):
    """The packages in a new order (the edit list's drag), with the
    ones below the divider hidden (Ann: dragging across it hides or
    shows a package; no restore button). Hidden ones are the tail of
    the list; Custom .ipa stays last and is never hidden."""
    saved = _saved_packages()
    shown = [k for k in saved["order"] if k != CUSTOM]
    hidden = list(hidden or ())
    if sorted(keys) != sorted(shown) or len(keys) != len(shown) \
            or len(set(hidden)) != len(hidden) \
            or list(keys)[len(keys) - len(hidden):] != hidden:
        raise CatalogError("That list isn't the install packages any more.")
    saved["order"] = list(keys) + [CUSTOM]
    saved["hidden"] = hidden
    _write_packages(saved)


def _repo_of(address):
    """owner/repo as typed or pasted, or None."""
    text = address.strip()
    m = re.fullmatch(r"(?:https?://)?(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/.*)?", text) or \
        re.fullmatch(r"git@github\.com:([\w.-]+)/([\w.-]+?)(?:\.git)?", text) or \
        re.fullmatch(r"([\w.-]+)/([\w.-]+?)(?:\.git)?", text)
    return "%s/%s" % (m[1], m[2]) if m else None


def _norm(text):
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _ipa_assets(release):
    return [a for a in (release.get("assets") or []) if isinstance(a, dict)
            and str(a.get("name") or "").lower().endswith(".ipa")
            and isinstance(a.get("browser_download_url"), str)]


def _pick_asset(release, name, repo, exact=""):
    """The IPA of a release: the one named before, else the one the
    package's or repository's name matches, else the only one. None when
    several and none matches -- the name is how the user says which."""
    assets = _ipa_assets(release)
    if not assets:
        return None
    for a in assets:
        if exact and a["name"] == exact:
            return a
    wanted = {_norm(name), _norm(repo.split("/")[-1])} - {""}
    matched = [a for a in assets if _norm(a["name"][:-4]) in wanted]
    if len(matched) == 1:
        return matched[0]
    starts = [a for a in assets if any(_norm(a["name"][:-4]).startswith(w) for w in wanted)]
    if len(starts) == 1:
        return starts[0]
    return assets[0] if len(assets) == 1 else None


def _release_of(release, asset):
    digest = asset.get("digest") if isinstance(asset.get("digest"), str) else ""
    tag = str(release.get("tag_name") or "")
    return Release(tag.lstrip("v") or "nightly", asset["browser_download_url"], tag or asset["browser_download_url"],
                   digest[len("sha256:"):] if digest.startswith("sha256:") else None,
                   date=str(release.get("published_at") or "")[:10])


def _repo_releases(repo, stale_ok=True):
    listed = api("repos/%s/releases?per_page=30" % repo, stale_ok=stale_ok)
    return [r for r in listed if isinstance(r, dict) and r.get("draft") is not True] \
        if isinstance(listed, list) else []


def _stable_release(releases):
    return next((r for r in releases if not r.get("prerelease")
                 and r.get("tag_name") != "nightly" and _ipa_assets(r)), None)


def _nightly_release(releases):
    return next((r for r in releases if r.get("tag_name") == "nightly" and _ipa_assets(r)), None) or \
        next((r for r in releases if r.get("prerelease") and _ipa_assets(r)), None)


def _release_version(release, asset, channel):
    """What a release is called on the Install tab: its tag, or for a
    nightly tag the version its name or asset carries, else "" (the
    date still shows)."""
    tag = str(release.get("tag_name") or "").strip()
    if channel == STABLE and tag:
        return tag.lstrip("v")
    if tag and tag != "nightly" and version_numbers(tag):
        return tag.lstrip("v")
    for text in (str(release.get("name") or ""), str(asset.get("name") or "")):
        m = re.search(r"(?<![\w.])v?(\d+(?:\.\d+){1,4})(?![\w.])", text)
        if m:
            return m[1]
    return ""


def package_releases(build, ios="27.0"):
    """The newest stable and nightly of an install package, for its
    update prompt (Ann): {channel: {version, date, url}}. A repository
    is asked once for both; a direct link has no newer version to
    name, so it returns {}. The url is the IPA's, for app.py to read
    a nightly's version out of when its release names none
    (LiveContainer's doesn't). Raises CatalogError when it can't be
    read."""
    p = package(build)
    if p is None or build == CUSTOM or p["kind"] == "link" and (p["own"] or build != ALTSTORE):
        return {}
    if build == ALTSTORE and not p["own"]:
        found = altstore_versions(ios)
        return {STABLE: {"version": found[0].version, "date": found[0].date}} if found else {}
    if build == MADEIRA and not p["own"]:
        out = {}
        for channel in channels(build, True):
            try:
                r = latest(build, channel, ios)
            except CatalogError:
                if channel == STABLE:
                    continue
                raise
            out[channel] = {"version": r.version, "date": r.date}
        return out
    if BETA and build == SIDEINSTALLER and not p["own"]:
        r = beta_release()
        return {STABLE: {"version": r.version, "date": r.date}}
    repo = p.get("repo") or ""
    if not repo:
        return {}
    # The background round stops at the limit (app.py), so it must
    # hear about it even when a cached answer could paper over it.
    releases = _repo_releases(repo, stale_ok=False)
    out = {}
    for channel, release in ((STABLE, _stable_release(releases)),
                             (NIGHTLY, _nightly_release(releases))):
        if release is None:
            continue
        exact = (p.get("nightly_asset") if channel == NIGHTLY else p.get("asset")) or \
            ASSETS.get(build, "")
        asset = _pick_asset(release, p["name"], repo, exact)
        if asset is None:
            continue
        # The asset's own date first: a nightly release is made once
        # and its IPA replaced under it, so its published date is
        # when the nightly began, not when this build was put there.
        date = str(asset.get("updated_at") or release.get("published_at") or "")[:10]
        out[channel] = {"version": _release_version(release, asset, channel), "date": date,
                        "url": asset.get("browser_download_url") or ""}
    return out


def newer_version(offered, have):
    """Whether version `offered` is newer than `have`, numbers padded
    to the same length (3.8.16.460 over 3.8.16.459)."""
    a, b = version_numbers(offered or ""), version_numbers(have or "")
    if not a or not b:
        return False
    a += [0] * (len(b) - len(a))
    b += [0] * (len(a) - len(b))
    return a > b


def check_package(name, kind, address):
    """A package as it would be added, checked against where it comes
    from: a repository's stable and nightly releases and the IPA in
    them, a link answering with a file. Raises CatalogError in words
    the page shows; nothing is saved here."""
    name, address = name.strip()[:40], address.strip()
    if kind == "repo":
        repo = _repo_of(address)
        if repo is None:
            raise CatalogError("Type the repository as owner/repository, or paste its GitHub address.")
        name = name or repo.split("/")[-1]
        try:
            releases = _repo_releases(repo)
        except CatalogError as e:
            if "HTTP 404" in str(e):
                raise CatalogError("That GitHub repository wasn't found. Check the address.")
            raise
        stable, nightly = _stable_release(releases), _nightly_release(releases)
        if nightly is None and stable is not None:
            asset = _pick_asset(stable, name, repo)
            if asset is not None:
                try:
                    redirect_of("https://github.com/%s/releases/download/nightly/%s" % (repo, asset["name"]))
                    nightly = {"tag_name": "nightly", "assets": [dict(asset, name=asset["name"])]}
                except CatalogError:
                    pass
        if stable is None and nightly is None:
            raise CatalogError("That repository has no release with an IPA in it.")
        found, assets = [], {}
        for channel, release in ((STABLE, stable), (NIGHTLY, nightly)):
            if release is None:
                continue
            asset = _pick_asset(release, name, repo)
            if asset is None:
                names = ", ".join(a["name"] for a in _ipa_assets(release))
                raise CatalogError("That repository's %s release has more than one IPA (%s). "
                                   "Name the package after the one you want."
                                   % ("latest" if channel == STABLE else "nightly", names))
            found.append(channel)
            assets[channel] = asset["name"]
        return {"name": name, "kind": kind, "repo": repo, "url": "",
                "asset": assets.get(STABLE, ""), "nightly_asset": assets.get(NIGHTLY, ""),
                "version": "", "bundle_id": "", "channels": found}
    if not address.startswith(("https://", "http://")):
        raise CatalogError("Paste the IPA's full https:// link.")
    filename = urllib.parse.unquote(urllib.parse.urlsplit(address).path.rsplit("/", 1)[-1])
    name = name or (filename[:-4] if filename.lower().endswith(".ipa") else "") or host_of(address)
    try:
        r = client(20).head(address)
        r.read()
        if r.status in (405, 501):
            r = client(20).get(address)
            r.close()
    except http.HttpError as e:
        raise CatalogError("Couldn't reach that link (%s)." % e)
    if not r.ok:
        raise CatalogError("That link answered HTTP %d." % r.status)
    kind_of = (r.headers.get("Content-Type") or "").lower()
    if "text/html" in kind_of and not filename.lower().endswith(".ipa"):
        raise CatalogError("That link isn't an IPA.")
    return {"name": name, "kind": kind, "repo": "", "url": address, "asset": "", "nightly_asset": "",
            "version": "", "bundle_id": "", "channels": [STABLE]}


def add_package(name, kind, address, bundle_id=""):
    """Checks and adds a package of the user's, at the end of the shown
    packages above the divider; the entry added."""
    entry = check_package(name, kind, address)
    if bundle_id and re.fullmatch(r"[\w.-]+", bundle_id):
        entry["bundle_id"] = bundle_id[:160]
    saved = _saved_packages()
    taken = {p["name"].lower() for p in managed_packages()}
    if entry["name"].lower() in taken:
        raise CatalogError("There's already a package called %s." % entry["name"])
    for e in managed_packages():
        if e["own"] and ((entry["kind"] == "repo" and e["repo"].lower() == entry["repo"].lower()) or
                (entry["kind"] == "link" and e["url"] == entry["url"])):
            raise CatalogError("You've already added that one as %s." % e["name"])
    entry = dict(entry, key="user-" + uuid.uuid4().hex[:12])
    saved["custom"].append(entry)
    saved["order"] = ([k for k in saved["order"]
                       if k != CUSTOM and k not in saved["hidden"]]
                      + [entry["key"]] + saved["hidden"] + [CUSTOM])
    _write_packages(saved)
    return package(entry["key"])


def repo_from_url(url):
    """The GitHub repository a source's download link came from, or "".
    Only a release link says it: a plain GitHub page in a version's
    download address is not a package source."""
    if not isinstance(url, str):
        return ""
    try:
        parts = [urllib.parse.unquote(p) for p in urllib.parse.urlsplit(url).path.split("/") if p]
        host = urllib.parse.urlsplit(url).netloc.lower()
    except ValueError:
        return ""
    if host not in ("github.com", "www.github.com") or len(parts) < 5:
        return ""
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if parts[2] != "releases" or parts[3] not in ("download", "tag"):
        return ""
    return "%s/%s" % (owner, repo) if re.fullmatch(r"[\w.-]+/[\w.-]+", "%s/%s" % (owner, repo)) else ""


def add_from_source(name, bundle_id, urls):
    """A source app onto the Install list as its GitHub repository
    (Ann): added at once, stable and nightly found there as any
    repository package. (entry, added) -- an app already there, by
    bundle ID or repository, is returned as it stands; one hidden
    below the divider, or a built-in the user deleted, comes back
    shown, since adding it is asking for it again. None when no
    version link names a repository."""
    repo = next((r for r in (repo_from_url(u) for u in urls or []) if r), "")
    for p in managed_packages():
        if bundle_id and p.get("bundle_id") == bundle_id or repo and p.get("repo", "").lower() == repo.lower():
            if p["own"] and bundle_id and not p.get("bundle_id"):
                set_package_bundle_id(p["key"], bundle_id)
                p = package(p["key"])
            if p["hidden"]:
                saved = _saved_packages()
                saved["hidden"] = [k for k in saved["hidden"] if k != p["key"]]
                saved["order"] = ([k for k in saved["order"]
                                   if k not in (CUSTOM, p["key"])
                                   and k not in saved["hidden"]]
                                  + [p["key"]] + saved["hidden"] + [CUSTOM])
                _write_packages(saved)
                return package(p["key"]), True
            return p, False
    saved = _saved_packages()
    for key in ALL:
        if key in saved["removed"] and (
                bundle_id and BUNDLE_IDS.get(key) == bundle_id
                or repo and REPOS.get(key, "").lower() == repo.lower()):
            saved["removed"] = [k for k in saved["removed"] if k != key]
            saved["order"] = ([k for k in saved["order"]
                               if k != CUSTOM and k not in saved["hidden"]]
                              + [key] + saved["hidden"] + [CUSTOM])
            _write_packages(saved)
            return package(key), True
    if not repo:
        return None
    wanted = (name or repo.split("/")[-1]).strip()[:40]
    taken = {p["name"].lower() for p in managed_packages()}
    if wanted.lower() in taken:
        wanted = ("%s (%s)" % (wanted, repo.split("/")[0]))[:40]
    return add_package(wanted, "repo", repo, bundle_id), True


def _stem_of(name, key):
    return "%s-%s" % (re.sub(r"[^\w+.-]+", "-", name).strip("-") or "Package", key[-6:])


def _kept_of(key):
    return [(p, k) for p, k in all_kept() if k.get("build") == key]


def _default_source(key, kind, address):
    """Whether kind/address is a built-in's own source, as it came."""
    if kind == "repo":
        repo = _repo_of(address.strip())
        return repo is not None and repo.lower() == REPOS.get(key, "").lower()
    return key == ALTSTORE and address.strip() == ALTSTORE_SOURCE


def edit_package(key, name, kind, address):
    """A package edited in place, built-in or the user's (Ann): same
    key and place in the list. A rename alone is saved as it stands,
    with no asking GitHub; pointing it somewhere else is checked
    there first, drops its kept downloads and icon so the old package
    is never installed in its place, and makes it a package of the
    user's. A built-in pointed back at its own source is the built-in
    again, with everything special about it."""
    old = package(key)
    if old is None or key == CUSTOM:
        raise CatalogError("That package is gone.")
    wanted = name.strip()[:40] or (NAMES[key] if old["builtin"] and not old["own"] else old["name"])
    if wanted.lower() in {p["name"].lower() for p in managed_packages() if p["key"] != key}:
        raise CatalogError("There's already a package called %s." % wanted)
    saved = _saved_packages()
    kept = _kept_of(key)

    def store(entry):
        """entry: the edited form to save, or None for a built-in back
        as it came."""
        if old["builtin"]:
            if entry is None:
                saved["edited"].pop(key, None)
            else:
                saved["edited"][key] = entry
        else:
            saved["custom"] = [dict(entry, key=key) if e["key"] == key else e
                               for e in saved["custom"]]
        _write_packages(saved)

    def drop_kept():
        for path, _ in kept:
            for f in (path, _info_path(path)):
                try:
                    os.remove(f)
                except OSError:
                    pass
        try:
            os.remove(package_icon_path(key))
        except OSError:
            pass

    def carry_kept():
        """A rename carries its kept downloads along, under the new
        name; a built-in's file name is fixed, so only what it says
        inside changes."""
        if wanted == old["name"]:
            return
        if old["builtin"]:
            for path, info in kept:
                try:
                    state.write_private(_info_path(path), json.dumps(dict(info, name=wanted)))
                except OSError:
                    pass
            return
        old_stem, new_stem = _stem_of(old["name"], key), _stem_of(wanted, key)
        for path, info in kept:
            base = os.path.basename(path)
            if not base.startswith(old_stem):
                continue
            moved = os.path.join(downloads_dir(), new_stem + base[len(old_stem):])
            if os.path.exists(moved):
                continue
            try:
                os.rename(path, moved)
                os.rename(_info_path(path), _info_path(moved))
                state.write_private(_info_path(moved), json.dumps(dict(info, name=wanted)))
            except OSError:
                pass

    if old["builtin"] and _default_source(key, kind, address):
        store(None if wanted == NAMES[key] else {"name": wanted})
        if old["own"]:
            drop_kept()
        else:
            carry_kept()
        return package(key)
    here = _repo_of(address.strip()) if kind == "repo" else address.strip()
    there = old["repo"] if old["kind"] == "repo" else old["url"]
    same = kind == old["kind"] and here is not None and \
        (here.lower() == there.lower() if kind == "repo" else here == there)
    if same:
        if old["builtin"]:
            entry = dict(saved["edited"].get(key) or {}, name=wanted)
        else:
            entry = dict(next(e for e in saved["custom"] if e["key"] == key), name=wanted)
            del entry["key"]
        store(entry)
        carry_kept()
        return package(key)
    entry = check_package(wanted, kind, address)
    for e in packages():
        if e["key"] != key and e["own"] and (
                (entry["kind"] == "repo" and e["repo"].lower() == entry["repo"].lower()) or
                (entry["kind"] == "link" and e["url"] == entry["url"])):
            raise CatalogError("You've already added that one as %s." % e["name"])
    store(entry)
    drop_kept()
    return package(key)


def minimum_ios(build):
    """The oldest iOS it runs on, when newer than siboot needs: Madeira's JIT
    helper needs iOS 26."""
    return 26 if build == MADEIRA and not is_own(build) else None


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
    beta = BETA and build == SIDEINSTALLER and not picked and not is_own(build)
    suffix = "-nightly" if channel == NIGHTLY else "-beta" if beta else ""
    stem = STEMS.get(build)
    if stem is None:
        # A package of the user's: its name and the end of its key, so
        # two packages never keep over each other's file.
        stem = _stem_of(name_of(build), build)
    if picked:
        name = "%s%s (%s).ipa" % (stem, suffix, picked.replace("/", "-").replace(" ", "-"))
    else:
        name = "%s%s.ipa" % (stem, suffix)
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
            if k and (k.get("build") in ALL or k.get("name")):
                out.append((p, k))
    return out


def delete_kept(name):
    """Deletes a kept download by its file name."""
    if "/" in name or not name.endswith(".ipa"):
        raise CatalogError("Not a download siboot V keeps.")
    p = os.path.join(downloads_dir(), name)
    try:
        os.remove(p)
    except OSError as e:
        raise CatalogError("Couldn't delete %s: %s" % (name, e.strerror or e))
    try:
        os.remove(_info_path(p))
    except OSError:
        pass


def drop_stale_kept(build, latest):
    """Deletes the kept package of each channel in `latest`
    (package_releases' {channel: {version, date}}) once a newer one
    is out (Ann): the old file left on the Install tab reads as the
    one that would install. Only the channel's own kept file goes --
    a version picked by hand is kept apart and stays. A nightly with
    no version to compare is judged by its date against the day the
    kept file arrived. Returns the channels dropped."""
    dropped = []
    for channel, rel in (latest or {}).items():
        path = kept_path(build, channel)
        k = kept(path)
        if not k or k.get("build") != build or k.get("channel") != channel:
            continue
        def numbers(v):
            return [] if not v or str(v).startswith("nightly") else version_numbers(str(v))
        offered, have = numbers(rel.get("version")), numbers(k.get("version"))
        stale = bool(offered and have and newer_version(rel.get("version"), k.get("version")))
        if not stale and not (offered and have) and rel.get("date"):
            try:
                arrived = time.strftime("%Y-%m-%d", time.localtime(os.path.getmtime(path)))
            except OSError:
                continue
            stale = arrived < rel["date"]
        if not stale:
            continue
        _remove(path)
        _remove(_info_path(path))
        log("catalog: %s %s %s is superseded by %s: kept package deleted"
            % (name_of(build), channel, k.get("version") or "?", rel.get("version") or rel.get("date")))
        dropped.append(channel)
    return dropped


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
            raise CatalogError("GitHub didn't answer within 20 s, as where it's blocked (%s)" % e)
        raise CatalogError(str(e))
    location = r.headers.get("Location")
    if r.status in (301, 302, 303, 307, 308) and location:
        return "https://github.com" + location if location.startswith("/") else location
    if r.status == 404:
        raise CatalogError("%s isn't there (HTTP 404)" % url)
    raise CatalogError("%s answered HTTP %d, not a redirect" % (url, r.status))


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


def ios_problem(name, ios, minimum="", maximum="", major=False, whose="This"):
    """Why `name`, made for iOS `minimum` to `maximum` ("", or no version: no
    bound), can't run on `ios`, or None: iOS itself says so only once the app
    is signed and sent. `major`: only the first number of `ios` is sure, so
    only that is compared. `whose` iPhone it is ("Their": Side by Side's)."""
    have, low, high = ([n for n in version_numbers(t or "")][:1 if major else None] for t in (ios, minimum, maximum))
    if not have:
        return None
    here = "%s iPhone runs iOS %s." % (whose, have[0] if major else ios)
    if low and not at_least(have, low):
        return "%s needs iOS %s or later. %s" % (name, minimum, here)
    if high and not at_least(high, have):
        return "%s is for iOS %s and earlier. %s" % (name, maximum, here)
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


def repo_gone(repo):
    """Whether `repo` is gone from GitHub (taken down, private): its page is
    refused, not rate-limited."""
    try:
        r = client(15).head("https://github.com/%s" % repo)
        r.read()
        return not r.ok and r.status != 429
    except http.HttpError:
        return False


def latest(build, channel, ios):
    """The newest `build` on `channel` that runs on iOS `ios` ("27.2"),
    without downloading it."""
    entry = package(build)
    if entry is not None and entry["own"]:
        return _user_latest(entry, channel)
    if build == ALTSTORE:
        found = altstore_versions(ios)
        if not found:
            raise CatalogError("%s lists no AltStore from 2.3 on for iOS %s." % (ALTSTORE_SOURCE, ios))
        return found[0]
    if build == MADEIRA and channel == NIGHTLY:
        found = madeira_builds(1)
        if not found:
            raise CatalogError("Madeira's CI has no build of main to install right now. Try again later.")
        return found[0]
    if build == MADEIRA:
        location = redirect_of("https://github.com/%s/releases/latest" % MADEIRA_REPO)
        tag = tag_of(location)
        if not tag:
            raise CatalogError("no release tag in %s" % location)
        if not madeira_stable(tag):
            raise CatalogError("Madeira has no stable release from 0.2.0 on yet: pick Nightly.")
        version = tag.lstrip("v")
        return Release(version, "https://github.com/%s/releases/download/%s/Madeira-%s.ipa" % (
            MADEIRA_REPO, tag, version), tag)
    if build == CUSTOM:
        raise CatalogError("A custom IPA isn't downloaded.")
    if BETA and build == SIDEINSTALLER:
        return beta_release()
    repo, asset = REPOS[build], ASSETS[build]
    if channel == STABLE:
        url = "https://github.com/%s/releases/latest/download/%s" % (repo, asset)
    else:
        url = "https://github.com/%s/releases/download/nightly/%s" % (repo, asset)
    try:
        location = redirect_of(url)
    except CatalogError as e:
        if build == LIVECONTAINER and repo_gone(repo):
            log("catalog: %s isn't on GitHub (%s); taking its last nightly from the copy" % (repo, e))
            return Release("nightly (18 September 2026)", LC_MIRROR, LC_MIRROR_SHA256, LC_MIRROR_SHA256,
                           date="2026-09-18")
        raise
    if channel == STABLE:
        tag = tag_of(location)
        if not tag:
            raise CatalogError("no release tag in %s" % location)
        return Release(tag.lstrip("v"), location, tag)
    return Release("nightly", location, upload_id(location))


def _user_latest(entry, channel):
    """The newest of a package of the user's: a link as it answers now
    (its ETag or date says whether the kept copy is it), a repository's
    stable or nightly release -- by the redirect first, as the built-in
    ones are got, and by the API when the asset's name has changed."""
    if entry["kind"] == "link":
        url = entry["url"]
        # The version read out of the IPA itself, or none yet: the
        # link's file name is not a version and is never shown as one.
        version = entry.get("version") or ""
        try:
            r = client(20).head(url)
            r.read()
            if r.ok:
                mark = r.headers.get("ETag") or "%s/%s" % (r.headers.get("Last-Modified") or "",
                                                           r.content_length() or "")
                return Release(version, url, mark.strip("/") or url)
        except http.HttpError:
            pass
        return Release(version, url, url)
    repo = entry["repo"]
    asset = entry["nightly_asset"] if channel == NIGHTLY else entry["asset"]
    asset = asset or entry["asset"] or entry["nightly_asset"]
    if asset:
        url = "https://github.com/%s/releases/%s/%s" % (
            repo, "download/nightly" if channel == NIGHTLY else "latest/download", asset)
        try:
            location = redirect_of(url)
            if channel == NIGHTLY:
                return Release("nightly", location, upload_id(location))
            tag = tag_of(location)
            if tag:
                return Release(tag.lstrip("v"), location, tag)
        except CatalogError:
            pass
    releases = _repo_releases(repo)
    release = _nightly_release(releases) if channel == NIGHTLY else _stable_release(releases)
    picked = _pick_asset(release, entry["name"], repo, asset) if release else None
    if picked is None:
        raise CatalogError("%s has no %s release with an IPA in it any more."
                           % (repo, "nightly" if channel == NIGHTLY else "stable"))
    found = _release_of(release, picked)
    if channel == NIGHTLY:
        found.version = "nightly"
    return found


def beta_release():
    """The SideInstaller beta on siboot's beta site, as sideinstaller.json
    there describes it."""
    try:
        r = client(20).get(BETA + "/sideinstaller.json")
        if not r.ok:
            r.read()
            raise CatalogError("HTTP %d" % r.status)
        about = r.json()
        version, build, sha256 = (about[k] for k in ("version", "build", "sha256"))
        if not re.fullmatch("[0-9a-f]{64}", sha256):
            raise ValueError
    except (http.HttpError, CatalogError) as e:
        raise CatalogError(NO_BETA % e)
    except (KeyError, TypeError, ValueError):
        raise CatalogError(NO_BETA % host_of(BETA))
    return Release("%s beta (%s)" % (version, build), BETA + "/SideInstaller.ipa", sha256, sha256,
                   date=str(about.get("date") or ""))


def versions(build, channel, ios):
    """The versions the Advanced picker offers for `build` on `channel`,
    newest first."""
    entry = package(build)
    if build == ALTSTORE and not (entry and entry["own"]):
        return altstore_versions(ios)
    if build == MADEIRA and channel == NIGHTLY and not (entry and entry["own"]):
        return madeira_builds(10)
    if build == CUSTOM:
        return []
    if channel == NIGHTLY:
        # One row: the nightly as it stands, with the version its
        # release or asset names ("" when neither does -- app.py
        # reads that one out of the IPA) and the date its IPA was
        # put there, so the picker shows both (Ann).
        entry = package(build) or {}
        repo = entry.get("repo") or ""
        try:
            release = _nightly_release(_repo_releases(repo)) if repo else None
        except CatalogError:
            return []   # unreadable: the card's plain Latest row, no error
        if release is None:
            return []
        exact = entry.get("nightly_asset") or ASSETS.get(build, "")
        asset = _pick_asset(release, entry.get("name") or name_of(build), repo, exact)
        if asset is None:
            return []
        found = _release_of(release, asset)
        found.version = _release_version(release, asset, NIGHTLY)
        found.date = str(asset.get("updated_at") or release.get("published_at") or "")[:10]
        return [found]
    if entry is not None and entry["own"]:
        if entry["kind"] != "repo":
            return []
        out = []
        for r in _repo_releases(entry["repo"]):
            if r.get("prerelease") or r.get("tag_name") == "nightly":
                continue
            asset = _pick_asset(r, entry["name"], entry["repo"], entry["asset"])
            if asset is not None:
                out.append(_release_of(r, asset))
        return out
    # The same answer the update check reads (one ETag, one request
    # between them), not a second asking of the same repository.
    out = []
    for r in _repo_releases(REPOS[build]):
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


# GitHub's API allows 60 requests an hour without signing in, counted
# against the network's address -- shared with everyone behind the same
# proxy exit. So answers are kept with their ETag (github-api-cache.json):
# asking again sends If-None-Match, and an unchanged answer comes back
# 304, which GitHub doesn't count. When the limit is used up, when it
# resets is kept too, and nothing asks again before then: a caller that
# can use the last answer gets it (`stale_ok`, the version picker and
# adding a package by hand), the background round hears RateLimited
# and stops whole instead of walking into the limit package by package.
_API_FILE = "github-api-cache.json"
_api_lock = threading.Lock()    # the cache itself, held only to read/write it
_api_locks = {}                 # path -> Lock: one asking per answer at a time
_api_cache = None               # {"limited_until": epoch, "answers": {path: {etag, body}}}


def _api_state():
    global _api_cache
    if _api_cache is None:
        _api_cache = {"limited_until": 0.0, "answers": {}}
        try:
            with open(state.path(_API_FILE), "rb") as f:
                saved = json.load(f)
        except (OSError, ValueError):
            saved = None
        if isinstance(saved, dict):
            if isinstance(saved.get("limited_until"), (int, float)):
                _api_cache["limited_until"] = float(saved["limited_until"])
            answers = saved.get("answers")
            if isinstance(answers, dict):
                for path, answer in answers.items():
                    if isinstance(path, str) and isinstance(answer, dict) \
                            and isinstance(answer.get("etag"), str) and "body" in answer:
                        _api_cache["answers"][path] = answer
    return _api_cache


def _save_api_state():
    try:
        state.write_private(state.path(_API_FILE), json.dumps(_api_cache))
    except OSError:
        pass                    # the memory copy still serves this run


def _rate_reset(headers, now):
    """When the limit lifts, from GitHub's own headers: Retry-After
    (seconds, a secondary limit) or X-RateLimit-Reset (epoch)."""
    try:
        after = float(headers.get("Retry-After"))
        if after > 0:
            return now + after
    except (TypeError, ValueError):
        pass
    try:
        reset = float(headers.get("X-RateLimit-Reset"))
        if reset > now:
            return reset
    except (TypeError, ValueError):
        pass
    return now + 900


def api(path, stale_ok=True):
    """GitHub's API, through the ETag cache above. One asking per
    answer at a time, so two packages from one repository -- or the
    update check and the version picker -- share the one answer
    between them; different repositories still ask side by side."""
    with _api_lock:
        asking = _api_locks.setdefault(path, threading.Lock())
    with asking:
        with _api_lock:
            kept = _api_state()
            cached = kept["answers"].get(path)
            limited_until = kept["limited_until"]
        now = time.time()
        if limited_until > now:
            if stale_ok and cached is not None:
                return json.loads(json.dumps(cached["body"]))
            raise RateLimited(limited_until)
        headers = {"Accept": "application/vnd.github+json"}
        if cached is not None and cached["etag"]:
            headers["If-None-Match"] = cached["etag"]
        try:
            r = client(20).get("https://api.github.com/" + path, headers=headers)
            if r.status == 304 and cached is not None:
                r.read()
                return json.loads(json.dumps(cached["body"]))
            if r.status in (403, 429):
                body = r.read()
                limited = r.status == 429 or r.headers.get("Retry-After") \
                    or r.headers.get("X-RateLimit-Remaining") == "0" \
                    or b"rate limit" in body.lower()
                if not limited:
                    raise CatalogError("GitHub's API answered HTTP %d" % r.status)
                limited_until = _rate_reset(r.headers, now)
                with _api_lock:
                    kept["limited_until"] = limited_until
                    _save_api_state()
                if stale_ok and cached is not None:
                    return json.loads(json.dumps(cached["body"]))
                raise RateLimited(limited_until)
            if not r.ok:
                r.read()
                raise CatalogError("GitHub's API answered HTTP %d" % r.status)
            body = r.json()
        except http.HttpError as e:
            raise CatalogError("GitHub's API: %s" % e)
        with _api_lock:
            etag = r.headers.get("ETag") or ""
            if etag and len(json.dumps(body)) <= 1000000:
                kept["answers"].pop(path, None)
                kept["answers"][path] = {"etag": etag, "body": body}
                while len(kept["answers"]) > 24:
                    kept["answers"].pop(next(iter(kept["answers"])))
            if r.headers.get("X-RateLimit-Remaining") == "0":
                # That was the last of the hour: say so now, so the
                # next asking doesn't walk into it to find out.
                kept["limited_until"] = _rate_reset(r.headers, now)
            _save_api_state()
        return json.loads(json.dumps(body))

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
            raise CatalogError("AltStore's source answered HTTP %d." % r.status)
        doc = r.json()
    except http.HttpError as e:
        raise CatalogError("Couldn't reach AltStore's source (%s)." % e)
    app = next((a for a in (doc.get("apps") or [] if isinstance(doc, dict) else [])
                if isinstance(a, dict) and a.get("bundleIdentifier") == "com.rileytestut.AltStore"), None)
    if app is None:
        raise CatalogError("AltStore's source doesn't list AltStore.")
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
        log("catalog: %s is %s %s already: not downloaded again" % (dest, name_of(build), k.get("version")))
        return dest
    try:
        os.makedirs(downloads_dir(), exist_ok=True)
    except OSError as e:
        raise CatalogError("Couldn't make siboot V's downloads folder: %s" % e)
    part = dest[:-len(".ipa")] + ".part"
    size, sha256 = fetch(release.url, part, progress)
    if release.sha256 and release.sha256.lower() != sha256:
        _remove(part)
        raise CatalogError("The download isn't the file expected (SHA-256 %s, not %s), so it isn't installed."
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
        raise CatalogError("What came from %s isn't an IPA (an error page, say)." % host_of(release.url))
    os.replace(part, dest)
    keep_info(dest, {"build": build, "channel": channel, "version": release.version, "key": release.key,
                     "size": size, "sha256": sha256, "name": name_of(build)})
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
    return "%d of %d MB" % (mb, max(total // 1000000, mb)) if total > 0 else "%d MB" % mb


# How long a download waits for its server's answer, and then for more of the file (s).
ANSWER, STALLED = 60, 30
# The pauses (s) before one that broke off is asked for again, while nothing new comes: before the file has started to
# arrive, and after.
FIRST_PAUSES, PAUSES = (1, 3), (2, 4, 8, 15)
IDENTITY = {"Accept-Encoding": "identity"}      # its bytes as they are, so the rest can be asked for


class _Part:
    """What has arrived of a download, in `dest`: `etag`, `total` the file's,
    None and 0 when the server doesn't say."""

    def __init__(self, dest):
        self.file, self.etag, self.changed = open(dest, "wb"), None, None
        self.start_over()

    def start_over(self):
        self.file.seek(0)
        self.file.truncate()
        self.digest, self.size, self.total, self.pending, self.held = hashlib.sha256(), 0, 0, [], 0

    def add(self, piece):
        self.digest.update(piece)
        self.size += len(piece)
        self.pending.append(piece)
        self.held += len(piece)
        if self.held >= 4 << 20:
            self.flush()

    def flush(self):
        self.file.write(b"".join(self.pending))
        self.pending, self.held = [], 0

    def request(self):
        """The headers that ask for what's missing, of the same file."""
        if not self.size:
            return IDENTITY
        same = self.changed if (self.etag or "W/").startswith("W/") else self.etag     # a weak ETag can't be used here
        return dict(IDENTITY, Range="bytes=%d-" % self.size, **({"If-Range": same} if same else {}))

    def takes(self, r):
        """Whether an answer's body goes on from here, or starts the file."""
        etag = r.headers.get("ETag")
        if r.status == 200:
            self.start_over()
            self.total, self.etag, self.changed = r.content_length() or 0, etag, r.headers.get("Last-Modified")
            return True
        # "bytes <first>-<last>/<size>". GitHub's storage takes no notice of If-Range: the ETag tells another file.
        said = re.match(r"bytes (\d+)-\d+/(\d+)?", r.headers.get("Content-Range") or "")
        return bool(said) and int(said[1]) == self.size and (not self.etag or etag in (None, self.etag))


def fetch(url, dest, progress):
    """`url` into `dest`, written 4 MB at a time; its size and SHA-256.
    `progress` gets the bytes done and the total, 0 when the server doesn't
    say it. A download that drops or stalls goes on from where it stopped, as
    SideInstaller's does (ResumingDownload): the rest is asked of the storage
    link `url` redirects to, and of `url` again once that has expired. What
    ends it early, a cancel raised by `progress` included, leaves no part of a
    file behind."""
    part = None
    try:
        part = _Part(dest)
        _fetch(url, part, progress)
        part.flush()
    except OSError as e:
        _discard(part, dest)
        raise CatalogError("Couldn't write the download: %s" % (e.strerror or e))
    except BaseException:
        _discard(part, dest)
        raise
    part.file.close()
    return part.size, part.digest.hexdigest()


def _discard(part, dest):
    if part is not None:
        part.file.close()
    _remove(dest)


def _fetch(url, part, progress):
    begun, tries, storage = False, 0, None
    while True:
        before, link, r = part.size, storage or url, None
        try:
            r = client(STALLED if begun else ANSWER).get(link, headers=part.request())
            if r.status == 416 and part.total and part.size == part.total:
                return
            if r.status in (200, 206):
                if part.takes(r):
                    begun, storage = True, r.url
                    # In this order: a cancel from here on finds the download to end.
                    r.stoppable()
                    r.patience(STALLED)
                    progress(part.size, part.total)
                    for piece in iter(r.chunk, b""):
                        part.add(piece)
                        progress(part.size, part.total)
                    progress(part.size, part.total)     # a cancel looks like the end when the size isn't known
                    if part.size >= part.total:
                        return
                    why = "The download stopped at %d of %d bytes." % (part.size, part.total)
                else:
                    part.start_over()
                    storage, why = None, "%s sent another part, or another file, than the one asked for." % host_of(link)
            else:
                refusal = CatalogError("%s answered HTTP %d" % (host_of(link), r.status))
                later = r.headers.get("Retry-After")
                r.read()
                if link == storage and not later:
                    storage = None      # expired, most likely: `url` leads to a new one, or gives the answer
                    continue
                if later or r.status not in range(500, 600):
                    raise refusal
                why = str(refusal)
        except http.HttpError as e:
            progress(part.size, part.total)     # a cancel hangs up on it
            broke = CatalogError(("The download broke off: %s" % e) if begun else
                                 "Couldn't download from %s: %s" % (host_of(link), e))
            # Waiting longer where nothing answers, or for a certificate that isn't trusted, only takes longer.
            if e.__cause__ is None or isinstance(e.__cause__, ssl.SSLCertVerificationError) or (e.timeout and not begun):
                raise broke
            why = str(broke)
        finally:
            if r is not None:
                r.close()
        tries = 0 if part.size > before else tries + 1
        pauses = PAUSES if begun else FIRST_PAUSES
        if tries > len(pauses):
            raise CatalogError(why)
        pause = pauses[tries - 1] if tries else 1
        log("catalog: %s Asking for %s in %d s" % (why, "the rest" if part.size else "it again", pause))
        until = time.monotonic() + pause
        while time.monotonic() < until:
            time.sleep(min(0.2, pause))
            progress(part.size, part.total)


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
        raise CatalogError("The CI build isn't a zip.")
    try:
        name = next((n for n in z.namelist() if n.lower().endswith(".ipa")), None)
        if name is None:
            raise CatalogError("The CI build holds no IPA.")
        size = 0
        with z.open(name) as src, open(dest, "wb") as out:
            while True:
                piece = src.read(4 << 20)
                if not piece:
                    return size
                out.write(piece)
                size += len(piece)
    except (zipfile.BadZipFile, OSError, EOFError) as e:
        raise CatalogError("Couldn't unpack %s: %s" % (name, e))
    finally:
        z.close()


def is_zip(path):
    """An IPA is a zip: an error page or a cut-off download isn't."""
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"PK\x03\x04"
    except OSError:
        return False

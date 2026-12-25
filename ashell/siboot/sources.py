"""Tools › Sources, as SideInstaller has it: AltStore-format sources (an
AltSource, or SideStore's with beta tracks), FrizzleM's own first (with
SideInstaller in it; it can't be removed), any other the user adds by its
link, and SideStore's, AltStore's and LiveContainer's suggested. Their apps
and versions show there, and an app installs as a custom IPA does. Of an app's
versions the newest one this iPhone's iOS runs is offered, and the rest are
its history (SideInstaller 2.7.0). Parsing and fetching from BariStore's
store."""

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor

from . import VERSION, catalog, http, state
from .log import line as log

# FrizzleM's own source, which every copy starts with and can't remove:
# SideInstaller is in it, kept up to date with each release.
BUILT_IN = "https://raw.githubusercontent.com/FrizzleM/SideInstaller/main/frizzlem.json"

# Suggested sources, one tap to add: vaeann's SideStore and
# LiveContainer + SideStore (the builds this fork installs), AltStore's official.
SUGGESTED = [
    ("https://github.com/vaeann/SideStore/releases/download/nightly/apps_sidestore.json", "SideStore"),
    ("https://apps.altstore.io", "AltStore"),
    ("https://github.com/vaeann/LiveContainer/releases/download/1.0/apps_ss_lc.json", "LiveContainer + SideStore"),
]


def client():
    return http.Client(timeout=30, user_agent="siboot/%s" % VERSION)


def _source(url, name, error=""):
    return {"url": url, "name": name, "error": error}


def sources():
    """The user's sources, FrizzleM's first. A saved error is never read back:
    one an earlier run saved showed as soon as the page opened, before the
    new fetch had even started (BariStore 1.1.0)."""
    try:
        with open(state.path("sources.json"), "rb") as f:
            saved = json.load(f)
    except (OSError, ValueError):
        saved = []
    out = [_source(BUILT_IN, "FrizzleM 的软件源")]
    for s in saved if isinstance(saved, list) else []:
        if isinstance(s, dict) and isinstance(s.get("url"), str) and s["url"] != BUILT_IN and \
                not any(o["url"] == s["url"] for o in out):
            out.append(_source(s["url"], s.get("name") if isinstance(s.get("name"), str) else s["url"]))
    return out


def suggested(listed):
    """The suggested sources the user's list doesn't have."""
    return [_source(u, n) for u, n in SUGGESTED if not any(s["url"] == u for s in listed)]


def save_sources(listed):
    kept = [{"url": s["url"], "name": s["name"]} for s in listed if s["url"] != BUILT_IN]
    try:
        state.write_private(state.path("sources.json"), json.dumps(kept, indent=2))
    except OSError:
        pass


def get(c, url, accept):
    """A GET tried again (after 1 s, then 3 s) when it got no answer at all or
    a server error: a connection can get lost (back from the background
    especially), and a source that failed at once answered a moment later
    (BariStore 1.1.0). A request that timed out isn't tried again."""
    waits = [1, 3]
    while True:
        try:
            r = c.get(url, headers={"Accept": accept})
            if r.status < 500 or not waits:
                return r
            r.read()
            why = "HTTP %d" % r.status
        except http.HttpError as e:
            if e.timeout:
                raise http.HttpError("它没有及时响应", True)
            if not waits:
                raise
            why = str(e)
        wait = waits.pop(0)
        log("软件源：%s：%s；%d 秒后重试" % (url, why, wait))
        time.sleep(wait)


def _text(v, k):
    x = v.get(k) if isinstance(v, dict) else None
    if isinstance(x, str):
        return x
    if isinstance(x, (int, float)) and not isinstance(x, bool):
        return str(x)
    return ""


def _size(v, k="size"):
    x = v.get(k) if isinstance(v, dict) else None
    return x if isinstance(x, int) and not isinstance(x, bool) and x >= 0 else 0


def screenshots(a):
    """Screenshots as AltSources give them: `screenshots` as URLs, as
    {imageURL, width, height} objects, or as {iphone: […], ipad: […]}; or the
    legacy `screenshotURLs`."""
    def url(v):
        if isinstance(v, str):
            return v
        if isinstance(v, dict) and isinstance(v.get("imageURL"), str):
            return v["imageURL"]
        return None

    def urls(v):
        return [u for u in (url(x) for x in v) if u] if isinstance(v, list) else []

    s = a.get("screenshots")
    out = urls(s.get("iphone")) + urls(s.get("ipad")) if isinstance(s, dict) else urls(s)
    if not out:
        out = urls(a.get("screenshotURLs"))
    return [u for u in out if u.startswith(("https://", "http://"))][:6]


def parse_source(doc, source):
    """Parses an AltSource document (versions[], newest first, or the legacy
    flat fields), with the beta tracks of SideStore's format
    (`releaseChannels`: a track name and its releases, newest first).
    (name, apps)"""
    name = _text(doc, "name") or source["name"]

    def version(v, channel):
        return {"source": name, "source_url": source["url"], "channel": channel, "version": _text(v, "version"),
                "date": _text(v, "date"), "url": _text(v, "downloadURL"), "size": _size(v),
                "sha256": _text(v, "sha256"), "min_os": _text(v, "minOSVersion"),
                "max_os": _text(v, "maxOSVersion"), "notes": _text(v, "localizedDescription"),
                "warning": "这是测试版通道（%s）：预发布版本可能不稳定。" % channel if channel else ""}

    apps = []
    for a in doc.get("apps") or [] if isinstance(doc, dict) else []:
        if not isinstance(a, dict):
            continue
        bundle_id = _text(a, "bundleIdentifier")
        if not bundle_id:
            continue
        tracks = []
        for t in a.get("releaseChannels") or [] if isinstance(a.get("releaseChannels"), list) else []:
            releases = t.get("releases") if isinstance(t, dict) else None
            track = _text(t, "track").strip().lower()
            releases = [v for v in releases if isinstance(v, dict)] if isinstance(releases, list) else []
            if track and releases and not any(t == track for t, _ in tracks):
                tracks.append((track, releases))
        listed = a.get("versions") if isinstance(a.get("versions"), list) else []
        versions = [version(v, "") for v in listed if isinstance(v, dict)]
        if not versions:
            versions = [version(v, "") for t, releases in tracks if t == "stable" for v in releases]
        if not versions and _text(a, "downloadURL"):
            versions.append({"source": name, "source_url": source["url"], "channel": "",
                             "version": _text(a, "version"), "date": _text(a, "versionDate"),
                             "url": _text(a, "downloadURL"), "size": _size(a), "sha256": "",
                             "min_os": _text(a, "minOSVersion"), "max_os": _text(a, "maxOSVersion"),
                             "notes": _text(a, "versionDescription"), "warning": ""})
        for t, releases in tracks:
            if t != "stable":
                versions += [version(v, t) for v in releases]
        versions = [v for v in versions if v["url"]]
        if not versions:
            continue
        apps.append({"key": bundle_id, "bundle_id": bundle_id, "name": _text(a, "name"),
                     "developer": _text(a, "developerName"), "subtitle": _text(a, "subtitle"),
                     "description": _text(a, "localizedDescription"), "icon": _text(a, "iconURL"),
                     "tint": _text(a, "tintColor"), "category": _text(a, "category").lower(),
                     "screenshots": screenshots(a), "versions": versions})
    return name, apps


def ios_range(v):
    """The iOS versions a listed version takes, as its source says: "iOS
    18.0+"; "" for all."""
    low, high = v.get("min_os") or "", v.get("max_os") or ""
    if not high:
        return "iOS %s+" % low if low else ""
    return "iOS %s–%s" % (low, high) if low else "iOS ≤ %s" % high


def _shown(app, v, ios, major):
    """A listed version for the page; `why` it can't be installed on `ios`,
    "" when it can as far as its source says."""
    out = {k: v.get(k) or "" for k in ("version", "date", "url", "size", "channel", "source", "warning")}
    out["why"] = catalog.ios_problem(app["name"], ios, v.get("min_os"), v.get("max_os"), major) or ""
    out["ios"] = ios_range(v) if out["why"] else ""
    return out


def _split(app, ios, major):
    """An app's versions as (offered, the others): from each source and track
    the newest that runs on `ios`, or the newest of all when none does."""
    groups = {}
    for v in app["versions"]:
        groups.setdefault((v.get("source_url"), v.get("channel")), []).append(v)
    runs = lambda v: catalog.ios_problem("", ios, v.get("min_os"), v.get("max_os"), major) is None
    offered = [next((v for v in listed if runs(v)), listed[0]) for listed in groups.values()]
    return offered, [v for v in app["versions"] if not any(v is o for o in offered)]


def shown(apps, ios, major):
    """The catalog as the page lists it: each app with the versions offered on
    iOS `ios` (`major`: only its first number is sure) and how many `more`
    there are. The page asks for those when it opens the app (`history`): its
    state, sent every second or so, stays small."""
    out = []
    for a in apps:
        offered, others = _split(a, ios, major)
        out.append(dict(a, versions=[_shown(a, v, ios, major) for v in offered], more=len(others)))
    return out


def history(app, ios, major):
    """The versions of an app that `shown` leaves out."""
    return [_shown(app, v, ios, major) for v in _split(app, ios, major)[1]]


def refresh():
    """Fetches every source (at the same time); the cached catalog stands in
    for sources that don't answer. (catalog, sources)"""
    listed = sources()
    c = client()

    def fetch(s):
        try:
            r = get(c, s["url"], "application/json")
            if not r.ok:
                r.read()
                return "软件源返回了 HTTP %d" % r.status
            doc = r.json()
            return doc if isinstance(doc, dict) else "不是 AltSource 格式的软件源"
        except http.HttpError as e:
            return "无法连接该软件源（%s）" % e

    with ThreadPoolExecutor(max(1, min(len(listed), 8))) as pool:
        results = list(pool.map(fetch, listed))
    cached = cached_catalog()
    merged = {}
    for s, doc in zip(listed, results):
        if isinstance(doc, dict):
            s["name"], apps = parse_source(doc, s)
            s["error"] = ""
        else:
            log("sources: %s: %s" % (s["url"], doc))
            s["error"] = doc
            apps = [dict(a, versions=its) for a, its in (
                (a, [v for v in a["versions"] if v.get("source_url") == s["url"]]) for a in cached) if its]
        for app in apps:
            have = merged.get(app["key"])
            if have is None:
                merged[app["key"]] = app
                continue
            had = {(v["source_url"], v["channel"]) for v in have["versions"]}
            have["versions"] = have["versions"] + [v for v in app["versions"]
                                                   if (v["source_url"], v["channel"]) not in had]
            for k in ("icon", "screenshots", "category"):
                if not have[k]:
                    have[k] = app[k]
    found = [merged[k] for k in sorted(merged)]
    try:
        os.makedirs(state.home(), exist_ok=True)
        with open(state.path("catalog.json"), "w", encoding="utf-8") as f:
            json.dump(found, f)
    except OSError:
        pass
    save_sources(listed)
    return found, listed


def cached_catalog():
    try:
        with open(state.path("catalog.json"), "rb") as f:
            c = json.load(f)
        return [a for a in c if isinstance(a, dict) and isinstance(a.get("versions"), list)] \
            if isinstance(c, list) else []
    except (OSError, ValueError):
        return []

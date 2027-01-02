"""The install list the user edits: hide, restore, reorder, and packages
of their own from a GitHub repository or an IPA link."""

import io
import json
import os
import plistlib
import struct
import threading
import time
import unittest
import zipfile
from unittest import mock

import helpers  # noqa: F401  (scratch home first)
from siboot import app as app_mod, catalog, customize, http, state


class FakeResponse:
    def __init__(self, status):
        self.status = status
        self.ok = 200 <= status < 300
        self.headers = {"Content-Type": "application/octet-stream"}

    def read(self):
        return b""

    def content_length(self):
        return None

    def close(self):
        pass


class FakeClient:
    def __init__(self, status):
        self.status = status

    def head(self, url):
        return FakeResponse(self.status)

    def get(self, url):
        return FakeResponse(self.status)


def png(side, fill=b""):
    return customize.PNG + b"\0\0\0\rIHDR" + struct.pack(">II", side, side) + b"\x08\x06\0\0\0" + fill


def ipa_bytes():
    """An IPA with a big file in it and two loose icons: 120 and 180."""
    out = io.BytesIO()
    info = {"CFBundleIdentifier": "com.example.foo", "CFBundleShortVersionString": "3.8.16",
            "CFBundleIcons": {"CFBundlePrimaryIcon": {
                "CFBundleIconFiles": ["AppIcon60x60"], "CFBundleIconName": "AppIcon"}}}
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
        z.writestr("Payload/Foo.app/big.bin", b"\0" * 600000)
        z.writestr("Payload/Foo.app/Info.plist", plistlib.dumps(info))
        z.writestr("Payload/Foo.app/AppIcon60x60@2x.png", png(120, b"a" * 2000))
        z.writestr("Payload/Foo.app/AppIcon60x60@3x.png", png(180, b"b" * 3000))
    return out.getvalue()


class RangeResponse:
    def __init__(self, status, url, body=b"", headers=None):
        self.status, self.url, self.body = status, url, body
        self.ok = 200 <= status < 300
        self.headers = http.Headers(headers or {})
        self.body_read = False

    def content_length(self):
        try:
            return int(self.headers.get("Content-Length"))
        except (TypeError, ValueError):
            return None

    def read(self):
        self.body_read = True
        return self.body

    def close(self):
        pass


class RangeClient:
    """A server holding one file, answering HEAD and Range as told."""

    def __init__(self, data, refuse=False, head_status=200):
        self.data, self.refuse, self.head_status = data, refuse, head_status
        self.fetched, self.ranges, self.whole = 0, [], None

    def head(self, url, headers=None):
        # Like raw.githubusercontent: a plain HEAD (the client asks
        # for gzip) gets a weak ETag, an identity one the strong
        # ETag the Range answers carry. Asking HEAD for anything
        # else makes the two look like different files.
        etag = '"v1"' if (headers or {}).get("Accept-Encoding") == "identity" else 'W/"v1"'
        return RangeResponse(self.head_status, url, headers={
            "Content-Length": str(len(self.data)), "ETag": etag})

    def get(self, url, headers=None):
        asked = (headers or {}).get("Range", "")
        first, last = (int(n) for n in asked.removeprefix("bytes=").split("-"))
        self.ranges.append((first, last))
        if self.refuse:
            self.whole = RangeResponse(200, url, self.data,
                                       {"Content-Length": str(len(self.data))})
            return self.whole
        body = self.data[first:last + 1]
        self.fetched += len(body)
        return RangeResponse(206, url, body, {
            "Content-Length": str(len(body)), "ETag": '"v1"',
            "Content-Range": "bytes %d-%d/%d" % (first, last, len(self.data))})


def release(tag, names, prerelease=False, draft=False):
    return {"tag_name": tag, "name": tag, "prerelease": prerelease, "draft": draft,
            "published_at": "2026-12-01T00:00:00Z",
            "assets": [{"name": n, "browser_download_url": "https://example.test/" + n,
                        "size": 10, "updated_at": "2026-12-02T00:00:00Z",
                        "digest": "sha256:" + "ab" * 32} for n in names]}


class Packages(unittest.TestCase):
    def setUp(self):
        self.path = state.path("install-packages.json")
        if os.path.exists(self.path):
            os.remove(self.path)
        catalog._registry_cache = None

    def tearDown(self):
        self.setUp()

    def keys(self):
        return [b["key"] for b in catalog.visible_packages()]

    def test_builtin_list_unchanged_by_default(self):
        self.assertEqual(self.keys(), list(catalog.ALL))
        self.assertEqual(catalog.hidden_packages(), [])
        self.assertEqual(catalog.channels(catalog.SIDESTORE), [catalog.STABLE, catalog.NIGHTLY])

    def test_hide_restore_and_reorder(self):
        catalog.remove_package(catalog.MADEIRA)
        self.assertNotIn(catalog.MADEIRA, self.keys())
        self.assertEqual([b["key"] for b in catalog.hidden_packages()], [catalog.MADEIRA])
        catalog.restore_package(catalog.MADEIRA)
        self.assertIn(catalog.MADEIRA, self.keys())
        order = [k for k in self.keys() if k != catalog.CUSTOM][::-1]
        catalog.reorder_packages(order)
        self.assertEqual(self.keys(), order + [catalog.CUSTOM])
        with self.assertRaises(catalog.CatalogError):
            catalog.reorder_packages(order[:-1])

    def test_custom_cannot_hide_and_broken_file_falls_back(self):
        catalog.remove_package(catalog.CUSTOM)
        self.assertIn(catalog.CUSTOM, self.keys())
        with open(self.path, "w") as f:
            f.write("{broken")
        catalog._registry_cache = None
        self.assertEqual(self.keys(), list(catalog.ALL))

    def repo(self, releases, redirect=None):
        def api(path):
            return releases
        def gone(url):
            raise catalog.CatalogError("HTTP 404")
        return mock.patch.object(catalog, "api", api), \
            mock.patch.object(catalog, "redirect_of", redirect or gone)

    def test_add_repository_with_nightly(self):
        rels = [release("nightly", ["Foo.ipa"], prerelease=True),
                release("v1.2", ["Foo.ipa", "notes.txt"])]
        a, b = self.repo(rels)
        with a, b:
            entry = catalog.add_package("", "repo", "https://github.com/someone/Foo")
        self.assertEqual(entry["name"], "Foo")
        self.assertEqual(entry["channels"], [catalog.STABLE, catalog.NIGHTLY])
        self.assertIn(entry["key"], self.keys())
        self.assertEqual(self.keys()[-1], catalog.CUSTOM)
        self.assertTrue(catalog.is_user(entry["key"]))
        self.assertEqual(catalog.from_key(entry["key"]), entry["key"])
        catalog.remove_package(entry["key"])
        self.assertNotIn(entry["key"], self.keys())
        self.assertEqual(catalog.hidden_packages(), [], "a deleted package is not hidden")

    def test_add_repository_stable_only_and_duplicates(self):
        a, b = self.repo([release("v1", ["Bar.ipa"])])
        with a, b:
            entry = catalog.add_package("Bar", "repo", "someone/Bar")
            self.assertEqual(entry["channels"], [catalog.STABLE])
            with self.assertRaises(catalog.CatalogError):
                catalog.add_package("Other", "repo", "someone/Bar")
            with self.assertRaises(catalog.CatalogError):
                catalog.add_package("Bar", "repo", "else/Thing")
            with self.assertRaises(catalog.CatalogError):
                catalog.add_package("SideStore", "repo", "else/Thing")

    def test_add_repository_no_ipa_and_many_ipas(self):
        a, b = self.repo([release("v1", ["notes.txt"])])
        with a, b, self.assertRaises(catalog.CatalogError):
            catalog.add_package("Nope", "repo", "someone/Nope")
        a, b = self.repo([release("v1", ["One.ipa", "Two.ipa"])])
        with a, b:
            with self.assertRaises(catalog.CatalogError):
                catalog.add_package("Nope", "repo", "someone/Nope")
            entry = catalog.add_package("Two", "repo", "someone/Nope")
            self.assertEqual(entry["asset"], "Two.ipa")

    def test_add_link(self):
        with mock.patch.object(catalog, "client", lambda timeout: FakeClient(200)):
            entry = catalog.add_package("", "link", "https://example.test/apps/Baz.ipa?x=1")
        self.assertEqual((entry["name"], entry["channels"]), ("Baz", [catalog.STABLE]))
        self.assertIn("Baz-", os.path.basename(catalog.kept_path(entry["key"], catalog.STABLE)))
        with mock.patch.object(catalog, "client", lambda timeout: FakeClient(404)):
            with self.assertRaises(catalog.CatalogError):
                catalog.add_package("Gone", "link", "https://example.test/Gone.ipa")
        with self.assertRaises(catalog.CatalogError):
            catalog.add_package("Nope", "link", "not a link")

    def test_user_latest_from_redirect_and_api(self):
        a, b = self.repo([release("v2", ["Foo-2.ipa"])])
        with a, b:
            entry = catalog.add_package("Foo", "repo", "someone/Foo")
        key = entry["key"]
        moved = lambda url: "https://github.com/someone/Foo/releases/download/v2/Foo-2.ipa"
        with mock.patch.object(catalog, "redirect_of", moved):
            got = catalog.latest(key, catalog.STABLE, "27.0")
        self.assertEqual((got.version, got.url),
                         ("2", "https://github.com/someone/Foo/releases/download/v2/Foo-2.ipa"))
        def gone(url):
            raise catalog.CatalogError("HTTP 404")
        a, _ = self.repo([release("v3", ["Foo-3.ipa"])])
        with mock.patch.object(catalog, "redirect_of", gone), a:
            got = catalog.latest(key, catalog.STABLE, "27.0")
        self.assertEqual((got.version, got.url), ("3", "https://example.test/Foo-3.ipa"))
        a, _ = self.repo([release("v3", ["Foo-3.ipa"]), release("v2", ["Foo-2.ipa"])])
        with a:
            self.assertEqual([v.version for v in catalog.versions(key, catalog.STABLE, "27.0")], ["3", "2"])

    def test_edit_own_package(self):
        a, b = self.repo([release("v1", ["Foo.ipa"])])
        with a, b:
            entry = catalog.add_package("Foo", "repo", "someone/Foo")
            key, place = entry["key"], self.keys().index(entry["key"])
            # Renaming in place: same key, same place, its own name and
            # repository are not duplicates of itself.
            renamed = catalog.edit_package(key, "Foo 2", "repo", "someone/Foo")
            self.assertEqual((renamed["key"], renamed["name"]), (key, "Foo 2"))
            self.assertEqual(self.keys().index(key), place)
            with self.assertRaises(catalog.CatalogError):
                catalog.edit_package(key, "SideStore", "repo", "someone/Foo")
            # Pointing it at another repository re-checks and re-finds
            # the channels there.
            a2, b2 = self.repo([release("nightly", ["Bar.ipa"], prerelease=True),
                                release("v2", ["Bar.ipa"])])
            with a2, b2:
                moved = catalog.edit_package(key, "Bar", "repo", "else/Bar")
            self.assertEqual((moved["repo"], moved["channels"]),
                             ("else/Bar", [catalog.STABLE, catalog.NIGHTLY]))
            # And to a link, and back: kind follows the form.
            with mock.patch.object(catalog, "client", lambda timeout: FakeClient(200)):
                linked = catalog.edit_package(key, "Bar", "link", "https://example.test/Bar.ipa")
            self.assertEqual((linked["kind"], linked["channels"]), ("link", [catalog.STABLE]))
        with self.assertRaises(catalog.CatalogError):
            catalog.edit_package(catalog.SIDESTORE, "Nope", "repo", "someone/Foo")
        with self.assertRaises(catalog.CatalogError):
            catalog.edit_package("user-000000000000", "Nope", "repo", "someone/Foo")

    def test_edit_carries_or_drops_kept_downloads(self):
        a, b = self.repo([release("v1", ["Foo.ipa"])])
        with a, b:
            entry = catalog.add_package("Foo", "repo", "someone/Foo")
        key = entry["key"]
        os.makedirs(catalog.downloads_dir(), exist_ok=True)
        kept = catalog.kept_path(key, catalog.STABLE)
        with open(kept, "wb") as f:
            f.write(b"ipa!")
        with open(catalog._info_path(kept), "w") as f:
            json.dump({"build": key, "name": "Foo", "channel": "stable",
                       "version": "1", "key": "v1", "size": 4}, f)
        a, b = self.repo([release("v1", ["Foo.ipa"])])
        with a, b:
            catalog.edit_package(key, "Foo 2", "repo", "someone/Foo")
        moved = catalog.kept_path(key, catalog.STABLE)
        self.assertTrue(os.path.exists(moved), "a rename carries the kept package")
        self.assertEqual(catalog.kept(moved)["name"], "Foo 2")
        with mock.patch.object(catalog, "client", lambda timeout: FakeClient(200)):
            catalog.edit_package(key, "Foo 2", "link", "https://example.test/Other.ipa")
        self.assertFalse(os.path.exists(moved), "a new source drops the old package")
        self.assertEqual(catalog._kept_of(key), [])

    def test_icon_read_a_piece_at_a_time(self):
        data = ipa_bytes()
        server = RangeClient(data)
        with http.RangeFile("https://example.test/Foo.ipa", server) as remote:
            icon, version = customize.ipa_icon_and_version(remote)
        self.assertEqual(version, "3.8.16", "the version its Info.plist says, in the same reading")
        self.assertEqual(icon, png(120, b"a" * 2000),
                         "the smallest icon at least 120 wide, as from a downloaded IPA")
        self.assertLess(server.fetched, len(data) // 4,
                        "only pieces of the IPA were fetched, not the whole file")
        # Where HEAD says nothing, the first byte asked for says it.
        server = RangeClient(data, head_status=405)
        with http.RangeFile("https://example.test/Foo.ipa", server) as remote:
            self.assertEqual(customize.ipa_icon(remote), png(120, b"a" * 2000))
        # A server that answers a range with the whole file is refused
        # without the body being read: never a whole download.
        server = RangeClient(data, refuse=True)
        remote = http.RangeFile("https://example.test/Foo.ipa", server)
        with self.assertRaises(http.HttpError):
            remote.read(10)
        self.assertFalse(server.whole.body_read)

    def test_added_package_gets_its_icon_in_the_background(self):
        with mock.patch.object(catalog, "client", lambda timeout: FakeClient(200)):
            entry = catalog.add_package("Foo", "link", "https://example.test/Foo.ipa")
        key = entry["key"]
        self.assertEqual(catalog.package_icon(key), "")
        with mock.patch.object(catalog, "client", lambda timeout: FakeClient(200)):
            self.assertEqual(catalog.latest(key, catalog.STABLE, "27.0").version, "",
                             "no version read yet: the link's file name is not shown as one")
        app = object.__new__(app_mod.App)
        app.lock, app._icon_fetching = threading.RLock(), set()
        app.this_ios = lambda: ("27.0", False)
        server = RangeClient(ipa_bytes())
        found = catalog.Release("latest", "https://example.test/Foo.ipa", "v1")
        with mock.patch.object(catalog, "latest", lambda *a: found), \
                mock.patch.object(catalog, "client", lambda timeout: server):
            app.fetch_package_icons([key])
            for _ in range(100):
                if catalog.package_icon(key):
                    break
                time.sleep(0.02)
        self.assertTrue(catalog.package_icon(key), "the icon arrived without downloading the IPA")
        with open(catalog.package_icon_path(key), "rb") as f:
            self.assertEqual(f.read(), png(120, b"a" * 2000))
        self.assertEqual(catalog.package(key)["version"], "3.8.16")
        with mock.patch.object(catalog, "client", lambda timeout: FakeClient(200)):
            self.assertEqual(catalog.latest(key, catalog.STABLE, "27.0").version, "3.8.16",
                             "the version read out of the package, not the file name")
        # Renaming keeps it; pointing the package elsewhere drops it
        # until the new package is read.
        with mock.patch.object(catalog, "client", lambda timeout: FakeClient(200)):
            catalog.edit_package(key, "Foo 2", "link", "https://example.test/Foo.ipa")
            self.assertEqual(catalog.package(key)["version"], "3.8.16")
            catalog.edit_package(key, "Foo 2", "link", "https://example.test/Other.ipa")
            self.assertEqual(catalog.package(key)["version"], "")
        catalog.remove_package(key)
        self.assertEqual(catalog.package_icon(key), "")

    def test_add_from_source_as_repository(self):
        self.assertEqual(catalog.repo_from_url(
            "https://github.com/someone/Foo/releases/download/v1/Foo.ipa"), "someone/Foo")
        self.assertEqual(catalog.repo_from_url("https://example.test/Foo.ipa"), "")
        self.assertEqual(catalog.repo_from_url("https://github.com/someone/Foo"), "")
        rels = [dict(release("nightly", ["Foo.ipa"], prerelease=True), name="Nightly 1.3"),
                release("v1.2", ["Foo.ipa"])]
        a, b = self.repo(rels)
        with a, b:
            entry, added = catalog.add_from_source(
                "Foo", "com.example.foo",
                ["https://github.com/someone/Foo/releases/download/nightly/Foo.ipa"])
            again, added_again = catalog.add_from_source(
                "Foo", "com.example.foo",
                ["https://github.com/someone/Foo/releases/download/v1.2/Foo.ipa"])
        self.assertTrue(added)
        self.assertFalse(added_again)
        self.assertEqual((entry["key"], entry["kind"], entry["repo"], entry["bundle_id"],
                          entry["channels"]),
                         (again["key"], "repo", "someone/Foo", "com.example.foo",
                          [catalog.STABLE, catalog.NIGHTLY]))
        self.assertIsNone(catalog.add_from_source(
            "Bar", "com.example.bar", ["https://example.test/Bar.ipa"]))
        with a:
            releases = catalog.package_releases(entry["key"])
        # The asset's date, not the release's: a nightly's IPA is
        # replaced under a release made once (Ann's stale date).
        self.assertEqual(releases, {
            catalog.STABLE: {"version": "1.2", "date": "2026-12-02",
                             "url": "https://example.test/Foo.ipa"},
            catalog.NIGHTLY: {"version": "1.3", "date": "2026-12-02",
                              "url": "https://example.test/Foo.ipa"}})
        with a:
            nightly = catalog.versions(entry["key"], catalog.NIGHTLY, "27.0")
        self.assertEqual([(r.version, r.date) for r in nightly], [("1.3", "2026-12-02")],
                         "the Nightly row: one entry, its version and date")
        have = [app_mod.install.Installed(bundle_id="com.example.foo.TEAM",
                                          original_id="com.example.foo", version="1.2",
                                          installed_at=1)]
        info = app_mod.package_updates([entry], {entry["key"]: releases}, have)
        self.assertTrue(info[entry["key"]]["update"])
        self.assertEqual(info[entry["key"]]["update_channels"], [catalog.NIGHTLY])

    def test_builtin_nightly_row_has_its_date_and_no_made_up_version(self):
        # LiveContainer's nightly release names no version; the row
        # carries "" for app.py to read out of the IPA, and the date
        # the IPA was put there, not the release's first day.
        rel = dict(release("nightly", ["LiveContainer+SideStore.ipa"], prerelease=True),
                   name="Nightly Release @ 20270101", published_at="2026-12-25T00:00:00Z")
        rel["assets"][0]["updated_at"] = "2027-01-01T00:00:00Z"
        with mock.patch.object(catalog, "api", lambda path: [rel]):
            nightly = catalog.versions(catalog.LIVECONTAINER, catalog.NIGHTLY, "27.0")
        self.assertEqual([(r.version, r.date) for r in nightly], [("", "2027-01-01")])
        with mock.patch.object(catalog, "api", side_effect=catalog.CatalogError("limited")):
            self.assertEqual(catalog.versions(catalog.LIVECONTAINER, catalog.NIGHTLY, "27.0"), [],
                             "unreadable falls back to the plain Latest row")

    def test_combined_livecontainer_update_uses_the_version_on_the_iphone(self):
        # Ann: combined LiveContainer 460 was put there by SideStore
        # over siboot's older record; both 正式版 (459) and Nightly
        # (460, no version in its release) showed an update mark.
        # The version read off the iPhone wins over the record's, and
        # the prompt stays on the combined row, not the standalone.
        builds = [{"key": catalog.LIVECONTAINER, "bundle_id": "com.kdt.livecontainer"},
                  {"key": catalog.LIVECONTAINER_ONLY, "bundle_id": "com.kdt.livecontainer"}]
        releases = {key: {catalog.STABLE: {"version": "3.8.16.459", "date": "2027-01-01"},
                          catalog.NIGHTLY: {"version": "3.8.16.460", "date": "2027-01-01"}}
                    for key in (catalog.LIVECONTAINER, catalog.LIVECONTAINER_ONLY)}
        def entries(on_phone):
            return [app_mod.install.Installed(
                        bundle_id="com.kdt.livecontainer.TEAM123456",
                        original_id="com.kdt.livecontainer", build=catalog.LIVECONTAINER,
                        version="3.8.16.441", installed_at=1767225600),
                    app_mod.install.Installed(
                        bundle_id="com.kdt.livecontainer.TEAM123456",
                        original_id="com.kdt.livecontainer", version=on_phone,
                        channel="on-phone")]
        info = app_mod.package_updates(builds, releases, entries("3.8.16.460"))
        self.assertEqual(info[catalog.LIVECONTAINER]["installed_version"], "3.8.16.460")
        self.assertFalse(info[catalog.LIVECONTAINER]["update"])
        self.assertEqual(info[catalog.LIVECONTAINER]["update_channels"], [])
        self.assertFalse(info[catalog.LIVECONTAINER_ONLY]["update"])
        self.assertEqual(info[catalog.LIVECONTAINER_ONLY]["installed_version"], "")
        # On 459 only Nightly is an update, never 正式版 as well; and
        # a nightly with no version read is not judged by the stale
        # record's day once the iPhone's version differs from it.
        info = app_mod.package_updates(builds, releases, entries("3.8.16.459"))
        self.assertEqual(info[catalog.LIVECONTAINER]["update_channels"], [catalog.NIGHTLY])
        dateless = {key: {catalog.STABLE: {"version": "3.8.16.459", "date": "2027-01-01"},
                          catalog.NIGHTLY: {"version": "", "date": "2027-01-01"}}
                    for key in releases}
        info = app_mod.package_updates(builds, dateless, entries("3.8.16.460"))
        self.assertFalse(info[catalog.LIVECONTAINER]["update"])

    def test_background_check_reads_the_nightly_version_out_of_the_ipa(self):
        # The background update check fills a nightly's missing
        # version from its IPA (LiveContainer's release names none),
        # so package_updates compares versions, not dates.
        app = object.__new__(app_mod.App)
        app.lock = threading.RLock()
        app.i = {"device": {"ios": "27.0"}}
        app._package_releases, app._package_releases_at = {}, 0.0
        app._package_releases_running = False
        app.working = lambda: False
        found = {catalog.STABLE: {"version": "3.8.16.459", "date": "2027-01-01",
                                  "url": "https://example.test/stable.ipa"},
                 catalog.NIGHTLY: {"version": "", "date": "2027-01-01",
                                   "url": "https://example.test/nightly.ipa"}}
        class FakeRange:
            def __init__(self, url, client):
                self.url = url
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
        with mock.patch.object(app_mod.ashell, "is_ashell", lambda: True), \
                mock.patch.object(catalog, "package_releases", lambda key, ios: found), \
                mock.patch.object(catalog, "drop_stale_kept", lambda key, rel: []), \
                mock.patch.object(app_mod.http, "RangeFile", FakeRange), \
                mock.patch.object(app_mod.customize, "ipa_icon_and_version",
                                  lambda remote: (None, "3.8.16.460")):
            app._refresh_package_releases(
                [{"key": catalog.LIVECONTAINER, "repo": "vaeann/LiveContainer"}], force=True)
            for _ in range(100):
                if not app._package_releases_running:
                    break
                time.sleep(0.02)
        self.assertEqual(app._package_releases[catalog.LIVECONTAINER], {
            catalog.STABLE: {"version": "3.8.16.459", "date": "2027-01-01"},
            catalog.NIGHTLY: {"version": "3.8.16.460", "date": "2027-01-01"}})

    def test_newer_release_drops_the_kept_old_package(self):
        # Ann: once a newer version is out, the kept old package is
        # deleted, so the Install tab does not still offer it. A
        # version picked by hand is kept apart and stays.
        os.makedirs(catalog.downloads_dir(), exist_ok=True)
        def keep(channel, version, picked=None):
            path = catalog.kept_path(catalog.SIDEINSTALLER, channel, picked)
            with open(path, "wb") as f:
                f.write(b"ipa")
            catalog.keep_info(path, {"build": catalog.SIDEINSTALLER, "channel": channel,
                                     "version": version, "key": version, "size": 3})
            return path
        old = keep(catalog.STABLE, "2.7.4")
        picked = keep(catalog.STABLE, "2.7.4", picked="2.7.4")
        self.assertEqual(catalog.drop_stale_kept(
            catalog.SIDEINSTALLER, {catalog.STABLE: {"version": "2.7.4", "date": "2027-01-01"}}), [])
        self.assertTrue(os.path.exists(old))
        self.assertEqual(catalog.drop_stale_kept(
            catalog.SIDEINSTALLER, {catalog.STABLE: {"version": "2.7.5", "date": "2027-01-02"}}),
            [catalog.STABLE])
        self.assertFalse(os.path.exists(old))
        self.assertFalse(os.path.exists(old[:-4] + ".json"))
        self.assertTrue(os.path.exists(picked))
        # A nightly kept as "nightly" is judged by date.
        nightly = keep(catalog.NIGHTLY, "nightly")
        past = time.mktime((2026, 12, 25, 12, 0, 0, 0, 0, -1))
        os.utime(nightly, (past, past))
        self.assertEqual(catalog.drop_stale_kept(
            catalog.SIDEINSTALLER, {catalog.NIGHTLY: {"version": "", "date": "2027-01-02"}}),
            [catalog.NIGHTLY])
        self.assertFalse(os.path.exists(nightly))

    def test_registry_file_shape(self):
        catalog.remove_package(catalog.ALTSTORE)
        saved = json.load(open(self.path, encoding="utf-8"))
        self.assertEqual(saved["hidden"], [catalog.ALTSTORE])
        self.assertEqual(saved["custom"], [])


if __name__ == "__main__":
    unittest.main()

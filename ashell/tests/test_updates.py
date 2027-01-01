"""The update looked for at each start, and siboot's release notes: the ones
published with it read as About shows them.

    python3 -I tests/test_updates.py"""

import os
import sys
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_tools import Case  # noqa: E402
from siboot import VERSION, http, language, main, notes, state, update  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Client:
    """Answers each address with a text, or fails with its error."""

    def __init__(self, answers):
        self.answers, self.asked = answers, []

    def get(self, url):
        self.asked.append(url)
        answer = self.answers.get(url)
        if isinstance(answer, Exception):
            raise answer
        return mock.Mock(ok=answer is not None, status=200 if answer else 404, text=lambda: answer or "")


class Updates(Case):
    def look(self, answers, running="aa" * 32, push=0, branch="main", version=VERSION):
        """What `update.newer` says with install.sh as `answers` has it,
        running `version` on `branch` at beta push `push`."""
        client = Client({base + "/ashell/install.sh": a for base, a in answers.items()})
        self.patch(update, "installed", lambda: True)
        self.patch(update, "current", lambda: "siboot.zip")
        self.patch(update, "sha256_of", lambda path: running)
        self.patch(update, "bases", lambda: ["https://one", "https://two"])
        self.patch(update, "VERSION", version)
        self.patch(update, "BETA_PUSH", push)
        self.patch(update, "BRANCH", branch)
        self.patch(update.catalog, "client", lambda timeout: client)
        return update.newer()

    def test_which_build_is_newer(self):
        line = lambda sha, version: "SHA256=%s\nVERSION=%s\n" % (sha * 32, version)
        self.assertEqual(self.look({"https://one": line("bb", "99.1.0")}), "99.1.0")
        # install.sh quotes a version with parentheses in it ("2.6.0(17)").
        self.assertEqual(self.look({"https://one": 'SHA256=%s\nVERSION="99.1.0(2)"\n' % ("bb" * 32)}), "99.1.0(2)")
        self.assertIsNone(self.look({"https://one": line("aa", VERSION)}), "this one")
        self.assertEqual(self.look({"https://one": line("bb", VERSION)}), VERSION, "built again")
        self.assertIsNone(self.look({"https://one": line("bb", "1.0.0")}), "an old copy of install.sh")
        # The first place that answers decides; nothing said when none does.
        self.assertEqual(self.look({"https://one": http.HttpError("blocked"), "https://two": line("bb", "99.0.0")}), "99.0.0")
        self.assertIsNone(self.look({"https://one": "<html>", "https://two": http.HttpError("blocked")}))

    def test_a_stale_mirror_never_downgrades_a_beta(self):
        # Running beta push 29 at this version; a mirror still serving
        # push 28 (or a copy from before install.sh carried the push)
        # at the same version is not an update, and doesn't hide a
        # newer push at the next place either.
        beta = lambda sha, push=None, branch="beta", version=VERSION: (
            "SHA256=%s\nVERSION=\"%s\"\nBRANCH=%s\n" % (sha * 32, version, branch)
            + ("" if push is None else "BETA_PUSH=%d\n" % push))
        running = dict(push=29, branch="beta")
        self.assertIsNone(self.look({"https://one": beta("bb", 28)}, **running))
        self.assertIsNone(self.look({"https://one": beta("bb")}, **running),
                          "no push carried: older than any push that is")
        self.assertEqual(self.look({"https://one": beta("bb", 28),
                                    "https://two": beta("cc", 30)}, **running),
                         VERSION, "the stale copy doesn't decide")
        self.assertEqual(self.look({"https://one": beta("bb", 29)}, **running),
                         VERSION, "the same push rebuilt is a repair")
        self.assertIsNone(self.look({"https://one": beta("aa", 30)}, **running),
                          "this very build")
        # Leaving the beta for the release at the same version is judged
        # by version alone: the push count never blocks it.
        self.assertEqual(self.look({"https://one": beta("bb", 0, branch="main")},
                                   **running), VERSION)
        self.assertIsNone(self.look(
            {"https://one": beta("bb", 0, branch="main", version="1.0.0")},
            **running), "an older release is still older")
        # And `sibootv update` itself downloads nothing from the stale
        # mirror: answered, nothing newer, no error.
        client = Client({"https://one/ashell/install.sh": beta("bb", 28)})
        self.patch(update, "installed", lambda: True)
        self.patch(update, "current", lambda: "siboot.zip")
        self.patch(update, "sha256_of", lambda path: "aa" * 32)
        self.patch(update, "bases", lambda: ["https://one"])
        self.patch(update, "BETA_PUSH", 29)
        self.patch(update, "BRANCH", "beta")
        self.patch(update.catalog, "client", lambda timeout: client)
        self.patch(update.catalog, "fetch",
                   lambda *a: self.fail("a stale build was downloaded"))
        self.assertIsNone(update.run(lambda said: None))

    def test_a_new_version_restarts_the_beta_count(self):
        # The build in parentheses is part of the version, and the beta
        # count restarts at each version: 2.6.0(21) push 2 is newer
        # than 2.6.0(20) push 34, not a stale mirror's downgrade
        # (2027-01-01: nobody on push 3-34 was offered push 1 or 2).
        beta = lambda sha, version, push=None, branch="beta": (
            "SHA256=%s\nVERSION=\"%s\"\nBRANCH=%s\n" % (sha * 32, version, branch)
            + ("" if push is None else "BETA_PUSH=%d\n" % push))
        old = dict(version="2.6.0(20)", push=34, branch="beta")
        self.assertEqual(self.look({"https://one": beta("bb", "2.6.0(21)", 2)}, **old),
                         "2.6.0(21)")
        self.assertEqual(self.look({"https://one": beta("bb", "2.6.0(21)")}, **old),
                         "2.6.0(21)", "no push carried doesn't block a newer version")
        self.assertEqual(self.look({"https://one": beta("bb", "2.6.1(1)", 1)},
                                   version="2.6.0(21)", push=34, branch="beta"),
                         "2.6.1(1)", "an upstream bump restarts the count too")
        # Within one version the count still guards against a stale
        # mirror, and an older version is older however high its push
        # ran -- and settles nothing, so the next place is still asked.
        new = dict(version="2.6.0(21)", push=2, branch="beta")
        self.assertIsNone(self.look({"https://one": beta("bb", "2.6.0(21)", 1)}, **new),
                          "same version, older push")
        self.assertIsNone(self.look({"https://one": beta("bb", "2.6.0(20)", 34)}, **new),
                          "older version, higher push")
        self.assertEqual(self.look({"https://one": beta("bb", "2.6.0(20)", 34),
                                    "https://two": beta("cc", "2.6.0(21)", 3)}, **new),
                         "2.6.0(21)", "the older version doesn't decide")
        # Leaving the beta: a release at a newer parenthesised version
        # is offered, one at an older is not, count aside either way.
        self.assertEqual(self.look({"https://one": beta("bb", "2.6.0(21)", 0, "main")}, **old),
                         "2.6.0(21)")
        self.assertIsNone(self.look({"https://one": beta("bb", "2.6.0(20)", 0, "main")}, **new),
                          "an older release is still older")

    def test_the_banner(self):
        self.patch(update, "newer", lambda: "99.0.0")
        self.assertIsNone(self.siboot.snapshot()["update"])
        self.siboot.look_for_update()
        self.until(lambda: self.siboot.snapshot()["update"] == "99.0.0")
        self.act("update_dismiss")
        self.assertIsNone(self.siboot.snapshot()["update"])

    def test_the_terminal_says_each_step_once(self):
        """`sibootv update`: the download reports every chunk, the terminal
        prints "Downloading siboot V" once, not once a chunk."""
        said = []

        def run(progress):
            progress("Checking raw.githubusercontent.com")
            for _ in range(50):
                progress("Downloading siboot V")
            return None

        self.patch(update, "run", run)
        self.patch(main, "say", said.append)
        self.assertEqual(main.update(), 0)
        self.assertEqual(said, ["Checking raw.githubusercontent.com", "Downloading siboot V",
                                "siboot V %s is the newest." % VERSION])

    def test_placing_a_build_keeps_the_one_it_replaces(self):
        """The running build finishes the handover from its own zip (its
        language table is read lazily): placing the next build must not
        delete it under it (2026-12-30). Older than that goes."""
        def build(name):
            path = os.path.join(state.home(), name)
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("siboot/__init__.py", 'VERSION = "99.0.0"\n')
                z.writestr("siboot/command.py", "# command\n")
            return path

        self.patch(update, "command_path", lambda: os.path.join(state.home(), "bin", "sibootv"))
        os.makedirs(update.app_dir())
        for old in ("siboot-1111111111111111.zip", "siboot-2222222222222222.zip"):
            with open(os.path.join(update.app_dir(), old), "wb") as f:
                f.write(b"old")
        state.write_private(os.path.join(update.app_dir(), "current"), "siboot-2222222222222222.zip")
        self.assertEqual(update.place(build("new.zip"), "33" * 32), "99.0.0")
        self.assertEqual(sorted(os.listdir(update.app_dir())),
                         ["current", "siboot-2222222222222222.zip", "siboot-3333333333333333.zip"])
        self.assertEqual(os.path.basename(update.current()), "siboot-3333333333333333.zip")

    def test_a_missing_language_table_is_english_not_a_crash(self):
        with mock.patch.object(language.pkgutil, "get_data", side_effect=FileNotFoundError("zip gone")):
            self.assertEqual(language.table("zh-Hans"), {})

    def test_not_looked_for_from_source(self):
        self.patch(update, "bases", lambda: self.fail("siboot doesn't run from its install here"))
        self.assertIsNone(update.newer())


class Notes(Case):
    def test_blocks(self):
        lines = ["- **Bold**: a", "  wrapped line with `code`", "  - deeper [link](https://a.b/c)", "- back", "",
                 "### Fixed:", "", "See https://x.y/z.", "and more"]
        self.assertEqual(notes.blocks(lines), [
            ["item", 0, [{"strong": "Bold"}, ": a wrapped line with ", {"code": "code"}]],
            ["item", 1, ["deeper ", {"text": "link", "url": "https://a.b/c"}]],
            ["item", 0, ["back"]], ["heading", 0, ["Fixed"]],
            ["text", 0, ["See ", {"text": "https://x.y/z", "url": "https://x.y/z"}, ". and more"]]])

    def test_the_changelog(self):
        """The one published with this build names it first."""
        with open(os.path.join(HERE, "CHANGELOG.md"), encoding="utf-8") as f:
            text = f.read()
        found = notes.versions(text)
        # The fork's build number rides in parentheses ("2.6.0(17)"); the
        # changelog names the upstream version it is built on.
        self.assertEqual(found[0]["version"], VERSION.split("-")[0].split("(")[0])
        self.assertEqual([v["version"] for v in found], sorted((v["version"] for v in found), reverse=True,
                                                             key=update.catalog.version_numbers))
        self.assertTrue(all(v["blocks"] and v["date"] for v in found))
        self.patch(update, "bases", lambda: ["https://one", "https://two"])
        self.patch(update.catalog, "client", lambda timeout: Client({"https://two/ashell/CHANGELOG.md": text}))
        self.assertEqual(self.act("notes")["notes"], found)
        self.patch(update.catalog, "client", lambda timeout: Client({}))
        self.assertEqual(self.act("notes"), {"ok": False, "message": "Couldn't load the release notes. Check your "
                                                                    "connection and try again."})


if __name__ == "__main__":
    unittest.main()

"""Desktop start's auto-start switch: the .profile line, and the first
window claim behind `sibootv --opening`.

    python3 -I tests/test_autostart.py"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401
from siboot import autostart, state  # noqa: E402


class Case(unittest.TestCase):
    def setUp(self):
        self.docs = tempfile.mkdtemp(prefix="siboot-autostart-")
        self.saved = os.environ.get("SIBOOT_HOME")
        os.environ["SIBOOT_HOME"] = os.path.join(self.docs, ".siboot")

    def tearDown(self):
        if self.saved is None:
            os.environ.pop("SIBOOT_HOME", None)
        else:
            os.environ["SIBOOT_HOME"] = self.saved

    def profile(self):
        with open(os.path.join(self.docs, ".profile"), encoding="utf-8") as f:
            return f.read()


class Profile(Case):
    def test_off_by_default_and_on_adds_one_line(self):
        self.assertFalse(autostart.status())
        self.assertTrue(autostart.set_enabled(True))
        self.assertTrue(autostart.status())
        self.assertEqual(self.profile(), "sibootv --opening\n")
        autostart.set_enabled(True)     # again: still one line
        self.assertEqual(self.profile(), "sibootv --opening\n")

    def test_other_lines_are_kept(self):
        with open(os.path.join(self.docs, ".profile"), "w", encoding="utf-8") as f:
            f.write("alias ll='ls -l'\nexport EDITOR=vim\n")
        autostart.set_enabled(True)
        self.assertEqual(self.profile(),
                         "alias ll='ls -l'\nexport EDITOR=vim\nsibootv --opening\n")
        autostart.set_enabled(False)
        self.assertFalse(autostart.status())
        self.assertEqual(self.profile(), "alias ll='ls -l'\nexport EDITOR=vim\n")


    def test_an_unreadable_profile_is_left_exactly_as_it_was(self):
        raw = b"alias ll='ls -l'\n# \xc4\xe3\xba\xc3\n"    # a GBK comment: not UTF-8
        with open(os.path.join(self.docs, ".profile"), "wb") as f:
            f.write(raw)
        self.assertIsNone(autostart.status())   # unknown, not a false off
        for on in (True, False):
            with self.assertRaises(autostart.Unreadable):
                autostart.set_enabled(on)
            with open(os.path.join(self.docs, ".profile"), "rb") as f:
                self.assertEqual(f.read(), raw)


    def test_a_failed_write_leaves_the_profile_whole(self):
        with open(os.path.join(self.docs, ".profile"), "w", encoding="utf-8") as f:
            f.write("alias ll='ls -l'\n")
        from unittest import mock
        with mock.patch.object(autostart.os, "replace", side_effect=OSError("full")):
            self.assertFalse(autostart.set_enabled(True))
        self.assertEqual(self.profile(), "alias ll='ls -l'\n")
        self.assertEqual(os.listdir(self.docs), [".profile"])   # no temp left


class Claim(Case):
    def test_first_window_only(self):
        os.makedirs(state.home(), exist_ok=True)
        self.assertTrue(autostart.claim())
        self.assertFalse(autostart.claim())


if __name__ == "__main__":
    unittest.main()

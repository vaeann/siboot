"""Saving the Home Screen icon: Photos gets it from a hidden temp file,
Files only as the fallback, and no copy is left behind either way.

    python3 -I tests/test_save_icon.py"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401
from siboot import state, web  # noqa: E402


class Case(unittest.TestCase):
    def setUp(self):
        self.docs = tempfile.mkdtemp(prefix="siboot-icon-")
        self.saved = os.environ.get("SIBOOT_HOME")
        os.environ["SIBOOT_HOME"] = os.path.join(self.docs, ".siboot")
        self.real_save = web.photos.save
        self.seen = []

    def tearDown(self):
        web.photos.save = self.real_save
        if self.saved is None:
            os.environ.pop("SIBOOT_HOME", None)
        else:
            os.environ["SIBOOT_HOME"] = self.saved

    def exports_icon(self):
        return os.path.join(self.docs, "siboot", "siboot V 图标.png")

    def test_saved_to_photos_leaves_nothing_in_files(self):
        # A copy an older version left in Files goes too.
        os.makedirs(os.path.dirname(self.exports_icon()))
        with open(self.exports_icon(), "wb") as f:
            f.write(b"old")

        def save(path):
            self.seen.append(path)
            self.assertTrue(os.path.isfile(path))
            return "saved"
        web.photos.save = save
        self.assertEqual(web.save_icon(""), "Icon saved to Photos.")
        self.assertEqual(self.seen, [state.path("icon.png")])
        self.assertFalse(os.path.exists(state.path("icon.png")))
        self.assertFalse(os.path.exists(self.exports_icon()))

    def test_photos_unavailable_keeps_the_icon_in_files(self):
        web.photos.save = lambda path: "unavailable"
        message = web.save_icon("")
        self.assertTrue(message.startswith("Icon saved in Files:"))
        self.assertTrue(os.path.isfile(self.exports_icon()))
        self.assertFalse(os.path.exists(state.path("icon.png")))

    def test_photos_denied_keeps_the_icon_in_files(self):
        web.photos.save = lambda path: "denied"
        message = web.save_icon("")
        self.assertTrue(message.startswith("Photos access is off"))
        self.assertTrue(os.path.isfile(self.exports_icon()))
        self.assertFalse(os.path.exists(state.path("icon.png")))


if __name__ == "__main__":
    unittest.main()

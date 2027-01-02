"""Report a problem (SideInstaller's): what's taken out of the log, which crash
logs are read, and an issue whose link GitHub's sign-in page still takes,
with what it had no room for to be pasted.

    python3 -I tests/test_report.py"""

import base64
import os
import sys
import time
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_tools import Case  # noqa: E402
from siboot import app as app_mod, ashell, log, report, state  # noqa: E402
from siboot.device import services  # noqa: E402
from siboot.redact import redact  # noqa: E402


class Redact(unittest.TestCase):
    def test_what_goes_and_what_stays(self):
        for before, after in (
                ("sources: https://user:pw@host.example:8443/a/b.json?token=abc&x=1: HTTP 404",
                 "sources: https://host.example:8443/a/b.json?‹redacted›: HTTP 404"),
                ("got https://a.b/c.ipa#frag.", "got https://a.b/c.ipa#‹redacted›."),
                ("got a.b/c d.ipa?sig=1", "got a.b/c d.ipa?‹redacted›"),
                ("really? yes: why?", "really? yes: why?"),
                ("for tommy@example.com, and ab@x.org", "for t***y@‹域名›, and a***@‹域名›"),
                ("task: done: Signed in as v****@wo.cn.", "task: done: Signed in as v****@‹域名›."),
                ("device 00008120-001A2B3C4D5E6F70 answers", "device 00008120-…6F70 answers"),
                ("team: Ann Example (TEAM123456)", "team: ‹name› (TEAM123456)"),
                ("signing with Apple Development: Ann Example (9ABCDEFGHI) (12AB)",
                 "signing with Apple Development: ‹name› (9ABCDEFGHI) (12AB)"),
                ("device: 10.7.0.1:49152 refused", "device: 10.7.0.1:49152 refused"),
                # The claimed client is built in: its machine, system, build
                # and AuthKit identifiers never reach the log, whichever way
                # a line carries them. The claim's name and the error stay.
                ("gsa: trying ani.iloader.app as current-mac "
                 "(<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>)",
                 "gsa: trying ani.iloader.app as current-mac (‹client›)"),
                ("gsa: trying ani.example as advertised (<MacBookPro13,2> <macOS;13.1;22C65>)",
                 "gsa: trying ani.example as advertised (‹client›)"),
                ("ua AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0) end", "ua ‹client› end"),
                ("ua akd/1.0 CFNetwork/808.1.4 end", "ua ‹client› end"),
                ("machine MacBookPro18,3 refused", "machine ‹model› refused"),
                ("serial C02123456789 refused", "serial ‹serial› refused"),
                ("X-Apple-I-SRL-NO: C02123456789, customDeviceID=01234567-89AB-CDEF",
                 "X-Apple-I-SRL-NO: ‹client›, customDeviceID=‹client›"),
                ("User-Agent: AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)",
                 "User-Agent: ‹client›"),
                ("gsa: trying ani.iloader.app as custom: Apple refused (-20970)",
                 "gsa: trying ani.iloader.app as custom: Apple refused (-20970)"),
                # Where the device sits: LAN address, tunnel ends and port,
                # model and iOS version go; interface, counts, siboot V's
                # own version, the loopback address and times stay.
                ("设备：免回环直连已打开（源地址 en0 192.168.8.122，TLS）",
                 "设备：免回环直连已打开（源地址 en0 ‹本机地址›，TLS）"),
                ("设备：免回环直连已打开（源地址 bridge100 172.20.10.1，TLS）",
                 "设备：免回环直连已打开（源地址 bridge100 ‹本机地址›，TLS）"),
                ("device: tunnel fda1:e3e9:e54c::2 -> fda1:e3e9:e54c::1, RSD port 63500, MTU 16000",
                 "device: tunnel ‹隧道›, MTU 16000"),
                ("device: RSD lists 64 services", "device: RSD lists 64 services"),
                ("siboot V 2.6.0(21) started again on port 53572, on iPhone15,3, iOS 27.0",
                 "siboot V 2.6.0(21) started again on port 53572, on ‹设备›"),
                ("side by side: their iPhone runs iOS 27.0.1",
                 "side by side: their iPhone runs iOS ‹版本›"),
                ("pair: the device connected from fe80::1%en0",
                 "pair: the device connected from ‹地址›"),
                ("14:38:27.522Z held: iOS stopped a-Shell mini for 33 s",
                 "14:38:27.522Z held: iOS stopped a-Shell mini for 33 s")):
            self.assertEqual(redact(before), after)
        for gone in ("MacBookPro", "25F84", "26.6", "AuthKit", "akd", "C02123456789"):
            self.assertNotIn(gone, redact(
                "gsa: trying ani.iloader.app as current-mac (<MacBookPro18,3> "
                "<Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>) C02123456789"))

    def test_every_line_goes_through_it(self):
        log.line("a link: https://a.b/c?key=secret")
        self.assertTrue(log.recent()[-1].endswith("a link: https://a.b/c?‹redacted›"))
        log.line("gsa: trying ani.iloader.app as current-mac (<MacBookPro18,3> <Mac OS X;26.6;25F84>)")
        self.assertTrue(log.recent()[-1].endswith("as current-mac (‹client›)"))

    def test_old_lines_on_disk_are_cleaned_too(self):
        with open(state.path("siboot.log"), "w", encoding="utf-8") as f:
            f.write("14:38:27.522Z gsa: trying ani.iloader.app as current-mac "
                    "(<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>)\n"
                    "14:38:28.000Z 设备：免回环直连已打开（源地址 en0 192.168.8.122，TLS）\n"
                    "14:38:29.000Z device: tunnel fda1:e3e9:e54c::2 -> fda1:e3e9:e54c::1, "
                    "RSD port 63500, MTU 16000\n"
                    "14:38:30.000Z siboot V 2.6.0(21) starting on port 53572, on iPhone15,3, iOS 27.0\n"
                    "14:38:31.000Z task: done: Signed in as v****@wo.cn.\n")
        text = log.read()
        self.assertIn("as current-mac (‹client›)", text)
        self.assertIn("源地址 en0 ‹本机地址›", text)
        self.assertIn("device: tunnel ‹隧道›, MTU 16000", text)
        self.assertIn("siboot V 2.6.0(21) starting on port 53572, on ‹设备›", text)
        self.assertIn("Signed in as v****@‹域名›.", text)
        for gone in ("MacBookPro", "25F84", "AuthKit", "192.168", "fda1", "63500",
                     "iPhone15,3", "iOS 27.0", "wo.cn"):
            self.assertNotIn(gone, text)
        with open(state.path("siboot.log"), encoding="utf-8") as f:
            self.assertNotIn("MacBookPro", f.read())   # cleaned on disk, not just shown


class Crashes(Case):
    def name(self, process, days_ago, n=0):
        return "%s-%s.ips" % (process, time.strftime("%Y-%m-%d-%H%M%S", time.localtime(time.time() - days_ago * 86400 - n)))

    def test_which_are_read(self):
        new = [self.name("SideStore", 1, n) for n in range(5)]
        paths = new + ["Retired/" + new[0], self.name("SideStore", 40), self.name("Safari", 1), "junk.ips",
                       "Retired/" + self.name("LiveProcess", 2), self.name("a-Shell", 3), self.name("LiveContainer", 5)]
        self.assertEqual(report.pick(paths), new[:3] + [paths[-3], paths[-2], paths[-1]])

    def test_read_from_the_iphone(self):
        path = self.name("SideStore", 1)
        self.patch(app_mod.App, "device_for_tool", lambda a: "session")
        self.patch(services, "crash_reports", lambda s, pick: [(p, b'{"crashReporterKey" : "abc123","x":"me@a.com"}')
                                                               for p in pick([path, "other"])])
        self.act("crashes")
        self.assertEqual(self.ended()["error"], "")
        self.assertEqual([(c["app"], c["name"]) for c in self.siboot.snapshot()["crashes"]], [("SideStore", path)])
        text = self.act("report", description="x" * 20, **{"as": "text"})["text"]
        self.assertIn('{"crashReporterKey":"‹redacted›","x":"m***@‹域名›"}', text)
        without = self.act("report", description="x" * 20, without=[path], **{"as": "text"})["text"]
        self.assertNotIn("crash log from this iPhone", without)


class Issues(Case):
    def log_of(self, n):
        self.patch(report, "recent", lambda: ["12:00:00.000Z line %d of the log, about this long" % i for i in range(n)])

    def fields(self, link):
        self.assertTrue(link.startswith("https://github.com/vaeann/siboot/issues/new?"))
        self.assertLessEqual(report._signed_in_length(link), report.LONGEST_LINK)
        return {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(link).query).items()}

    def test_a_short_log_goes_in_the_link(self):
        self.log_of(12)
        got = self.act("report", description="It broke & I can't go on+on", **{"as": "issue"})
        f = self.fields(got["url"])
        self.assertIsNone(got["paste"])
        self.assertEqual((f["title"], f["labels"]), ("It broke & I can't go on+on", "bug"))
        self.assertIn("line 11 of the log", f["body"])
        self.assertIn("- **siboot V:** ", f["body"])
        folder = os.path.join(state.exports(), "Reports")
        for n in range(8):
            open(os.path.join(folder, "siboot-report-2026-01-0%d-000000.txt" % (n + 1)), "w").close()
        self.act("report", description="It broke again", **{"as": "issue"})
        saved = sorted(os.listdir(folder), reverse=True)
        self.assertEqual(len(saved), report.KEPT)
        with open(os.path.join(folder, saved[0]), encoding="utf-8") as f:
            self.assertIn("It broke again", f.read())

    def test_a_long_one_is_pasted(self):
        self.log_of(400)
        self.siboot.i["run"].update(error="The iPhone hung up. Try again.", steps=[{"key": "sign", "title": "Sign the app",
                                                                                      "state": "failed"}])
        got = self.act("report", description="12:00:00.000Z a pasted line of the log", **{"as": "issue"})
        f = self.fields(got["url"])
        self.assertEqual(f["title"], "Stopped at “Sign the app”: The iPhone hung up")
        self.assertIn("Paste below this line", f["body"])
        self.assertIn("line 399 of the log", f["body"])
        self.assertIn("line 0 of the log", got["paste"])
        self.assertLessEqual(report._length(f["body"] + got["paste"]), 65536)

    def test_text_the_link_has_no_room_for(self):
        """Chinese takes about 15 characters of the sign-in link each."""
        self.log_of(3000)
        written = "安装失败了请帮忙" * 400
        self.siboot.i["run"]["error"] = "错误" * 300
        got = self.act("report", description=written, **{"as": "issue"})
        f = self.fields(got["url"])
        self.assertIn("Too long for the link", f["body"])
        self.assertIn(written, got["paste"])
        self.assertIn("错误" * 300, got["paste"])
        self.assertIn("lines are left out for length", got["paste"])
        self.assertIn("line 2999 of the log", got["paste"])
        self.assertLessEqual(report._length(f["body"] + got["paste"]), 65536)

    def test_what_the_page_shows_and_the_file(self):
        shown = self.act("report")
        self.assertEqual(shown["details"][0][0], "siboot V")
        self.assertIn("Device IP", dict(shown["details"]))
        file = self.act("report", description="something broke", **{"as": "file"})["file"]
        self.assertTrue(file["name"].endswith(".txt"))
        self.assertIn("something broke", base64.b64decode(file["data"]).decode())

    def test_which_iphones_can_update(self):
        for model, ios, can in (("iPhone12,1", "26.3", True), ("iPhone11,8", "26.3", False), ("iPhone17,3", "27.1", False),
                                ("iPad8,9", "26.1", True), ("iPad8,1", "26.1", False), ("Mac15,1", "26.0", False)):
            os.environ["SIBOOT_IOS"] = ios
            self.patch(ashell.os, "uname", lambda: os.uname_result(("Darwin", "", "", "", model)))
            self.assertEqual(ashell.updates_to_27(), can, model)
        os.environ.pop("SIBOOT_IOS")


if __name__ == "__main__":
    unittest.main()

"""On-device ADI step one: the pinned Range download (fetch.py) and the
per-account identity store (identity.py), offline against a fake opener.

    python3 -I tests/test_macadi_fetch.py"""

import hashlib
import os
import shutil
import struct
import sys
import tempfile
import threading
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("SIBOOT_HOME", tempfile.mkdtemp(prefix="siboot-macadi-home-"))

from siboot import state  # noqa: E402
from siboot.apple.macadi import engine, fetch, identity  # noqa: E402

PROGRAM = b"APPLE-ADI-PROGRAM!" * 64
INFLATED = b"prefix-before-" + PROGRAM + b"-suffix-after"
COMPRESSED = zlib.compress(INFLATED)
START = 1234567


def source(name="apple-official-1", body=COMPRESSED, **over):
    pins = dict(url="https://swcdn.apple.com/content/downloads/pkg",
                range_start=START, range_end=START + len(body) - 1,
                download_size=len(body),
                download_sha256=hashlib.sha256(body).hexdigest(),
                compression="zlib", inflated_size=len(INFLATED),
                extract_offset=INFLATED.index(PROGRAM), extract_size=len(PROGRAM),
                extract_sha256=hashlib.sha256(PROGRAM).hexdigest())
    pins.update(over)
    return fetch.Source(name, **pins)


class Answer:
    def __init__(self, body, status=206, headers=None, piece=7):
        self.body, self.status, self.piece = body, status, piece
        self.headers = {"Content-Range": "bytes %d-%d/%d" % (START, START + len(body) - 1, START + len(body)),
                        "Content-Length": str(len(body))}
        self.headers.update(headers or {})
        self.at, self.closed = 0, False

    def read(self, size):
        piece = self.body[self.at:self.at + min(size, self.piece)]
        self.at += len(piece)
        return piece

    def close(self):
        self.closed = True


class Opener:
    """Answers each call from `answers` (bodies or Answer objects), in
    order, remembering what it was asked."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, url, headers):
        self.calls.append((url, headers))
        answer = self.answers.pop(0)
        return answer if isinstance(answer, Answer) else Answer(answer)


class Case(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="siboot-macadi-")
        self.home = tempfile.mkdtemp(prefix="siboot-macadi-state-")
        self.old = os.environ.get("SIBOOT_HOME")
        os.environ["SIBOOT_HOME"] = self.home

    def tearDown(self):
        if self.old is None:
            os.environ.pop("SIBOOT_HOME", None)
        else:
            os.environ["SIBOOT_HOME"] = self.old
        shutil.rmtree(self.dir, ignore_errors=True)
        shutil.rmtree(self.home, ignore_errors=True)

    def ensure(self, sources, opener, **kw):
        return fetch.ensure(sources, cache_dir=self.dir, opener=opener, **kw)


class Pins(Case):
    def test_the_shipped_sources_are_two_and_pinned(self):
        self.assertEqual(len(fetch.SOURCES), 2)
        self.assertTrue(all(s.pinned for s in fetch.SOURCES),
                        [s.problems() for s in fetch.SOURCES])
        with self.assertRaises(fetch.NotPinned):
            self.ensure([fetch.Source("empty")], Opener(COMPRESSED))

    def test_a_non_apple_or_mismatched_pin_is_not_pinned(self):
        self.assertFalse(source(url="https://example.com/pkg").pinned)
        self.assertFalse(source(url="http://swcdn.apple.com/pkg").pinned)
        self.assertFalse(source(download_size=len(COMPRESSED) + 1).pinned)
        self.assertFalse(source(extract_offset=len(INFLATED)).pinned)
        self.assertFalse(source(download_sha256="xyz").pinned)
        self.assertTrue(source(url="https://updates.cdn-apple.com/pkg").pinned)


class Download(Case):
    def test_range_download_inflate_slice_and_cache(self):
        opener = Opener(COMPRESSED)
        path = self.ensure([source(), source("apple-official-2")], opener)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), PROGRAM)
        self.assertEqual(opener.calls, [(source().url,
                                         {"Range": "bytes=%d-%d" % (START, START + len(COMPRESSED) - 1)})])
        self.assertEqual(os.listdir(self.dir), ["apple-adi.bin"], "no temporary files left")

    def test_a_verified_cache_is_used_without_downloading(self):
        self.ensure([source()], Opener(COMPRESSED))
        opener = Opener()
        self.assertEqual(self.ensure([source()], opener), fetch.cache_path(self.dir))
        self.assertEqual(opener.calls, [])

    def test_a_half_or_foreign_cache_is_never_used(self):
        for junk in (PROGRAM[:10], b"X" * len(PROGRAM)):
            with open(fetch.cache_path(self.dir), "wb") as f:
                f.write(junk)
            with open(fetch.cache_path(self.dir) + ".tmp", "wb") as f:
                f.write(b"half of an interrupted run")
            opener = Opener(COMPRESSED)
            path = self.ensure([source()], opener)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), PROGRAM)
            self.assertEqual(len(opener.calls), 1)
            self.assertEqual(os.listdir(self.dir), ["apple-adi.bin"])

    def test_oversize_is_cut_off_and_the_second_source_answers(self):
        fat = Answer(COMPRESSED + b"extra", headers={"Content-Length": str(len(COMPRESSED))})
        opener = Opener(fat, COMPRESSED)
        path = self.ensure([source(), source("apple-official-2")], opener)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), PROGRAM)
        self.assertLess(fat.at, len(fat.body), "counted as it arrived, cut off past the pin")
        self.assertTrue(fat.closed)

    def test_wrong_answers_are_refused_and_leave_no_cache(self):
        cases = [
            Answer(COMPRESSED, status=200),                                  # Range ignored
            Answer(COMPRESSED, headers={"Content-Range": "bytes 0-9/99"}),   # wrong range
            Answer(COMPRESSED, headers={"Content-Encoding": "gzip"}),        # not stored bytes
            Answer(COMPRESSED[:-3]),                                         # short
            Answer(b"z" * len(COMPRESSED)),                                  # hash mismatch
        ]
        for answer in cases:
            with self.assertRaises(fetch.FetchError):
                self.ensure([source()], Opener(answer))
            self.assertEqual(os.listdir(self.dir), [], "no cache, no temporaries")

    def test_an_inflated_stream_past_its_pin_is_refused(self):
        bigger = zlib.compress(INFLATED + b"more")
        src = source(body=bigger)          # download pins fit, inflated pin does not
        with self.assertRaises(fetch.FetchError):
            self.ensure([src], Opener(bigger))
        self.assertEqual(os.listdir(self.dir), [])

    def test_each_compression_inflates_to_the_same_slice(self):
        import bz2
        import gzip
        import lzma
        bodies = {"gzip": gzip.compress(INFLATED), "xz": lzma.compress(INFLATED),
                  "bz2": bz2.compress(INFLATED), "none": INFLATED}
        for kind, body in bodies.items():
            path = self.ensure([source(body=body, compression=kind)], Opener(body))
            with open(path, "rb") as f:
                self.assertEqual(f.read(), PROGRAM, kind)
            os.remove(path)

    def test_not_enough_room_asks_nothing(self):
        opener = Opener(COMPRESSED)
        with self.assertRaises(fetch.FetchError):
            self.ensure([source()], opener, free_space=lambda d: 10)
        self.assertEqual(opener.calls, [])

    def test_cancelling_the_download_leaves_nothing_and_asks_no_other_source(self):
        cancel = threading.Event()

        class Cancelling(Answer):
            def read(self, size):
                piece = super().read(size)
                cancel.set()            # the page's cancel, mid-download
                return piece

            def stoppable(self):
                self.stopped = True

            def patience(self, seconds):
                self.waited = seconds

        answer = Cancelling(COMPRESSED)
        opener = Opener(answer, COMPRESSED)
        with self.assertRaises(fetch.Cancelled):
            self.ensure([source(), source("apple-official-2")], opener,
                        cancel=cancel)
        self.assertEqual(len(opener.calls), 1, "no second source after a cancel")
        self.assertTrue(answer.closed and answer.stopped)
        self.assertEqual(answer.waited, 30)
        self.assertEqual(os.listdir(self.dir), [], "no cache, no temporaries")
        # State rolled back: a later run fetches the whole program.
        path = self.ensure([source()], Opener(COMPRESSED),
                           cancel=threading.Event())
        with open(path, "rb") as f:
            self.assertEqual(f.read(), PROGRAM)

    def test_cancelled_before_it_starts_asks_nothing(self):
        cancel = threading.Event()
        cancel.set()
        opener = Opener(COMPRESSED)
        with self.assertRaises(fetch.Cancelled):
            self.ensure([source()], opener, cancel=cancel)
        self.assertEqual(opener.calls, [])
        self.assertEqual(os.listdir(self.dir), [])


STORE = {"/Users/Shared/adi/adi-501.pb": b"per-user-store",
         "/Users/Shared/adi/adi-gb.lck": b""}
WHOLE = identity.Identity(b"\x01" * 16, b"\x02" * 16, STORE,
                          "C02000000000", "17106176",
                          "<MacBookPro18,3> <Mac OS X;26.6;25F84>")


class IdentityStore(Case):
    def test_round_trip_per_account_home(self):
        identity.save("", WHOLE)
        other = identity.Identity(b"\x03" * 16, b"\x04" * 16,
                                  {"/Users/Shared/adi/x.pb": b"y"}, "", "", "info")
        identity.save("accounts/abc123", other)
        self.assertEqual(identity.load(""), WHOLE)
        self.assertEqual(identity.load("accounts/abc123"), other)
        self.assertIsNone(identity.load("accounts/nobody"))
        self.assertTrue(identity.path("").startswith(state.home()))
        mode = os.stat(identity.path("")).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_an_unfinished_identity_is_not_stored(self):
        for bad in (identity.Identity(b"\x01" * 16, b"\x02" * 16, {}, "S", "1", "info"),
                    identity.Identity(b"short", b"\x02" * 16, STORE, "S", "1", "info"),
                    identity.Identity(b"\x01" * 16, b"short", STORE, "S", "1", "info"),
                    identity.Identity(b"\x01" * 16, b"\x02" * 16,
                                      {"/etc/passwd": b"x"}, "S", "1", "info"),
                    identity.Identity(b"\x01" * 16, b"\x02" * 16,
                                      {identity.LEGACY_STORE_FILE: b"x"},
                                      "S", "1", "info"),
                    identity.Identity(b"\x01" * 16, b"\x02" * 16, STORE, "S", "1", "")):
            with self.assertRaises(identity.IncompleteIdentity):
                identity.save("", bad)
            self.assertFalse(os.path.exists(identity.path("")))

    def test_a_home_reaching_outside_is_refused(self):
        for home in ("../elsewhere", "accounts/../../elsewhere", "/tmp/elsewhere"):
            with self.assertRaises(ValueError):
                identity.save(home, WHOLE)

    def test_corruption_is_quarantined_and_reprovision_claimed_once(self):
        identity.save("", WHOLE)
        with open(identity.path(""), "wb") as f:
            f.write(b"not a plist at all")
        self.assertIsNone(identity.load(""))
        self.assertFalse(os.path.exists(identity.path("")))
        self.assertTrue(os.path.exists(identity.path("") + ".corrupt"))
        self.assertTrue(identity.claim_reprovision(""))
        self.assertFalse(identity.claim_reprovision(""), "only once")
        # Corrupting again mints no second chance while the marker stands.
        identity.save("", WHOLE)    # a successful save clears the marker
        with open(identity.path(""), "wb") as f:
            f.write(b"garbage again")
        self.assertIsNone(identity.load(""))
        self.assertTrue(os.path.exists(identity.path("") + ".corrupt-2"))
        self.assertTrue(identity.claim_reprovision(""))

    def test_a_partly_stored_set_counts_as_corrupt(self):
        import plistlib
        os.makedirs(state.home(), exist_ok=True)
        state.write_private(identity.path(""), plistlib.dumps(
{"version": 1, "keychain_identifier": b"\x01" * 16, "adi_pb": b"blob"}))
        self.assertIsNone(identity.load(""))
        self.assertTrue(identity.claim_reprovision(""))

    def test_clean_store_drops_legacy_and_foreign_files(self):
        cleaned = identity.clean_store({
            "/Users/Shared/adi/adi-501.pb": b"keep",
            identity.LEGACY_STORE_FILE: b"shadow",
            "/Users/Shared/adi/../escape": b"no",
            "/tmp/elsewhere": b"no"})
        self.assertEqual(cleaned, {"/Users/Shared/adi/adi-501.pb": b"keep"})

    def test_reset_forgets_the_identity_but_keeps_the_program_cache(self):
        cache = fetch.ensure([source()], cache_dir=fetch.cache_dir_default(),
                             opener=Opener(COMPRESSED))
        identity.save("", WHOLE)
        with open(identity.path(""), "wb") as f:
            f.write(b"garbage")
        self.assertIsNone(identity.load(""))
        identity.reset("")
        self.assertIsNone(identity.load(""))
        self.assertFalse(identity.claim_reprovision(""))
        self.assertEqual(os.listdir(state.home()), ["macadi"])
        with open(cache, "rb") as f:
            self.assertEqual(f.read(), PROGRAM)


class FakeMachine:
    """Records dispatcher calls and answers from a script."""

    def __init__(self, answers):
        self.memory = {}
        self.at = 0x10000
        self.calls = []
        self.answers = list(answers)     # (rc, ret, {cell_offset: bytes})

    def alloc(self, size):
        at = self.at
        self.at += max(size, 8)
        self.memory[at] = bytearray(max(size, 8))
        return at

    def write(self, at, data):
        for base, buf in self.memory.items():
            if base <= at < base + len(buf):
                buf[at - base:at - base + len(data)] = data
                return
        self.memory[at] = bytearray(data)

    def read(self, at, size):
        for base, buf in self.memory.items():
            if base <= at < base + len(buf):
                return bytes(buf[at - base:at - base + size])
        raise KeyError(at)

    def call_symbol(self, name, args):
        code, params_at = args
        buffer_at, in_len, out_len, flags = struct.unpack(
            "<QIII", self.read(params_at, 20))
        message = self.read(buffer_at, in_len)
        self.calls.append((name, code, message))
        rc, ret, writes = self.answers.pop(0)
        for at, data in writes.items():
            self.write(at, data)
        self.write(buffer_at, struct.pack(">i", ret))

        class Result:
            return_value = rc
            instructions = 1
            seconds = 0.0
        return Result()


class EngineProtocol(unittest.TestCase):
    def session(self, answers):
        session = engine._Session.__new__(engine._Session)
        session.machine = FakeMachine(answers)
        session.instructions = 0
        session.seconds = 0.0
        return session

    def test_dispatch_header_and_message_layout(self):
        session = self.session([(0, 0, {})])
        session._dispatch(engine._INITIALIZE, b"", "initialize")
        name, code, message = session.machine.calls[0]
        self.assertEqual((name, code), ("_vdfut768ig", 0x12DB31C5))
        self.assertEqual(message, b"\0\0\0\x01\0\0\0\x01")

    def test_negative_ret_is_the_error_code(self):
        session = self.session([(0, -45061, {})])
        self.assertFalse(session.is_provisioned())
        session = self.session([(0, -45031, {})])
        with self.assertRaises(engine.EngineError) as caught:
            session.provisioning_start(b"spim")
        self.assertEqual(caught.exception.code, -45031)

    def test_request_otp_reads_cells_and_disposes_mid_only(self):
        # Cells are allocated after buffer/params inside _dispatch, so
        # script writes by watching allocations: simpler to pre-place
        # outputs through a custom answer built on the fly.
        session = self.session([])
        machine = session.machine
        real_call = machine.call_symbol

        def call(name, args):
            code, params_at = args
            buffer_at, in_len, _o, _f = struct.unpack(
                "<QIII", machine.read(params_at, 20))
            message = machine.read(buffer_at + 8, in_len - 8)
            machine.calls.append((name, code, message))
            if code == engine._REQUEST_OTP:
                _ds, mid_ptr, mid_len, otp_ptr, otp_len = struct.unpack(
                    ">qQQQQ", message)
                mid_at, otp_at = machine.alloc(60), machine.alloc(28)
                machine.write(mid_at, b"M" * 60)
                machine.write(otp_at, b"O" * 28)
                machine.write(mid_ptr, struct.pack("<Q", mid_at))
                machine.write(mid_len, struct.pack("<I", 60))
                machine.write(otp_ptr, struct.pack("<Q", otp_at))
                machine.write(otp_len, struct.pack("<I", 28))
            machine.write(buffer_at, struct.pack(">i", 0))

            class Result:
                return_value = 0
                instructions = 1
                seconds = 0.0
            return Result()

        machine.call_symbol = call
        mid, otp = session.request_otp()
        self.assertEqual((mid, otp), (b"M" * 60, b"O" * 28))
        codes = [code for _n, code, _m in machine.calls]
        self.assertEqual(codes, [engine._REQUEST_OTP,
                                 engine._STORAGE_DISPOSE])



if __name__ == "__main__":
    unittest.main(verbosity=2)

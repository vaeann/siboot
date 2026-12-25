"""What the tests share: a scratch home, a thin arm64 Mach-O, a self-signed
identity from OpenSSL, a fat binary, and an IPA built from files."""

import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

# Every test writes under its own home, never ~/.siboot.
os.environ["SIBOOT_HOME"] = tempfile.mkdtemp(prefix="siboot-test-home-")
# No test dials this computer's own port 62078: one that needs the way with no
# VPN names a stand-in here (session.direct_endpoints).
os.environ["SIBOOT_DIRECT"] = ""

from siboot import crypto  # noqa: E402
from siboot.sign import codesign  # noqa: E402

# Main's Rust build (debug: `cargo build` on branch main) for the
# differential tests; they skip without it.
RUST = os.environ.get("SIBOOT_RUST")


def scratch(name="t"):
    return tempfile.mkdtemp(prefix="siboot-%s-" % name)


def macho(text):
    """A thin arm64 executable: __TEXT (one section at 0x1000, a pattern)
    and an empty __LINKEDIT at the end, unsigned."""
    d = bytearray(text + 0x4000)
    for i, v in enumerate([0xFEEDFACF, 0x0100000C, 0, codesign.MH_EXECUTE, 2, 152 + 72, 0, 0]):
        struct.pack_into("<I", d, i * 4, v)

    def segment(at, size, name, fileoff, filesize, nsects):
        struct.pack_into("<II", d, at, codesign.LC_SEGMENT_64, size)
        d[at + 8:at + 8 + len(name)] = name
        struct.pack_into("<QQQQ", d, at + 24, 0x100000000 + fileoff, filesize, fileoff, filesize)
        struct.pack_into("<I", d, at + 64, nsects)

    segment(32, 152, b"__TEXT", 0, text, 1)
    d[104:110] = b"__text"
    d[120:126] = b"__TEXT"
    struct.pack_into("<I", d, 104 + 48, 0x1000)
    segment(184, 72, b"__LINKEDIT", text, 0x4000, 0)
    for i in range(0x1000, text):
        d[i] = ((i - 0x1000) * 13 // 7) & 0xFF
    return bytes(d)


def fat(slice_):
    """A fat binary of one arm64 slice."""
    d = bytearray(struct.pack(">7I", 0xCAFEBABE, 1, 0x0100000C, 0, 0x4000, len(slice_), 14))
    d += b"\0" * (0x4000 - len(d))
    return bytes(d) + slice_


def identity():
    """A self-signed identity from openssl: (Identity, key PEM path, cert DER path)."""
    d = scratch("id")
    key, cert = os.path.join(d, "k.pem"), os.path.join(d, "c.der")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj",
                    "/CN=Apple Development: Test/OU=TEAMID1234", "-days", "1", "-outform", "DER", "-keyout", key,
                    "-out", cert], check=True, capture_output=True)
    from cryptography.hazmat.primitives import serialization
    with open(key, "rb") as f:
        k = serialization.load_pem_private_key(f.read(), None, crypto.BACKEND)
    with open(cert, "rb") as f:
        leaf = f.read()
    return codesign.Identity(leaf, [], k, "TEAMID1234", "Apple Development: Test"), key, cert


def make_ipa(path, files):
    """files: [(name, bytes, mode)]."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data, mode in files:
            info = zipfile.ZipInfo(name)
            info.external_attr = (0o100000 | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)


def blob_at(signed, slot):
    """The blob at `slot` of a signed thin binary's superblob."""
    t = codesign.Thin(signed, len(signed))
    _, dataoff, _ = t.signature
    sb = signed[dataoff:]
    be = lambda o: struct.unpack_from(">I", sb, o)[0]
    for i in range(be(8)):
        if be(12 + i * 8) == slot:
            at = be(16 + i * 8)
            return sb[at:at + be(at + 4)]
    return None


def rmtree(path):
    shutil.rmtree(path, ignore_errors=True)

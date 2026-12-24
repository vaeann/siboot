#!/usr/bin/env python3
"""Builds siboot for a-Shell: ashell/bin/siboot.zip from the package in
ashell/siboot, the same bytes from the same files every time (names in order,
one date, one mode), and puts its SHA-256 and version into ashell/install.sh,
which checks every download against them. Then checks the zip imports.

    python3 ashell/build.py
"""

import hashlib
import os
import re
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
PACKAGE = os.path.join(HERE, "siboot")
OUT = os.path.join(HERE, "bin", "siboot.zip")
INSTALL = os.path.join(HERE, "install.sh")
DATE = (2026, 1, 1, 0, 0, 0)


def files():
    out = []
    for root, dirs, names in os.walk(PACKAGE):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in sorted(names):
            if name.endswith(".pyc") or name.startswith("."):
                continue
            path = os.path.join(root, name)
            out.append((os.path.relpath(path, os.path.dirname(PACKAGE)).replace(os.sep, "/"), path))
    return sorted(out)


def version():
    with open(os.path.join(PACKAGE, "__init__.py"), encoding="utf-8") as f:
        return re.search(r'^VERSION = "([^"]+)"', f.read(), re.M).group(1)


def build():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    tmp = OUT + ".tmp"
    with zipfile.ZipFile(tmp, "w") as z:
        for name, path in files():
            info = zipfile.ZipInfo(name, DATE)
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(path, "rb") as f:
                z.writestr(info, f.read(), compresslevel=9)
    os.replace(tmp, OUT)
    with open(OUT, "rb") as f:
        data = f.read()
    return hashlib.sha256(data).hexdigest(), len(data)


def stamp(sha, v):
    with open(INSTALL, encoding="utf-8") as f:
        text = f.read()
    text, n = re.subn(r"^SHA256=[0-9a-f]{64}$", "SHA256=" + sha, text, flags=re.M)
    text, m = re.subn(r"^VERSION=.*$", 'VERSION="' + v + '"', text, flags=re.M)
    if n != 1 or m != 1:
        sys.exit("install.sh has no SHA256= or VERSION= line")
    with open(INSTALL, "w", encoding="utf-8") as f:
        f.write(text)


def check():
    """The zip, alone on the path, imports and names its version."""
    probe = "import sys; sys.path[:0] = [sys.argv[1]]; import siboot.main, siboot.web; print(siboot.VERSION)"
    got = subprocess.run([sys.executable, "-I", "-c", probe, OUT], capture_output=True, text=True,
                         cwd=os.path.dirname(OUT))
    if got.returncode != 0:
        sys.exit("the zip doesn't import:\n" + got.stderr)
    return got.stdout.strip()


if __name__ == "__main__":
    sha, size = build()
    v = version()
    stamp(sha, v)
    if check() != v:
        sys.exit("the zip says another version")
    print("siboot %s: %s, %d bytes\nSHA-256 %s (in install.sh)" % (v, os.path.relpath(OUT), size, sha))

#!/usr/bin/env python3
"""Builds siboot for a-Shell: ashell/bin/siboot.zip from the package in
ashell/siboot, the same bytes from the same files every time (names in order,
one date, one mode), and puts its SHA-256 and version into ashell/install.sh,
which checks every download against them. Then checks the zip imports.

    python3 ashell/build.py

A beta, for the people sent its link, is built for a site of its own instead,
from which it also updates and gets the SideInstaller beta (BETA in
ashell/siboot/__init__.py). It goes into a folder, laid out as the site has
it, and nothing here changes:

    python3 ashell/build.py --beta https://beta.example.com 2.6.0-beta.1 out

The beta channel (Ann, 2026-12-30) is the same build on the repository's
beta branch instead: the package and install.sh name that branch, so it
installs and updates from there and never from main. Built into a folder
laid out as the branch has it, and nothing here changes:

    python3 ashell/build.py --channel beta 4 out

The number is which push to beta this is, one more each push; it is written
into the package and shown after 内测版, so builds are told apart.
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


# The install line, as install.sh and the `siboot` command print it.
LINE = r"https://raw\.githubusercontent\.com/vaeann/siboot/[^/\s]+/ashell/install\.sh"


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


def build(out=None, changed=None):
    """`changed`: {name in the zip: its bytes}, in place of the file's."""
    out = out or OUT
    os.makedirs(os.path.dirname(out), exist_ok=True)
    tmp = out + ".tmp"
    with zipfile.ZipFile(tmp, "w") as z:
        for name, path in files():
            info = zipfile.ZipInfo(name, DATE)
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(path, "rb") as f:
                z.writestr(info, (changed or {}).get(name) or f.read(), compresslevel=9)
    os.replace(tmp, out)
    with open(out, "rb") as f:
        data = f.read()
    return hashlib.sha256(data).hexdigest(), len(data)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def replaced(what, pattern, new, text, times=1):
    text, n = re.subn(pattern, lambda m: new, text, flags=re.M)
    if n != times:
        sys.exit("%s: %d lines like %s, not %d" % (what, n, pattern, times))
    return text


def stamped(sha, v, push=0, size=0):
    """install.sh, for the build with this SHA-256, version and beta push
    (0 off the beta channel). The push rides in install.sh so an update
    can tell a newer beta from a stale mirror's older one at the same
    version (update._offered); a script from before it was carried gets
    the line after BRANCH. The size rides there for the download's
    progress bar; a script from before it was carried gets the line
    after SHA256."""
    text = replaced("install.sh", r"^SHA256=[0-9a-f]{64}$", "SHA256=" + sha, read(INSTALL))
    if re.search(r"^SIZE=\d+$", text, re.M):
        text = replaced("install.sh", r"^SIZE=\d+$", "SIZE=%d" % size, text)
    else:
        text, n = re.subn(r"^(SHA256=\w+)$", lambda m: m.group(1) + "\nSIZE=%d" % size,
                          text, flags=re.M)
        if n != 1:
            sys.exit("install.sh: %d SHA256 lines, not 1" % n)
    if re.search(r"^SIZE_MB=[0-9.]+$", text, re.M):
        text = replaced("install.sh", r"^SIZE_MB=[0-9.]+$", "SIZE_MB=%.1f" % (size / 1000000), text)
    else:
        text, n = re.subn(r"^(SIZE=\d+)$", lambda m: m.group(1) + "\nSIZE_MB=%.1f" % (size / 1000000),
                          text, flags=re.M)
        if n != 1:
            sys.exit("install.sh: %d SIZE lines, not 1" % n)
    text = replaced("install.sh", r'^VERSION="[^"]+"$', 'VERSION="%s"' % v, text)
    if re.search(r"^BETA_PUSH=\d+$", text, re.M):
        return replaced("install.sh", r"^BETA_PUSH=\d+$", "BETA_PUSH=%d" % push, text)
    text, n = re.subn(r"^(BRANCH=\S+)$",
                      lambda m: m.group(1) + "\nBETA_PUSH=%d" % push, text, flags=re.M)
    if n != 1:
        sys.exit("install.sh: %d BRANCH lines, not 1" % n)
    return text


def stamp(sha, v, size=0):
    text = stamped(sha, v, 0, size)
    with open(INSTALL, "w", encoding="utf-8") as f:
        f.write(text)


def beta(site, v, folder):
    """A beta build in `folder`, as `site` has it: install.sh, which its
    install line names, and what `siboot update` reads."""
    site = site.rstrip("/")
    if not re.fullmatch(r"https?://[\w.:-]+", site) or not re.fullmatch(r"\d+(\.\d+)+-beta\.\d+", v):
        sys.exit("give the site's address and a version like 2.6.0-beta.1")
    line = site + "/install.sh"
    init = read(os.path.join(PACKAGE, "__init__.py"))
    init = replaced("__init__.py", r'^VERSION = "[^"]+"$', 'VERSION = "%s"' % v, init)
    init = replaced("__init__.py", r'^BETA = ""$', 'BETA = "%s"' % site, init)
    command = replaced("command.py", LINE, line, read(os.path.join(PACKAGE, "command.py")))
    out = os.path.join(folder, "ashell", "bin", "siboot.zip")
    sha, size = build(out, {"siboot/__init__.py": init.encode(), "siboot/command.py": command.encode()})
    script = replaced("install.sh", LINE, line, stamped(sha, v, 0, size), 2)
    script = replaced("install.sh", r'^BASES="\$\{SIBOOT_BASE:-[^}]+\}"$', 'BASES="${SIBOOT_BASE:-%s}"' % site, script)
    script = replaced("install.sh", r"^BRANCH=\S+\n", "", script)
    for name, text in (("install.sh", script), ("ashell/install.sh", script),
                       ("ashell/CHANGELOG.md", read(os.path.join(HERE, "CHANGELOG.md")))):
        with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
            f.write(text)
    return sha, size, out


def channel(branch, folder, push=None):
    """A build for the repository's `branch` (the beta channel), in `folder`
    laid out as the branch has it: the package names the branch, so it
    updates from there, and install.sh downloads from there and carries
    this build's SHA-256. `push` is which push to beta this is, written
    into the package to be shown after 内测版. Nothing here changes."""
    if branch not in ("main", "beta"):
        sys.exit("give a channel: main or beta")
    if branch == "beta" and not (isinstance(push, int) and push >= 1):
        sys.exit("give the beta push number: --channel beta N out")
    v = version()
    init = replaced("__init__.py", r'^BRANCH = "[^"]+"$', 'BRANCH = "%s"' % branch,
                    read(os.path.join(PACKAGE, "__init__.py")))
    init = replaced("__init__.py", r"^BETA_PUSH = \d+$",
                    "BETA_PUSH = %d" % (push if branch == "beta" else 0), init)
    out = os.path.join(folder, "ashell", "bin", "siboot.zip")
    sha, size = build(out, {"siboot/__init__.py": init.encode()})
    script = replaced("install.sh", r"^BRANCH=\S+$", "BRANCH=" + branch,
                      stamped(sha, v, push if branch == "beta" else 0, size))
    script = re.sub(LINE, "https://raw.githubusercontent.com/vaeann/siboot/%s/ashell/install.sh" % branch, script)
    for name, text in (("ashell/install.sh", script),
                       ("ashell/siboot/__init__.py", init),
                       ("ashell/CHANGELOG.md", read(os.path.join(HERE, "CHANGELOG.md")))):
        path = os.path.join(folder, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    return sha, size, out


def check(out=None):
    """The zip, alone on the path, imports and names its version."""
    probe = "import sys; sys.path[:0] = [sys.argv[1]]; import siboot.main, siboot.web; print(siboot.VERSION)"
    out = os.path.abspath(out or OUT)
    got = subprocess.run([sys.executable, "-I", "-c", probe, out], capture_output=True, text=True,
                         cwd=os.path.dirname(out))
    if got.returncode != 0:
        sys.exit("the zip doesn't import:\n" + got.stderr)
    return got.stdout.strip()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--beta"] and len(sys.argv) == 5:
        v = sys.argv[3]
        sha, size, made = beta(sys.argv[2], v, sys.argv[4])
    elif sys.argv[1:2] == ["--channel"] and len(sys.argv) in (4, 5):
        push = int(sys.argv[3]) if len(sys.argv) == 5 and sys.argv[3].isdigit() else None
        sha, size, made = channel(sys.argv[2], sys.argv[-1], push)
        v = version()
    elif len(sys.argv) > 1:
        sys.exit(__doc__)
    else:
        sha, size = build()
        v, made = version(), OUT
        stamp(sha, v, size)
    if check(made) != v:
        sys.exit("the zip says another version")
    print("siboot %s: %s, %d bytes\nSHA-256 %s (in install.sh)" % (v, os.path.relpath(made), size, sha))

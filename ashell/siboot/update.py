"""`sibootv update`, and About's Check for updates: the build the install line
carries (its SHA-256 in ashell/install.sh on the branch siboot is published
on), downloaded from where install.sh takes it, checked, and put beside this
one; `current` then names it. The `sibootv` command runs the build `current`
names (command.py), and a running siboot starts again into it (main.py).

Each build is a zip of the package (Python imports from it as it is), kept
as ~/Documents/.siboot/app/siboot-<SHA-256>.zip: a new build is a new file,
never one Python has open."""

import hashlib
import os
import re
import sys
import zipfile

from . import BETA, BRANCH, REPOSITORY, VERSION, catalog, http, state
from .log import line as log


def bases():
    """Where install.sh and the build are published: raw.githubusercontent.com
    first, then jsDelivr, then GitHub proxy mirrors, as install.sh tries them
    ($SIBOOT_BASE, as install.sh's, for a test server). A beta's are on its
    own site only."""
    if os.environ.get("SIBOOT_BASE"):
        return os.environ["SIBOOT_BASE"].split()
    if BETA:
        return [BETA]
    return ["https://raw.githubusercontent.com/%s/%s" % (REPOSITORY, BRANCH)] + [
        "https://%s.jsdelivr.net/gh/%s@%s" % (host, REPOSITORY, BRANCH) for host in ("cdn", "fastly", "gcore")] + [
        # GitHub proxy mirrors from Ann's SideStore list (git.hiwiki.org),
        # for when jsDelivr's copy is stale as well (2026-12-29).
        "https://%s/https://raw.githubusercontent.com/%s/%s" % (host, REPOSITORY, BRANCH)
        for host in ("fastgit.cc", "gh-proxy.com")]


def app_dir():
    return state.path("app")


def current():
    """The build the `sibootv` command runs, or None."""
    name = state.read_text(os.path.join("app", "current")).strip()
    return os.path.join(app_dir(), name) if name.startswith("siboot-") and name.endswith(".zip") else None


def published_sha256(install_sh):
    """The SHA-256 install.sh carries."""
    m = re.search(r"^SHA256=([0-9a-fA-F]{64})\s*$", install_sh, re.M)
    return m.group(1).lower() if m else None


def published(client, base):
    """(SHA-256, version) of the build published at `base`; why not, as a
    RuntimeError."""
    try:
        r = client.get(base + "/ashell/install.sh")
        script = r.text()
    except http.HttpError as e:
        raise RuntimeError(str(e))
    if not r.ok:
        raise RuntimeError("%s answered HTTP %d" % (catalog.host_of(base), r.status))
    sha256 = published_sha256(script)
    version = re.search(r'^VERSION="?([^"\s]+)"?$', script, re.M)     # quoted when it holds parentheses
    if not sha256:
        raise RuntimeError("install.sh carries no SHA-256")
    return sha256, version[1] if version else ""


def installed():
    """Whether this siboot V runs from its install, which an update replaces."""
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return current() is not None and os.path.realpath(here) == os.path.realpath(current())


def newer():
    """The published version when it's another build than this one, and not of
    an older version (a copy of install.sh that's not updated yet), else
    None. That it can't be told is only logged (SideInstaller's
    UpdateChecker)."""
    if not installed():
        return None
    c = catalog.client(20)
    for base in bases():
        try:
            sha256, version = published(c, base)
        except RuntimeError as e:
            log("update: not looked for at %s (%s)" % (catalog.host_of(base), e))
            continue
        if sha256 == sha256_of(current()) or catalog.version_numbers(version) < catalog.version_numbers(VERSION):
            return None
        return version
    return None


def version_in(zip_path):
    """The version a build says it is, read from its __init__.py."""
    try:
        with zipfile.ZipFile(zip_path) as z:
            text = z.read("siboot/__init__.py").decode("utf-8")
    except (OSError, KeyError, zipfile.BadZipFile, UnicodeDecodeError):
        return None
    m = re.search(r'^VERSION = "([^"]+)"', text, re.M)
    return m.group(1) if m else None


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            piece = f.read(1 << 20)
            if not piece:
                return digest.hexdigest()
            digest.update(piece)


def command_path():
    """The `sibootv` command, where install.sh puts it (a-Shell looks for
    commands in ~/Documents/bin)."""
    return os.path.join(os.path.dirname(state.home()), "bin", "sibootv")


def place(zip_path, sha256):
    """A checked build put in place: kept as app/siboot-<SHA-256>.zip, the
    command written from it, `current` naming it, older builds removed but
    the one being replaced. Its version. The replaced build stays until
    the next update: the siboot running from it is still finishing the
    handover (its language table, page and certs are read lazily from its
    zip), and deleting it under it crashed that line (2026-12-30)."""
    version = version_in(zip_path)
    if not version:
        raise RuntimeError("the download holds no siboot V")
    os.makedirs(app_dir(), exist_ok=True)
    name = "siboot-%s.zip" % sha256[:16]
    keep = {name}
    replaced = current()
    if replaced:
        keep.add(os.path.basename(replaced))
    for path in sys.path:       # the build this process runs from, if installed
        if os.path.dirname(os.path.abspath(path)) == os.path.abspath(app_dir()):
            keep.add(os.path.basename(path))
    target = os.path.join(app_dir(), name)
    if os.path.realpath(zip_path) != os.path.realpath(target):
        with open(zip_path, "rb") as src:
            state.write_private(target, src.read())
    with zipfile.ZipFile(target) as z:
        command = z.read("siboot/command.py")
    os.makedirs(os.path.dirname(command_path()), exist_ok=True)
    tmp = command_path() + ".new"
    with open(tmp, "wb") as f:
        f.write(command)
    os.chmod(tmp, 0o755)
    os.replace(tmp, command_path())
    state.write_private(os.path.join(app_dir(), "current"), name)
    for other in os.listdir(app_dir()):
        if other.startswith("siboot-") and other.endswith(".zip") and other not in keep:
            try:
                os.remove(os.path.join(app_dir(), other))
            except OSError:
                pass
    return version


def run(progress):
    """The published build in place of this one: its version, or None when
    this one is it."""
    if not installed():
        raise RuntimeError("siboot V runs from %s, not from its install: run the install line instead."
                           % os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    c = catalog.client(600)
    last = "nothing answered"
    for base in bases():
        progress("Checking %s" % catalog.host_of(base))
        try:
            want, _ = published(c, base)
        except RuntimeError as e:
            last = str(e)
            continue
        if sha256_of(current()) == want:
            return None
        progress("Downloading siboot V")
        part = os.path.join(app_dir(), "download.part")
        try:
            size, got = catalog.fetch(base + "/ashell/bin/siboot.zip", part,
                                      lambda done, total: progress("Downloading siboot V"))
        except catalog.CatalogError as e:
            last = str(e)
            continue
        try:
            if got != want:
                last = "the download doesn't match install.sh's SHA-256 (a copy that's not updated yet)"
                continue
            version = place(part, got)
        finally:
            try:
                os.remove(part)
            except OSError:
                pass
        log("update: %s (%d KB) in place of %s" % (version, size // 1000, VERSION))
        return version
    raise RuntimeError("Couldn't update siboot V (%s). Try again in a few minutes." % last)

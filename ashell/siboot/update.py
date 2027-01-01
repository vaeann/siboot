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

from . import BETA, BETA_PUSH, BRANCH, REPOSITORY, VERSION, catalog, http, state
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
    """(SHA-256, version, beta push, branch) of the build published at
    `base`; why not, as a RuntimeError. The push is None when install.sh
    carries none (a copy from before it was written there)."""
    try:
        r = client.get(base + "/ashell/install.sh")
        script = r.text()
    except http.HttpError as e:
        raise RuntimeError(str(e))
    if not r.ok:
        raise RuntimeError("%s answered HTTP %d" % (catalog.host_of(base), r.status))
    sha256 = published_sha256(script)
    version = re.search(r'^VERSION="?([^"\s]+)"?$', script, re.M)     # quoted when it holds parentheses
    push = re.search(r"^BETA_PUSH=(\d+)\s*$", script, re.M)
    branch = re.search(r"^BRANCH=(\S+)\s*$", script, re.M)
    if not sha256:
        raise RuntimeError("install.sh carries no SHA-256")
    return (sha256, version[1] if version else "",
            int(push[1]) if push else None, branch[1] if branch else "")


def _version_key(version):
    """A siboot V version as numbers, the build in parentheses counting:
    "2.6.0(21)" is newer than "2.6.0(20)", which catalog.version_numbers
    alone calls the same version. The beta push count restarts at each
    such version, so it is only compared within one (below)."""
    numbers = catalog.version_numbers(version or "")
    build = re.search(r"\((\d+)\)\s*$", (version or "").strip())
    return numbers + [int(build[1])] if build else numbers


def _offered(sha256, version, push, branch):
    """Whether the published build may replace this one: another build
    (a different SHA-256 -- the same push rebuilt is a repair, and is
    offered), of no older version, and at this version on this branch
    no older beta push. A newer version restarts the push count, so
    its smaller count is no downgrade: 2.6.0(21) push 2 replaces
    2.6.0(20) push 34. At the same version, a mirror still serving an
    older push, or a copy from before the push was written into
    install.sh, is never offered over a newer beta: that is the
    downgrade a stale mirror used to cause. Another branch's build
    (the release, leaving the beta) is judged by version alone, so
    going back to it is never blocked by the push count."""
    if sha256 == sha256_of(current()):
        return False
    offered, mine = _version_key(version), _version_key(VERSION)
    if offered < mine:
        return False
    if offered > mine or (branch and branch != BRANCH):
        return True
    if BETA_PUSH and (push is None or push < BETA_PUSH):
        return False
    return True


def _conclusive(version, push, branch):
    """Whether a copy that isn't offered settles it: this branch, and
    either a newer version (only this very build, by SHA-256, is not
    offered then) or this version at a push at least this build's
    (any push, off the beta). A stale copy -- older push at this
    version, older version however high its push, no push carried on
    the beta -- settles nothing: the next place may be new, and is
    asked. A conclusive copy is this build or its rebuild, and mirrors
    copy the same branch, so asking the rest would only repeat it."""
    if branch and branch != BRANCH:
        return False
    offered, mine = _version_key(version), _version_key(VERSION)
    if offered < mine:
        return False
    if offered > mine:
        return True
    return not BETA_PUSH or (push is not None and push >= BETA_PUSH)


def installed():
    """Whether this siboot V runs from its install, which an update replaces."""
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return current() is not None and os.path.realpath(here) == os.path.realpath(current())


def newer():
    """The published version when a build that may replace this one
    (`_offered`) is published somewhere, else None. Every place is
    asked: a stale copy at one (this build, or an older push) says
    nothing about the next. That it can't be told is only logged
    (SideInstaller's UpdateChecker)."""
    if not installed():
        return None
    c = catalog.client(20)
    for base in bases():
        try:
            sha256, version, push, branch = published(c, base)
        except RuntimeError as e:
            log("update: not looked for at %s (%s)" % (catalog.host_of(base), e))
            continue
        if _offered(sha256, version, push, branch):
            return version
        if _conclusive(version, push, branch):
            return None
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
    nothing published may replace this one (it is the newest, or ahead
    of every copy that answered)."""
    if not installed():
        raise RuntimeError("siboot V runs from %s, not from its install: run the install line instead."
                           % os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    c = catalog.client(600)
    last = "nothing answered"
    answered = tried = False
    for base in bases():
        progress("Checking %s" % catalog.host_of(base))
        try:
            want, version, push, branch = published(c, base)
        except RuntimeError as e:
            last = str(e)
            continue
        answered = True
        if not _offered(want, version, push, branch):
            # This build, or an older one a stale mirror still serves:
            # never installed over this one. A stale copy settles
            # nothing -- the next place may be new; a conclusive one
            # is this build, and the rest would only repeat it.
            log("update: %s publishes %s, not newer than this build"
                % (catalog.host_of(base), version or "another build"))
            if _conclusive(version, push, branch):
                return None
            continue
        tried = True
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
    if answered and not tried:
        return None
    raise RuntimeError("Couldn't update siboot V (%s). Try again in a few minutes." % last)

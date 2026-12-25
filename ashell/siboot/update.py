"""`siboot update`, and About's Check for updates: the build the install line
carries (its SHA-256 in ashell/install.sh on the branch siboot is published
on), downloaded from where install.sh takes it, checked, and put beside this
one; `current` then names it. The `siboot` command runs the build `current`
names (command.py), and a running siboot starts again into it (main.py).

Each build is a zip of the package (Python imports from it as it is), kept
as ~/Documents/.siboot/app/siboot-<SHA-256>.zip: a new build is a new file,
never one Python has open."""

import hashlib
import os
import re
import zipfile

from . import BRANCH, REPOSITORY, VERSION, catalog, http, state
from .log import line as log


def bases():
    """Where install.sh and the build are published: raw.githubusercontent.com
    first, and jsDelivr where it's blocked, as install.sh tries them
    ($SIBOOT_BASE, as install.sh's, for a test server)."""
    if os.environ.get("SIBOOT_BASE"):
        return os.environ["SIBOOT_BASE"].split()
    return ["https://raw.githubusercontent.com/%s/%s" % (REPOSITORY, BRANCH)] + [
        "https://%s.jsdelivr.net/gh/%s@%s" % (host, REPOSITORY, BRANCH) for host in ("cdn", "fastly", "gcore")]


def app_dir():
    return state.path("app")


def current():
    """The build the `siboot` command runs, or None."""
    name = state.read_text(os.path.join("app", "current")).strip()
    return os.path.join(app_dir(), name) if name.startswith("siboot-") and name.endswith(".zip") else None


def published_sha256(install_sh):
    """The SHA-256 install.sh carries."""
    m = re.search(r"^SHA256=([0-9a-fA-F]{64})\s*$", install_sh, re.M)
    return m.group(1).lower() if m else None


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
    """The `siboot` command, where install.sh puts it (a-Shell looks for
    commands in ~/Documents/bin)."""
    return os.path.join(os.path.dirname(state.home()), "bin", "sibootv")


def place(zip_path, sha256):
    """A checked build put in place: kept as app/siboot-<SHA-256>.zip, the
    command written from it, `current` naming it, older builds removed. Its
    version."""
    version = version_in(zip_path)
    if not version:
        raise RuntimeError("下载的文件里没有 siboot V")
    os.makedirs(app_dir(), exist_ok=True)
    name = "siboot-%s.zip" % sha256[:16]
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
    # The command was `siboot` before it was `sibootv`: an old one left in
    # bin would still run this build (it reads `current`), but two names
    # for one program confuse; remove it when it is ours.
    legacy = os.path.join(os.path.dirname(command_path()), "siboot")
    try:
        with open(legacy, encoding="utf-8", errors="ignore") as f:
            if "from siboot import launcher" in f.read():
                os.remove(legacy)
    except OSError:
        pass
    state.write_private(os.path.join(app_dir(), "current"), name)
    for other in os.listdir(app_dir()):
        if other.startswith("siboot-") and other.endswith(".zip") and other != name:
            try:
                os.remove(os.path.join(app_dir(), other))
            except OSError:
                pass
    return version


def check():
    """The published build's (version, sha256) when it isn't this one, else
    None. Quiet: any failure is None (the manual check reports errors)."""
    try:
        here = current()
        if here is None:
            return None
        mine = sha256_of(here)
        c = catalog.client(30)
        for base in bases():
            try:
                r = c.get(base + "/ashell/install.sh")
                if not r.ok:
                    continue
            except http.HttpError:
                continue
            want = published_sha256(r.text())
            if not want or want == mine:
                return None
            m = re.search(r'^VERSION="?([^"\s]+)"?\s*$', r.text(), re.M)
            return (m.group(1) if m else VERSION, want)
    except Exception:
        return None
    return None


def run(progress):
    """The published build in place of this one: its version, or None when
    this one is it."""
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if current() is None or os.path.realpath(here) != os.path.realpath(current()):
        raise RuntimeError("siboot V 正从 %s 运行，而不是从它的安装位置运行：请改为运行安装命令。" % here)
    c = catalog.client(600)
    last = "没有任何服务器响应"
    for base in bases():
        progress("正在检查 %s" % catalog.host_of(base))
        try:
            r = c.get(base + "/ashell/install.sh")
            script = r.text()
            if not r.ok:
                last = "%s 返回了 HTTP %d" % (catalog.host_of(base), r.status)
                continue
        except http.HttpError as e:
            last = str(e)
            continue
        want = published_sha256(script)
        if not want:
            last = "install.sh 里没有 SHA-256"
            continue
        if sha256_of(current()) == want:
            return None
        progress("正在下载 siboot V")
        part = os.path.join(app_dir(), "download.part")
        try:
            size, got = catalog.fetch(base + "/ashell/bin/siboot.zip", part,
                                      lambda done, total: progress("Downloading siboot"))
        except catalog.CatalogError as e:
            last = str(e)
            continue
        try:
            if got != want:
                last = "下载的文件与 install.sh 中的 SHA-256 不一致（可能是一份尚未更新的副本）"
                continue
            version = place(part, got)
        finally:
            try:
                os.remove(part)
            except OSError:
                pass
        log("更新：%s（%d KB）已替换 %s" % (version, size // 1000, VERSION))
        return version
    raise RuntimeError("无法更新 siboot V（%s）。请过几分钟再试。" % last)

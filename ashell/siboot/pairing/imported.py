"""A pairing file made on a computer, imported from Files: what a device
that can't pair with itself (below iOS 27: Settings has no Pair with siboot
there) connects with, and on any iOS the way to connect with no VPN, as
SideInstaller imports one (Engine.importPairingFile, PairingFileKind). It may
hold either record, or both, as iLoader's (Manage Pairing File, Export) does:

* Lockdown (`HostCertificate`, `HostPrivateKey`, `DeviceCertificate`, with
  `HostID` and `SystemBUID`): iLoader, jitterbugpair, idevice_pair's
  "Lockdown", pymobiledevice3, idevicepair; what StikDebug and SideStore
  users have. Opens CoreDeviceProxy through lockdownd (device/lockdown.py):
  with no VPN, on Wi-Fi or Personal Hotspot (Ann's direct_socket: bound to
  lo0, sourced from the Wi-Fi or bridge address, aimed at ::ffff:0.0.0.0),
  or through the loopback, where lockdownd hangs up from iOS 26.4 on.
* RemotePairing (`public_key`, `private_key`, `identifier`): idevice_pair's
  "Remote pairing", iLoader, or another siboot's or SideInstaller's export.
  Reaches the device's RemotePairing service through the loopback alone, on
  iOS 17.4 and later; from iOS 26.4 on the only kind that opens there.

Kept as it came (imported.plist), with its name (imported-name), so apps are
given the same file and Export saves it back."""

import os
import plistlib

from .. import devicekind, state
from . import identity

# A pairing file is a few KB; anything far bigger isn't one (SideInstaller's
# maxPairingFileBytes).
MOST = 1 << 20
LOCKDOWN_KEYS = ("HostCertificate", "HostPrivateKey", "DeviceCertificate")
# What opening a lockdown session needs besides the certificates.
SESSION_KEYS = ("HostID", "SystemBUID")
def not_a_pairing_file(filename):
    return ("%s 不是配对文件。请选择电脑制作的文件：包含%s配对信息的 "
            ".mobiledevicepairing 或 .plist（iLoader、idevice_pair、jitterbugpair、pymobiledevice3）。"
            % (filename, devicekind.this_spaced()))


class Kind:
    """What a file holds: a RemotePairing record, a lockdown record, the
    device's UDID ("" without one)."""

    def __init__(self, remote=False, lockdown=False, udid=""):
        self.remote, self.lockdown, self.udid = remote, lockdown, udid

    @property
    def usable(self):
        return self.remote or self.lockdown

    def records(self):
        """For the log and the page: "RemotePairing", "lockdown", or both."""
        return " 和 ".join(n for n, on in (("RemotePairing", self.remote), ("lockdown", self.lockdown)) if on)


def _present(d, k):
    v = d.get(k)
    return isinstance(v, (bytes, str)) and len(v) > 0


def parse(data):
    """The file's dictionary, or None when it isn't a plist dictionary."""
    if not data or len(data) > MOST:
        return None
    try:
        d = plistlib.loads(data)
    except Exception:
        return None
    return d if isinstance(d, dict) else None


def kind_of(data):
    """What `data` holds, checked as idevice checks it: a RemotePairing key
    pair of 32-byte Ed25519 keys that agree (siboot's identity) and an
    identifier; a lockdown record with its certificates, key and session
    identifiers."""
    d = parse(data)
    if d is None:
        return Kind()
    remote = identity.HostIdentity.from_dict(d) is not None and isinstance(d.get("public_key"), bytes) and \
        isinstance(d.get("identifier"), str) and bool(d["identifier"])
    lockdown = all(_present(d, k) for k in LOCKDOWN_KEYS + SESSION_KEYS)
    udid = d.get("UDID") if isinstance(d.get("UDID"), str) else ""
    return Kind(remote, lockdown, udid)


def path():
    return state.path("imported.plist")


def name_path():
    return state.path("imported-name")


def name():
    """The imported file's name, or None when siboot's pairing isn't one."""
    if not os.path.isfile(path()):
        return None
    return state.read_text("imported-name").strip() or "配对文件"


def save(data, filename):
    """Keeps `data` as the pairing siboot connects with; its Kind. Raises
    ValueError (the page's message) when it isn't a pairing file."""
    filename = os.path.basename(filename or "").strip() or "配对文件"
    k = kind_of(data)
    if not k.usable:
        raise ValueError(not_a_pairing_file(filename))
    state.write_private(path(), data)
    state.write_private(name_path(), filename)
    return k


def clear():
    for p in (path(), name_path()):
        try:
            os.remove(p)
        except OSError:
            pass


def load_record():
    """The imported file as a PairingRecord (identity.py): `host` from its
    RemotePairing keys (None without), `lockdown` its lockdown keys alone
    (None without), the UDID it carries as its peer's. None when there's
    none, or it no longer reads as a pairing file."""
    try:
        with open(path(), "rb") as f:
            data = f.read()
    except OSError:
        return None
    k = kind_of(data)
    if not k.usable:
        return None
    d = parse(data)
    host = identity.HostIdentity.from_dict(d) if k.remote else None
    lockdown = {key: v for key, v in d.items() if key not in identity.REMOTE_KEYS} if k.lockdown else None
    return identity.PairingRecord(host, identity.Peer(udid=k.udid), lockdown=lockdown, imported=name(), raw=data)

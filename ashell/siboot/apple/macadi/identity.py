"""The identity provisioned with the on-device ADI program, kept per
Apple ID.

An identity is one indivisible set -- keychain identifier, host UUID,
the CoreADI store files, the serial number it was made with, its routing
info and the client info it was made under -- because Apple can refuse one that signs in as a
different device than it was made as. So the set is stored whole, in one
file in the account's own home (accounts.py), written atomically with
`state.write_private`; there is no way to save half of it, and an
identity whose provisioning did not finish is refused, not stored.

A stored identity that no longer parses is quarantined (moved aside,
kept for diagnosis) and a marker is left saying it may be re-provisioned
once: `claim_reprovision` hands that one chance out exactly once, so a
corrupt file cannot put sign-in into a re-provisioning loop. A successful
`save` (or an explicit `reset`) clears the marker. Resetting removes the
identity and its marker only -- the downloaded program cache (`fetch`)
is kept, so signing in again does not download it again."""

import json
import os
import plistlib
import time
from dataclasses import dataclass

from ... import state

FILE = "macadi-identity.plist"
MARKER = "macadi-reprovision.json"
VERSION = 2
STORE_PREFIX = "/Users/Shared/adi/"
LEGACY_STORE_FILE = STORE_PREFIX + "adi.pb"
MAX_STORE_FILES = 64
MAX_STORE_BYTES = 4 * 1024 * 1024


class IncompleteIdentity(ValueError):
    """Provisioning did not finish, so there is nothing to store."""


@dataclass(frozen=True)
class Identity:
    keychain_id: bytes      # 16 bytes, as anisette.py makes them
    host_uuid: bytes        # 16 bytes CoreADI derives the MID with; never changes
    store: dict             # guest path -> bytes, CoreADI's own files
    serial: str             # made with ("" when made without one)
    routing: str            # X-Apple-I-MD-RINFO it answers with ("" = ask CoreADI)
    client_info: str        # the client info it was made under
    device: str = ""        # fingerprint of the device fields it was made as

    def problems(self):
        out = []
        if not isinstance(self.keychain_id, (bytes, bytearray)) or len(self.keychain_id) != 16:
            out.append("keychain_id is not 16 bytes")
        if not isinstance(self.host_uuid, (bytes, bytearray)) or len(self.host_uuid) != 16:
            out.append("host_uuid is not 16 bytes")
        if not isinstance(self.store, dict) or not self.store:
            out.append("store is empty (provisioning did not finish)")
        elif len(self.store) > MAX_STORE_FILES:
            out.append("store has too many files")
        else:
            total = 0
            for name, data in self.store.items():
                if not _store_name_ok(name):
                    out.append("store file name is not under %s" % STORE_PREFIX)
                    break
                if not isinstance(data, (bytes, bytearray)):
                    out.append("store file is not bytes")
                    break
                total += len(data)
            if total > MAX_STORE_BYTES:
                out.append("store is too large")
        if not isinstance(self.serial, str):
            out.append("serial is not text")
        if not isinstance(self.routing, str) or (self.routing and not self.routing.isdigit()):
            out.append("routing is not a number")
        if not isinstance(self.client_info, str) or not self.client_info.strip():
            out.append("client_info is empty")
        if not isinstance(self.device, str):
            out.append("device is not text")
        return out

    @property
    def complete(self):
        return not self.problems()


def _store_name_ok(name):
    if not isinstance(name, str) or not name.startswith(STORE_PREFIX):
        return False
    rest = name[len(STORE_PREFIX):]
    return bool(rest) and name != LEGACY_STORE_FILE and "\\" not in rest and \
        all(part not in ("", ".", "..") for part in rest.split("/"))


def clean_store(store):
    """The store as it may be seeded/persisted: CoreADI's files only, the
    legacy whole-machine adi.pb dropped (it shadows the per-user store
    and makes the library report unprovisioned)."""
    return {str(k): bytes(v) for k, v in dict(store or {}).items()
            if _store_name_ok(k) and isinstance(v, (bytes, bytearray))}


def _dir(home):
    """The account's folder. `home` is accounts.py's relative home (""
    for the first Apple ID, "accounts/<hash>" for the rest); anything
    reaching outside siboot's home is refused, so one account's identity
    can never land in another's, or elsewhere."""
    home = home or ""
    parts = home.replace("\\", "/").split("/")
    if os.path.isabs(home) or any(p in ("..",) for p in parts):
        raise ValueError("not an account home: %r" % home)
    return state.path(home) if home else state.home()


def path(home=""):
    return os.path.join(_dir(home), FILE)


def _marker_path(home):
    return os.path.join(_dir(home), MARKER)


def save(home, identity):
    """Stores the whole set atomically in the account's home. Refuses an
    incomplete identity and writes nothing for it. Clears any
    re-provision marker: the identity is whole again."""
    problems = identity.problems()
    if problems:
        raise IncompleteIdentity("not storing an unfinished identity: " + "; ".join(problems))
    d = {"version": VERSION,
         "keychain_identifier": bytes(identity.keychain_id),
         "host_uuid": bytes(identity.host_uuid),
         "store": clean_store(identity.store),
         "serial_number": identity.serial,
         "routing_info": identity.routing,
         "client_info": identity.client_info, "device": identity.device}
    state.write_private(path(home), plistlib.dumps(d, fmt=plistlib.FMT_XML))
    _remove(_marker_path(home))


def _read(target):
    """The identity in the file, or None when it is not a whole one."""
    with open(target, "rb") as f:
        d = plistlib.load(f)
    if not isinstance(d, dict) or d.get("version") != VERSION:
        return None
    identity = Identity(d.get("keychain_identifier"), d.get("host_uuid"),
                        d.get("store"), d.get("serial_number"),
                        d.get("routing_info"), d.get("client_info"),
                        d.get("device") or "")
    if not identity.complete:
        return None
    return Identity(bytes(identity.keychain_id), bytes(identity.host_uuid),
                    clean_store(identity.store), identity.serial,
                    identity.routing, identity.client_info, identity.device)


def load(home=""):
    """The account's identity, or None when it has none. A file that is
    there but not a whole identity is quarantined and the one
    re-provision marker left (see the module docstring), so the caller
    provisions afresh instead of tripping over the same file forever."""
    target = path(home)
    try:
        identity = _read(target)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError, plistlib.InvalidFileException):
        identity = None
        try:
            os.path.getsize(target)
        except OSError:
            raise       # not corruption: the file cannot even be looked at
    if identity is not None:
        return identity
    _quarantine(home, target)
    _mark(home)
    return None


def _quarantine(home, target):
    """Moves a corrupt identity aside, kept under a fresh name each time
    (macadi-identity.plist.corrupt, then .corrupt-2, ...)."""
    aside, n = target + ".corrupt", 1
    while os.path.exists(aside):
        n += 1
        aside = "%s.corrupt-%d" % (target, n)
    try:
        os.replace(target, aside)
    except OSError:
        pass


def _marker(home):
    try:
        with open(_marker_path(home), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _mark(home):
    """Leaves the re-provision marker pending, unless one is already
    there: a marker already claimed stays claimed, so corrupting the
    file again does not mint another chance."""
    if _marker(home).get("state") in ("pending", "claimed"):
        return
    state.write_private(_marker_path(home),
                        json.dumps({"state": "pending", "at": int(time.time())}))


def claim_reprovision(home=""):
    """True exactly once after a corrupt identity was quarantined: the
    caller may re-provision. The marker stays, claimed, until a
    successful `save` or a `reset`, so a second corruption -- or a
    failed re-provision -- does not grant another round."""
    if _marker(home).get("state") != "pending":
        return False
    state.write_private(_marker_path(home),
                        json.dumps({"state": "claimed", "at": int(time.time())}))
    return True


def _remove(target):
    try:
        os.remove(target)
    except OSError:
        pass


def reset(home=""):
    """Forgets the account's identity, its quarantined copies and its
    marker, so the next sign-in provisions afresh. The downloaded
    program cache is deliberately kept (`fetch`): resetting an identity
    is not a reason to download Apple's program again."""
    target = path(home)
    _remove(target)
    _remove(_marker_path(home))
    try:
        names = os.listdir(_dir(home))
    except OSError:
        return
    for name in names:
        if name.startswith(FILE + ".corrupt"):
            _remove(os.path.join(_dir(home), name))

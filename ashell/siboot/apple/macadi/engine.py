"""Local anisette engine: run Apple's CoreADI library in the VM.

The library has one worker export, ``_vdfut768ig(function_code, params)``.
``params`` is a 0x20-byte native header pointing at a message buffer; the
message itself is a fixed big-endian layout per operation, output cells are
guest memory, and the operation's own status comes back as a big-endian
i32 in the first four buffer bytes. Provisioning state is not a blob the
caller passes in: the library reads and writes its own files under
``/Users/Shared/adi`` in the VM's virtual filesystem, so a session is
seeded with the identity's store files and exports them again afterwards
(identity.py). The legacy whole-machine ``adi.pb`` in that folder shadows
the per-user store and is always dropped.

One session is one VM: provisioning start and end share it (the session
id lives in library memory), headers and sync each get a fresh one. The
boundary stays thin -- fetch owns the download, identity owns the disk,
vm owns execution, anisette.py owns talking to Apple and every retry
count. Nothing identity-shaped is logged or put in an error message;
errors name the step and Apple's/ADI's numeric code only.
"""

import base64
import binascii
import os
import struct
import threading

from . import fetch, identity, macho, vm

DISPATCHER = "_vdfut768ig"
DS_ID = -2                      # GrandSlam production environment

_INITIALIZE = 0x12DB31C5
_IS_PROVISIONED = 0xB0EDA7AF
_PROVISIONING_START = 0x716BD86C
_PROVISIONING_END = 0x0B2B3196
_SET_ROUTING = 0x632B8D6E
_GET_ROUTING = 0x85FE63B0
_SYNCHRONIZE = 0xA54951EC
_REQUEST_OTP = 0xCFE0B46A
_STORAGE_DISPOSE = 0x3E58E7F9

_NOT_PROVISIONED = -45061
_MAX_OUTPUT = 1024 * 1024       # MID/OTP/cpim/srm are hundreds of bytes
_ENV = {"HOME": "/Users/aditest", "USER": "aditest", "TMPDIR": "/tmp/"}
# The machine the library is told it runs on, matching the current-Mac
# client info sign-in claims (anisette.CURRENT_MAC_CLIENT_INFO). Other
# emulations answer these; an ENOENT here can read as a machine that
# does not match the spim Apple issued for that client info.
_SYSCTL = {"hw.model": "MacBookPro18,3", "hw.machine": "x86_64",
           "kern.osrelease": "25.6.0", "kern.ostype": "Darwin"}


class EngineError(RuntimeError):
    """Local generation failed; the caller may offer the server. `code`
    is the ADI status when there is one (-45061: not provisioned)."""

    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


_program_cache = {}     # (path, size, mtime) -> parsed image
_program_lock = threading.Lock()
_session_cache = {}     # (home, keychain_id, host_uuid) -> _Session
_session_lock = threading.Lock()


def _program(progress=None, cancel=None):
    if progress:
        progress("Downloading Apple's program")
    try:
        path = fetch.ensure(cancel=cancel)
    except fetch.Cancelled as e:
        # One cancelled shape for the caller, download or VM alike.
        raise EngineError("cancelled while downloading Apple's program",
                          code="cancelled") from e
    st = os.stat(path)
    key = (path, st.st_size, st.st_mtime_ns)
    with _program_lock:
        image = _program_cache.get(key)
    if image is not None:
        return image
    with open(path, "rb") as f:
        data = f.read()
    try:
        image = macho.parse(data)
    except Exception as e:
        raise EngineError("Apple's program could not be read (%s)"
                          % type(e).__name__) from e
    with _program_lock:
        _program_cache.clear()      # one program; a re-download replaces it
        _program_cache[key] = image
    return image


def _reuse_session(home, ident, cancel):
    """The session provision/generate last left for this identity, when
    its store is exactly the identity's: Initialize (about 900k
    instructions) then runs once per sign-in, not once per headers.
    The VM's cancel flag is re-pointed at this call's."""
    key = (home, bytes(ident.keychain_id), bytes(ident.host_uuid))
    with _session_lock:
        session = _session_cache.get(key)
    if session is None or session.store() != identity.clean_store(ident.store):
        return None
    session.machine.cancel = cancel
    return session


def _keep_session(home, ident, session):
    key = (home, bytes(ident.keychain_id), bytes(ident.host_uuid))
    with _session_lock:
        _session_cache.clear()      # one identity at a time
        _session_cache[key] = session


def _raw(value, what):
    """A provisioning blob as raw bytes: Apple sends base64 text in the
    plist, the library wants the bytes themselves."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str) and value:
        try:
            return base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            pass
    raise EngineError("Apple sent no usable %s" % what)


def _routing(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0


class _Session:
    """One VM running CoreADI, seeded with a store and host UUID."""

    def __init__(self, image, store, host_uuid, cancel=None):
        self.machine = vm.VM(image, heap_size=16 * 1024 * 1024,
                             cancel=cancel, env=_ENV,
                             sysctl_answers=_SYSCTL,
                             host_uuid=host_uuid,
                             files=identity.clean_store(store))
        self.instructions = 0
        self.seconds = 0.0
        self._dispatch(_INITIALIZE, b"", "initialize")

    def store(self):
        return identity.clean_store(self.machine.files)

    def _alloc(self, data):
        at = self.machine.alloc(max(len(data), 1))
        if not at:
            raise EngineError("Apple's program ran out of room")
        if data:
            self.machine.write(at, data)
        return at

    def _cell(self):
        return self._alloc(b"\0" * 8)

    def _dispatch(self, code, message, step):
        """One dispatcher call; returns the operation status `ret`."""
        buffer = bytearray(max(0x800, 8 + len(message)))
        buffer[3] = 1           # encryption type: clear (BE u32)
        buffer[7] = 1
        buffer[8:8 + len(message)] = message
        buffer_at = self._alloc(bytes(buffer))
        params = struct.pack("<QIII", buffer_at, 8 + len(message), 4, 0)
        params_at = self._alloc(params + b"\0" * (0x20 - len(params)))
        try:
            result = self.machine.call_symbol(DISPATCHER, (code, params_at))
        except vm.Cancelled as e:
            raise EngineError("cancelled at %s" % step, code="cancelled") from e
        except vm.VMError as e:
            raise EngineError("Apple's program stopped at %s (%s)"
                              % (step, e)) from e
        self.instructions += result.instructions
        self.seconds += result.seconds
        rc = result.return_value & 0xFFFFFFFF
        if rc >= 0x80000000:
            rc -= 0x100000000
        ret = struct.unpack(">i", self.machine.read(buffer_at, 4))[0]
        self.machine.write(buffer_at + 4, b"\0" * 4)
        if rc < 0 or ret < 0:
            code_out = ret if ret < 0 else rc
            raise EngineError("Apple's program refused %s (%d)"
                              % (step, code_out), code=code_out)
        return ret

    def _output(self, ptr_cell, len_cell, step):
        ptr = struct.unpack("<Q", self.machine.read(ptr_cell, 8))[0]
        size = struct.unpack("<I", self.machine.read(len_cell, 4))[0]
        if not ptr or not 0 < size <= _MAX_OUTPUT:
            raise EngineError("Apple's program returned no %s" % step)
        try:
            return ptr, self.machine.read(ptr, size)
        except vm.VMError as e:
            raise EngineError("Apple's program returned a bad %s (%s)"
                              % (step, e)) from e

    def is_provisioned(self):
        try:
            return self._dispatch(_IS_PROVISIONED,
                                  struct.pack(">q", DS_ID),
                                  "provisioning check") == 0
        except EngineError as e:
            if e.code == _NOT_PROVISIONED:
                return False
            raise

    def provisioning_start(self, spim):
        spim_at = self._alloc(spim)
        cpim_ptr, cpim_len, session = self._cell(), self._cell(), self._cell()
        message = struct.pack(">qQIQQQ", DS_ID, spim_at,
                              len(spim), cpim_ptr, cpim_len, session)
        try:
            self._dispatch(_PROVISIONING_START, message, "provisioning start")
        except EngineError as e:
            # Length and the version word only -- never the spim itself.
            version = struct.unpack(">I", spim[:4])[0] if len(spim) >= 4 else -1
            raise EngineError("%s (spim %d bytes, version %d, %d instructions)"
                              % (e, len(spim), version, self.instructions),
                              code=e.code) from e
        _, cpim = self._output(cpim_ptr, cpim_len, "cpim")
        session_id = struct.unpack("<I", self.machine.read(session, 4))[0]
        return cpim, session_id

    def provisioning_end(self, session_id, ptm, tk):
        ptm_at, tk_at = self._alloc(ptm), self._alloc(tk)
        message = struct.pack(">IQIQI", session_id, ptm_at, len(ptm),
                              tk_at, len(tk))
        self._dispatch(_PROVISIONING_END, message, "provisioning finish")

    def set_routing(self, routing):
        if routing:
            self._dispatch(_SET_ROUTING, struct.pack(">qQ", DS_ID, routing),
                           "routing save")

    def get_routing(self):
        cell = self._cell()
        self._dispatch(_GET_ROUTING, struct.pack(">qQ", DS_ID, cell),
                       "routing read")
        return struct.unpack("<Q", self.machine.read(cell, 8))[0]

    def request_otp(self):
        mid_ptr, mid_len = self._cell(), self._cell()
        otp_ptr, otp_len = self._cell(), self._cell()
        message = struct.pack(">qQQQQ", DS_ID, mid_ptr, mid_len,
                              otp_ptr, otp_len)
        self._dispatch(_REQUEST_OTP, message, "sign-in data")
        mid_at, mid = self._output(mid_ptr, mid_len, "machine data")
        _, otp = self._output(otp_ptr, otp_len, "one-time data")
        # mid and otp are one allocation; disposing both would double-free.
        try:
            self._dispatch(_STORAGE_DISPOSE, struct.pack(">Q", mid_at),
                           "sign-in data cleanup")
        except EngineError:
            pass                # the VM is discarded either way
        return mid, otp

    def synchronize(self, sim):
        sim_at = self._alloc(sim)
        mid_ptr, mid_len = self._cell(), self._cell()
        srm_ptr, srm_len = self._cell(), self._cell()
        message = struct.pack(">qQIQQQQ", DS_ID, sim_at,
                              len(sim), mid_ptr, mid_len, srm_ptr, srm_len)
        self._dispatch(_SYNCHRONIZE, message, "resync")
        _, mid = self._output(mid_ptr, mid_len, "machine data")
        _, srm = self._output(srm_ptr, srm_len, "resync data")
        return mid, srm


def provision(home, keychain_id, serial, client_info, apple, progress=None,
              cancel=None, device=""):
    """One full provisioning round. `apple({})` returns spim;
    `apple({"cpim": base64})` returns (ptm, tk, routing) -- the caller
    owns talking to Apple, so retries/serial counting stay in
    anisette.py. Nothing is saved here: an unfinished round leaves no
    identity behind."""
    image = _program(progress, cancel)
    if progress:
        progress("Provisioning on this iPhone")
    host_uuid = os.urandom(16)
    # A provisioning session is Initialize -> start -> end with no other
    # dispatcher call in between (the shape the public Mac emulations
    # use); the store is empty here, so there is no identity to check
    # for first, and an IsProvisioned call would only seed store files
    # before the spim is even asked for.
    session = _Session(image, {}, host_uuid, cancel)
    spim = _raw(apple({}), "spim")
    cpim, session_id = session.provisioning_start(spim)
    answer = apple({"cpim": base64.b64encode(cpim).decode()})
    if isinstance(answer, dict):
        ptm = answer.get("ptm")
        tk = answer.get("tk")
        routing = _routing(answer.get("routing")
                           or answer.get("X-Apple-I-MD-RINFO"))
    else:
        ptm, tk = answer[0], answer[1]
        routing = _routing(answer[2]) if len(answer) > 2 else 0
    session.provisioning_end(session_id, _raw(ptm, "ptm"), _raw(tk, "tk"))
    session.set_routing(routing)
    store = session.store()
    if not store:
        raise EngineError("provisioning returned no identity")
    ident = identity.Identity(keychain_id=keychain_id, host_uuid=host_uuid,
                              store=store, serial=serial,
                              routing=str(routing) if routing else "",
                              client_info=client_info, device=device)
    _keep_session(home, ident, session)   # first headers reuse it
    return ident


def generate(home, ident, sim=None, progress=None, cancel=None):
    """(machine_id, otp, routing, updated_identity) for one sign-in,
    base64 as the headers carry them. With `sim` (Apple's resync data
    from an hsc 434) the library applies it first, in the same session,
    and fresh headers are made from the resynced state -- the shape a
    v3 server answers with. Headers and sync can both change the store,
    so the updated identity comes back for the caller to save: only the
    caller knows whether this identity is held pending a successful
    sign-in, and saving here would overwrite the kept identity early."""
    session = _reuse_session(home, ident, cancel)
    if session is None:
        image = _program(progress, cancel)
        session = _Session(image, ident.store, ident.host_uuid, cancel)
    if progress:
        progress("Generating sign-in data")
    if not session.is_provisioned():
        raise EngineError("local identity is not provisioned",
                          code=_NOT_PROVISIONED)
    if sim is not None:
        # The srm the library answers with has no documented place in the
        # GrandSlam retry; applying the sim and minting fresh headers is
        # what the server path does, and is what gets retried.
        session.synchronize(_raw(sim, "resync data"))
    mid, otp = session.request_otp()
    routing = session.get_routing() or _routing(ident.routing)
    store = session.store() or ident.store
    updated = identity.Identity(
        ident.keychain_id, ident.host_uuid, store, ident.serial,
        str(routing) if routing else ident.routing, ident.client_info,
        ident.device)
    _keep_session(home, updated, session)
    return (base64.b64encode(mid).decode(), base64.b64encode(otp).decode(),
            str(routing) if routing else "17106176", updated)

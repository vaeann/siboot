"""A small x86-64 interpreter for running a macOS library's code on-device.

This runs Apple's real CoreADI library (fetched and verified by
fetch.py) through initialize, provisioning and sign-in data
generation. The instruction set covers the integer core plus
SSE/SSE2/SSE3/SSSE3/SSE4.1 packed and scalar forms a compiler
emits for hashing and copying; anything outside it (AES-NI,
AVX, x87, TLS segment access) stops the run with the exact
stuck point instead of a fake answer. CPUID deliberately claims
only SSE/SSE2, so dispatch cannot steer onto paths that would
only block -- the library reaches a few SSSE3 instructions
anyway, and those are implemented without advertising them.

What is here:
  * fake memory only: the image's segments, a capped heap and
    stack, each with read/write/execute permissions enforced.
    Guest code can never reach host memory, files, or the
    network through this VM;
  * imports and syscalls answered from a whitelist only, against
    a virtual filesystem the caller seeds and persists. An
    import or syscall not on the list stops the run;
  * hard caps: instructions, wall-clock seconds, total mapped
    memory, heap, stack; a cancel flag checked regularly; one
    run at a time (a second run, even re-entrant from a
    handler, gets Busy);
  * logging, when the caller asks for it, records only the
    stuck point (kind, pc, import/syscall name or number) --
    never register values, memory contents, or anything
    identity-shaped.

Calling convention is System V AMD64: integer args rdi rsi rdx
rcx r8 r9, return in rax, caller-saved rcx/rdx/rsi/rdi/r8-r11
clobbered by imports.
"""

import os
import struct
import threading
import time
from dataclasses import dataclass

from . import macho as macho_mod

MASK64 = (1 << 64) - 1
# Register encoding order.
RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
REG_NAMES = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
ARG_REGS = (RDI, RSI, RDX, RCX, 8, 9)

STUB_BASE = 0x7F0000000000        # import stubs live here; never real memory
STUB_STRIDE = 16
HEAP_BASE = 0x6000000000
STACK_TOP = 0x7000000000
ERRNO_ADDR = 0x5000000000

DEFAULT_MAX_INSTRUCTIONS = 20_000_000
# Per dispatcher call, not per session: Initialize alone is ~900k
# instructions and provisioning start runs deeper, and on a real
# iPhone (a-Shell, pure Python) one call legitimately passes 10 s.
# The instruction cap above is the runaway bound; this is the
# wall-clock backstop, and cancel is still checked every
# _CHECK_EVERY instructions either way.
DEFAULT_MAX_SECONDS = 60.0
DEFAULT_MAX_MEMORY = 64 * 1024 * 1024
DEFAULT_HEAP = 4 * 1024 * 1024
DEFAULT_STACK = 1024 * 1024
_CHECK_EVERY = 4096               # instructions between limit/cancel checks


class VMError(RuntimeError):
    """Base for every way a run stops other than returning."""


class Busy(VMError):
    """Another run holds the single-instance lock."""


class Cancelled(VMError):
    pass


class LimitExceeded(VMError):
    pass


class MemoryFault(VMError):
    def __init__(self, addr, what, pc=None):
        super().__init__("%s at %#x%s" % (what, addr,
                                          "" if pc is None else " (pc %#x)" % pc))
        self.addr, self.pc = addr, pc


class Blocked(VMError):
    """The guest wanted something not whitelisted: an import, a syscall,
    or an instruction outside the subset. `kind`/`detail` are the stuck
    point; they carry no guest data."""

    def __init__(self, kind, detail, pc=None):
        super().__init__("%s: %s%s" % (kind, detail,
                                       "" if pc is None else " (pc %#x)" % pc))
        self.kind, self.detail, self.pc = kind, detail, pc


class GuestExit(VMError):
    def __init__(self, code):
        super().__init__("guest exit(%d)" % code)
        self.code = code


@dataclass
class Result:
    return_value: int
    instructions: int
    seconds: float


class _Region:
    __slots__ = ("base", "data", "prot", "name", "end")

    def __init__(self, base, size, prot, name):
        self.base, self.prot, self.name = base, prot, name
        self.data = bytearray(size)
        self.end = base + size

    def holds(self, addr, size):
        return self.base <= addr and addr + size <= self.end


_PARITY = tuple(bin(i).count("1") % 2 == 0 for i in range(256))
_MASKS = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF, 8: MASK64}


_RUN_LOCK = threading.Lock()


class VM:
    """One loaded image. Load once, call functions; each call is a run
    under the single-instance lock and the caps."""

    def __init__(self, image=None, *, max_instructions=DEFAULT_MAX_INSTRUCTIONS,
                 max_seconds=DEFAULT_MAX_SECONDS, max_memory=DEFAULT_MAX_MEMORY,
                 heap_size=DEFAULT_HEAP, stack_size=DEFAULT_STACK,
                 cancel=None, log=None, sysctl_answers=None, env=None,
                 rng=None, host_uuid=None, files=None):
        """`cancel`: a threading.Event or a callable returning True.
        `log`: callable taking a dict with only kind/pc/detail.
        `sysctl_answers`/`env`: explicit fake answers, empty by default --
        the VM invents no identity of its own.
        `rng(n)->bytes`: entropy for arc4random_buf; os.urandom default."""
        self.max_instructions = max_instructions
        self.max_seconds = max_seconds
        self.max_memory = max_memory
        self.cancel = cancel
        self.log = log
        self.sysctl_answers = dict(sysctl_answers or {})
        self.env = dict(env or {})
        self.rng = rng or os.urandom
        self.host_uuid = bytes(host_uuid) if host_uuid else b"\0" * 16
        # Virtual store: path -> bytearray, the only files the guest can
        # reach. The caller seeds/persists it; nothing touches the host.
        self.files = {k: bytearray(v) for k, v in (files or {}).items()}
        self.dirs = {"/", "/Users", "/Users/Shared", "/Users/Shared/adi"}
        for path in self.files:
            parts = path.split("/")[:-1]
            for i in range(1, len(parts) + 1):
                self.dirs.add("/".join(parts[:i]) or "/")
        self.objects = {}         # fake CF/ObjC object -> (kind, value)
        self.data_values = {}     # data-import marker -> symbol name
        self._process_info = 0
        self._fds = {}            # fd -> [path, offset]
        self._umask = 0o022
        self._next_fd = 3
        self.regions = []
        self.regs = [0] * 16
        self.xmm = [0] * 16
        self.rip = 0
        self.cf = self.zf = self.sf = self.of = self.pf = self.af = False
        self.df = False
        self.instructions = 0
        self._deadline = None
        self._started = None
        self._return_to = None
        self._stubs = {}          # stub addr -> import name
        self._stub_by_name = {}
        self._data_cells = {}     # data import name -> heap cell
        self._handlers = dict(_IMPORTS)
        self._region_cache = None
        self._heap_at = HEAP_BASE
        self._heap_end = HEAP_BASE + heap_size
        self._allocs = {}         # addr -> size, for realloc/free checks
        self._add_region(HEAP_BASE, heap_size, 3, "heap")
        self._add_region(STACK_TOP - stack_size, stack_size, 3, "stack")
        self._add_region(ERRNO_ADDR, 4096, 3, "errno")
        self.stack_top = STACK_TOP
        self.image = None
        self.slide = 0
        if image is not None:
            self.load(image)

    # -- loading ---------------------------------------------------------
    def _add_region(self, base, size, prot, name):
        total = sum(len(r.data) for r in self.regions) + size
        if total > self.max_memory:
            raise LimitExceeded("mapped memory would pass the %d-byte cap"
                                % self.max_memory)
        region = _Region(base, size, prot, name)
        self.regions.append(region)
        return region

    def load(self, image):
        """Map a parsed MachO (macho.parse output) or raw bytes.

        Segments map at their vmaddr with their initprot; zerofill is the
        zeroed tail. Dyld fixups are applied: rebases slide by the load
        slide, binds land on whitelist stubs (or a writable cell for a
        data import) plus their addend -- Apple's ADI library stores its
        import table obfuscated that way and subtracts the addend back
        out in code. Chained fixups are not read; an image needing them
        faults or blocks, reported, not hidden."""
        if self.image is not None:
            raise VMError("an image is already loaded; make a new VM")
        if isinstance(image, (bytes, bytearray, memoryview)):
            image = macho_mod.parse(image)
        self.image = image
        # A dylib is linked at 0; slide it up so null stays unmapped.
        self.slide = 0x100000000 if image.slide_base == 0 else 0
        for seg in image.segments:
            if seg.name == "__PAGEZERO" or seg.vmsize == 0:
                continue
            region = self._add_region(seg.vmaddr + self.slide, seg.vmsize,
                                      seg.initprot, seg.name)
            if seg.filesize:
                region.data[:seg.filesize] = \
                    image.data[seg.fileoff:seg.fileoff + seg.filesize]
        for slot, name in image.indirect_slots():
            self.write(slot + self.slide,
                       struct.pack("<Q", self.address_for(name)), guest=False)
        for addr in getattr(image, "rebases", ()):
            at = addr + self.slide
            value = struct.unpack("<Q", self.read(at, 8))[0]
            self.write(at, struct.pack("<Q", (value + self.slide) & MASK64),
                       guest=False)
        for addr, name, addend in getattr(image, "binds", ()):
            target = (self.address_for(name) + addend) & MASK64
            self.write(addr + self.slide, struct.pack("<Q", target),
                       guest=False)
        return image

    # Imports that are data, not functions: the guest dereferences the
    # address itself, so it must be a writable cell, not a stub.
    _DATA_IMPORTS = frozenset((
        "__stack_chk_guard", "__CFConstantStringClassReference",
        "kCFAllocatorDefault", "kCFBooleanFalse", "kCFBooleanTrue",
        "kCFErrorDomainOSStatus", "kCFURLFileSecurityKey",
        "kCFURLIsDirectoryKey", "kCFURLIsHiddenKey",
        "kCFURLTypeIdentifierKey", "kUTTypePlainText",
        "NDR_record", "bootstrap_port",
    ))

    def address_for(self, name):
        """Where a bound import lives: a data cell for data imports
        (seeded with a distinct nonzero word, as dyld would leave the
        real constant there), a whitelist stub for functions, the image
        base for __mh_execute_header, an ObjC class cell for classes."""
        clean = name[1:] if name.startswith("_") else name
        if clean == "mh_execute_header":
            return self.slide + (self.image.slide_base if self.image else 0)
        if clean in self._DATA_IMPORTS or clean.startswith("OBJC_CLASS_$_"):
            if clean not in self._data_cells:
                cell = self.alloc(64)
                if not cell:
                    raise LimitExceeded("no heap for data import %s" % clean)
                marker = 0xAD1000 + len(self._data_cells)
                self.data_values[marker] = clean
                # kCFAllocatorDefault really is NULL; the rest are
                # distinct nonzero constants the guest may compare.
                self.write(cell, struct.pack(
                    "<Q", 0 if clean == "kCFAllocatorDefault" else marker),
                    guest=False)
                self._data_cells[clean] = cell
            return self._data_cells[clean]
        return self.stub_for(name)

    def stub_for(self, name):
        name = name[1:] if name.startswith("_") else name
        if name not in self._stub_by_name:
            addr = STUB_BASE + len(self._stubs) * STUB_STRIDE
            self._stubs[addr] = name
            self._stub_by_name[name] = addr
        return self._stub_by_name[name]

    def add_handler(self, name, fn):
        """Extend the whitelist for one import. fn(vm, args) -> int.
        The caller owns whatever identity-shaped answer it gives."""
        self._handlers[name[1:] if name.startswith("_") else name] = fn

    # -- host-side memory -------------------------------------------------
    def _region(self, addr, size, prot, pc=None):
        cached = self._region_cache
        if cached is not None and cached.base <= addr \
                and addr + size <= cached.end \
                and (not prot or (cached.prot & prot) == prot):
            return cached
        for r in self.regions:
            if r.base <= addr and addr + size <= r.end:
                if prot and not (r.prot & prot) == prot:
                    raise MemoryFault(addr, "permission denied (%s)" % r.name, pc)
                self._region_cache = r
                return r
        raise MemoryFault(addr, "unmapped memory", pc)

    def read(self, addr, size, pc=None):
        r = self._region(addr, size, 1, pc)
        return bytes(r.data[addr - r.base:addr - r.base + size])

    def write(self, addr, data, guest=True, pc=None):
        r = self._region(addr, len(data), 2 if guest else 0, pc)
        r.data[addr - r.base:addr - r.base + len(data)] = data

    def read_cstr(self, addr, cap=4096):
        out = bytearray()
        while len(out) < cap:
            byte = self.read(addr + len(out), 1)
            if byte == b"\0":
                return bytes(out)
            out += byte
        raise MemoryFault(addr, "unterminated string")

    def alloc(self, size, align=16):
        """Bump-allocate from the capped heap. Never reuses freed space,
        so a use-after-free reads stale bytes instead of host memory."""
        size = max(int(size), 1)
        at = (self._heap_at + align - 1) & ~(align - 1)
        if at + size > self._heap_end:
            return 0
        self._heap_at = at + size
        self._allocs[at] = size
        return at

    # -- running -----------------------------------------------------------
    def call(self, addr, args=()):
        """Run from `addr` with System V integer args until it returns."""
        return self._run(addr, list(args))

    def call_symbol(self, name, args=()):
        if self.image is None:
            raise VMError("no image loaded")
        sym = self.image.symbol(name)
        if sym is None:
            raise VMError("no defined symbol %r" % name)
        return self._run(sym.value + self.slide, list(args))

    def run_entry(self, args=()):
        if self.image is None or self.image.entry() is None:
            raise VMError("image has no entry point (a dylib: call_symbol)")
        return self._run(self.image.entry() + self.slide, list(args))

    def _run(self, addr, args):
        if not _RUN_LOCK.acquire(blocking=False):
            raise Busy("another macadi run is in progress")
        try:
            return self._run_locked(addr, args)
        finally:
            _RUN_LOCK.release()

    def _run_locked(self, addr, args):
        self.regs = [0] * 16
        self.xmm = [0] * 16
        self.cf = self.zf = self.sf = self.of = self.pf = self.af = False
        self.df = False
        self.instructions = 0
        self._started = time.monotonic()
        self._deadline = self._started + self.max_seconds
        # Stack: args past the sixth, then a sentinel return address. A
        # ret to the sentinel ends the run; rsp % 16 == 8 at entry, as
        # after a real call.
        rsp = self.stack_top - 16
        extra = args[6:]
        rsp -= 8 * len(extra)
        for i, value in enumerate(extra):
            self.write(rsp + 8 * i, struct.pack("<Q", value & MASK64))
        rsp -= 8
        self._return_to = STUB_BASE - 16
        self.write(rsp, struct.pack("<Q", self._return_to))
        self.regs[RSP] = rsp
        for reg, value in zip(ARG_REGS, args):
            self.regs[reg] = value & MASK64
        self.rip = addr
        self._check_limits(force=True)
        stubs, step, return_to = self._stubs, self._step, self._return_to
        until_check = _CHECK_EVERY
        try:
            while True:
                if self.rip == return_to:
                    break
                stub = stubs.get(self.rip)
                if stub is not None:
                    self._import(stub)
                    continue
                step()
                self.instructions += 1
                until_check -= 1
                if not until_check:
                    until_check = _CHECK_EVERY
                    self._check_limits()
        except (Blocked, MemoryFault) as e:
            self._log(getattr(e, "kind", "fault"),
                      getattr(e, "detail", str(e)), getattr(e, "pc", self.rip))
            raise
        return Result(self.regs[RAX], self.instructions,
                      time.monotonic() - self._started)

    def _check_limits(self, force=False):
        if self.instructions > self.max_instructions:
            raise LimitExceeded("instruction cap %d" % self.max_instructions)
        if time.monotonic() > self._deadline:
            raise LimitExceeded("time cap %.3gs" % self.max_seconds)
        cancel = self.cancel
        if cancel is not None:
            hit = cancel.is_set() if hasattr(cancel, "is_set") else cancel()
            if hit:
                raise Cancelled("cancelled by the caller")

    def _count(self, n):
        """Charge bulk work (string ops, big memsets) to the same caps."""
        self.instructions += n
        if self.instructions > self.max_instructions:
            raise LimitExceeded("instruction cap %d" % self.max_instructions)
        self._check_limits()

    def _log(self, kind, detail, pc):
        if self.log is not None:
            # Stuck point only: no registers, no memory, no arguments.
            self.log({"kind": kind, "detail": str(detail)[:120], "pc": pc})

    # -- imports and syscalls ---------------------------------------------
    def _args(self, n=6):
        return [self.regs[r] for r in ARG_REGS[:n]]

    def _import(self, name):
        handler = self._handlers.get(name)
        if handler is None:
            raise Blocked("import", name, self.rip)
        result = handler(self, self._args())
        self.regs[RAX] = (result or 0) & MASK64
        for reg in (RCX, RDX, RSI, RDI, 8, 9, 10, 11):
            if reg != RAX:
                self.regs[reg] = 0
        self.rip = self._pop()

    def _syscall(self):
        number = self.regs[RAX]
        handler = _SYSCALLS.get(number)
        if handler is None:
            raise Blocked("syscall", hex(number), self.rip)
        result = handler(self, [self.regs[r] for r in (RDI, RSI, RDX, 10, 8, 9)])
        if result is None or result >= 0:
            self.cf = False
            self.regs[RAX] = (result or 0) & MASK64
        else:                     # BSD convention: carry set, errno in rax
            self.cf = True
            self.regs[RAX] = -result
        self.regs[RCX] = self.rip
        self.regs[11] = 0

    def _push(self, value):
        self.regs[RSP] = (self.regs[RSP] - 8) & MASK64
        self.write(self.regs[RSP], struct.pack("<Q", value & MASK64), pc=self.rip)

    def _pop(self):
        value = struct.unpack("<Q", self.read(self.regs[RSP], 8, pc=self.rip))[0]
        self.regs[RSP] = (self.regs[RSP] + 8) & MASK64
        return value

    def set_errno(self, value):
        self.write(ERRNO_ADDR, struct.pack("<i", value), guest=False)

    # -- instruction execution ---------------------------------------------
    def _fetch(self, size):
        region = self._region_cache
        cur = self._cur
        if region is None or not region.prot & 4 \
                or not region.base <= cur or cur + size > region.end:
            region = self._region(cur, size, 4, pc=self.rip)
        at = cur - region.base
        self._cur = cur + size
        return bytes(region.data[at:at + size])

    _IMM_FORMATS = {(1, False): "<B", (1, True): "<b",
                    (2, False): "<H", (2, True): "<h",
                    (4, False): "<I", (4, True): "<i",
                    (8, False): "<Q", (8, True): "<q"}

    def _imm(self, size, signed=False):
        # The hottest call in the VM (millions per session): unpack in
        # place, no slice copy, and the common 1-byte fetch is a plain
        # index. Bounds/permission still go through _region on a miss.
        region = self._region_cache
        cur = self._cur
        if region is None or not region.prot & 4 \
                or not region.base <= cur or cur + size > region.end:
            region = self._region(cur, size, 4, pc=self.rip)
        at = cur - region.base
        self._cur = cur + size
        data = region.data
        if size == 1:
            value = data[at]
            return value - 256 if signed and value > 127 else value
        return struct.unpack_from(self._IMM_FORMATS[size, signed],
                                  data, at)[0]

    def _reg_read(self, idx, size, rex):
        value = self.regs[idx]
        if size == 1 and not rex and 4 <= idx <= 7:
            return (self.regs[idx - 4] >> 8) & 0xFF   # ah/ch/dh/bh
        return value & _MASKS[size]

    def _reg_write(self, idx, size, value, rex):
        value &= _MASKS[size]
        if size == 8 or size == 4:
            self.regs[idx] = value              # 32-bit writes zero-extend
        elif size == 1 and not rex and 4 <= idx <= 7:
            self.regs[idx - 4] = (self.regs[idx - 4] & ~0xFF00) | (value << 8)
        else:
            self.regs[idx] = (self.regs[idx] & ~_MASKS[size]) | value

    def _modrm(self, rex):
        """Decode ModRM (+SIB/displacement). Returns (reg_field, operand)
        where operand is ('r', idx) or ('m', addr)."""
        byte = self._imm(1)
        mod, reg, rm = byte >> 6, (byte >> 3) & 7, byte & 7
        if rex & 4:
            reg += 8
        if mod == 3:
            return reg, ("r", rm + (8 if rex & 1 else 0))
        addr = 0
        if rm == 4:                             # SIB
            sib = self._imm(1)
            scale = sib >> 6
            index_field, base_field = (sib >> 3) & 7, sib & 7
            index = index_field + (8 if rex & 2 else 0)
            base = base_field + (8 if rex & 1 else 0)
            # Index field 100 means "no index" only without REX.X;
            # with REX.X it is r12, a real index register.
            if index_field != 4 or rex & 2:
                addr += self.regs[index] << scale
            # Base field 101 with mod 00 means "no base, disp32"
            # even with REX.B: that encoding is not [r13]. An r13
            # (or rbp) base needs mod 01/10 with a displacement,
            # which the mod handling below then adds.
            if base_field == 5 and mod == 0:
                addr += self._imm(4, signed=True)
            else:
                addr += self.regs[base]
        elif rm == 5 and mod == 0:              # RIP-relative (also
            # with REX.B: not [r13]); _cur is
            disp = self._imm(4, signed=True)    # past the displacement,
            addr = self._cur + disp             # but an immediate may
            self._rip_rel = (addr, self._cur)   # follow: fixed up later
            return reg, ("m", addr & MASK64)
        else:
            addr += self.regs[rm + (8 if rex & 1 else 0)]
        if mod == 1:
            addr += self._imm(1, signed=True)
        elif mod == 2:
            addr += self._imm(4, signed=True)
        return reg, ("m", addr & MASK64)

    def _fix_rip_rel(self, operand):
        # An immediate after a RIP-relative ModRM shifts the base.
        if operand[0] == "m" and getattr(self, "_rip_rel", None):
            addr, was = self._rip_rel
            if operand[1] == addr & MASK64:
                operand = ("m", (addr + (self._cur - was)) & MASK64)
            self._rip_rel = None
        return operand

    def _get(self, operand, size, rex):
        kind, value = operand
        if kind == "r":
            return self._reg_read(value, size, rex)
        if kind == "i":
            return value & _MASKS[size]
        return int.from_bytes(self.read(value, size, pc=self.rip), "little")

    def _set(self, operand, size, value, rex):
        kind, at = operand
        if kind == "r":
            self._reg_write(at, size, value, rex)
        else:
            region = self._region(at, size, 2, pc=self.rip)
            struct.pack_into(self._IMM_FORMATS[size, False], region.data,
                             at - region.base, value & _MASKS[size])

    def _flags_logic(self, result, size):
        bits = size * 8
        result &= (1 << bits) - 1
        self.cf = self.of = self.af = False
        self.zf = result == 0
        self.sf = bool(result >> (bits - 1))
        self.pf = _PARITY[result & 0xFF]
        return result

    def _flags_add(self, a, b, size, carry=0):
        bits = size * 8
        mask = (1 << bits) - 1
        full = a + b + carry
        result = full & mask
        self.cf = full > mask
        self.of = bool((a ^ result) & (b ^ result) & (1 << (bits - 1)))
        self.af = bool((a ^ b ^ result) & 0x10)
        self.zf = result == 0
        self.sf = bool(result >> (bits - 1))
        self.pf = _PARITY[result & 0xFF]
        return result

    def _flags_sub(self, a, b, size, borrow=0):
        bits = size * 8
        mask = (1 << bits) - 1
        result = (a - b - borrow) & mask
        self.cf = a < b + borrow
        self.of = bool((a ^ b) & (a ^ result) & (1 << (bits - 1)))
        self.af = bool((a ^ b ^ result) & 0x10)
        self.zf = result == 0
        self.sf = bool(result >> (bits - 1))
        self.pf = _PARITY[result & 0xFF]
        return result

    def _alu(self, op, a, b, size):
        """op: 0 add 1 or 2 adc 3 sbb 4 and 5 sub 6 xor 7 cmp.
        Operands are masked first: immediates arrive sign-extended, and
        feeding a negative b to the flag math inverts CF/OF (add rax,-1
        carries out for every nonzero rax)."""
        mask = (1 << (size * 8)) - 1
        a, b = a & mask, b & mask
        if op == 0:
            return self._flags_add(a, b, size)
        if op == 2:
            return self._flags_add(a, b, size, 1 if self.cf else 0)
        if op == 3:
            return self._flags_sub(a, b, size, 1 if self.cf else 0)
        if op == 5 or op == 7:
            return self._flags_sub(a, b, size)
        return self._flags_logic((a | b) if op == 1 else (a & b) if op == 4 else (a ^ b), size)

    def _condition(self, cc):
        return (self.of, not self.of, self.cf, not self.cf,
                self.zf, not self.zf, self.cf or self.zf,
                not (self.cf or self.zf), self.sf, not self.sf,
                self.pf, not self.pf, self.sf != self.of,
                self.sf == self.of,
                self.zf or (self.sf != self.of),
                not self.zf and (self.sf == self.of))[cc]

    def _step(self):
        start = self.rip
        self._cur = start
        self._rip_rel = None
        rex = opsize16 = rep = 0
        prefix = None
        while True:
            byte = self._imm(1)
            if byte == 0x66:
                opsize16, prefix = 1, 0x66
            elif byte in (0xF2, 0xF3):
                rep, prefix = byte, byte
            elif byte == 0xF0 or byte in (0x2E, 0x36, 0x3E, 0x26):
                pass                            # lock / branch hints
            elif byte in (0x64, 0x65):
                raise Blocked("instruction", "TLS segment access", start)
            elif byte == 0x67:
                raise Blocked("instruction", "address-size prefix", start)
            elif 0x40 <= byte <= 0x4F:
                # Bit 4 marks "a REX prefix was present": REX 0x40 has
                # no extension bits, but it still turns ah/ch/dh/bh
                # into spl/bpl/sil/dil (_reg_read/_reg_write).
                rex = 0x10 | (byte & 0xF)
            else:
                break
        opcode = byte
        size = 8 if rex & 8 else 2 if opsize16 else 4
        nxt = None                              # branch target, if any

        if opcode == 0x0F:
            nxt = self._step_0f(rex, size, prefix, start)
        elif opcode in (0x88, 0x89, 0x8A, 0x8B):        # mov r/m,reg / reg,r/m
            s = 1 if opcode in (0x88, 0x8A) else size
            reg, operand = self._modrm(rex)
            if opcode in (0x88, 0x89):
                self._set(operand, s, self._reg_read(reg, s, rex), rex)
            else:
                self._reg_write(reg, s, self._get(operand, s, rex), rex)
        elif opcode == 0x8D:                             # lea
            reg, operand = self._modrm(rex)
            if operand[0] != "m":
                raise Blocked("instruction", "lea of a register", start)
            self._reg_write(reg, size, operand[1], rex)
        elif opcode in (0xC6, 0xC7):                     # mov r/m, imm
            s = 1 if opcode == 0xC6 else size
            _reg, operand = self._modrm(rex)
            imm = self._imm(1 if s == 1 else 2 if s == 2 else 4, signed=True)
            operand = self._fix_rip_rel(operand)
            self._set(operand, s, imm, rex)
        elif 0xB0 <= opcode <= 0xB7:                     # mov reg8, imm8
            idx = (opcode & 7) + (8 if rex & 1 else 0)
            self._reg_write(idx, 1, self._imm(1), rex)
        elif 0xB8 <= opcode <= 0xBF:                     # mov reg, imm
            idx = (opcode & 7) + (8 if rex & 1 else 0)
            imm = self._imm(8 if rex & 8 else 2 if opsize16 else 4)
            self._reg_write(idx, size, imm, rex)
        elif opcode in (0x63,):                          # movsxd
            reg, operand = self._modrm(rex)
            value = self._get(operand, 4, rex)
            if value >> 31:
                value -= 1 << 32
            self._reg_write(reg, size, value, rex)
        elif opcode <= 0x3D and opcode & 0xC0 == 0 and (opcode & 7) <= 5 \
                and opcode not in (0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x27,
                                   0x2F, 0x37, 0x3F):
            op, form = opcode >> 3, opcode & 7
            s = 1 if form in (0, 2, 4) else size
            if form <= 3:
                reg, operand = self._modrm(rex)
                a = self._get(operand, s, rex)
                b = self._reg_read(reg, s, rex)
                if form <= 1:
                    result = self._alu(op, a, b, s)
                    if op != 7:
                        self._set(operand, s, result, rex)
                else:
                    result = self._alu(op, b, a, s)
                    if op != 7:
                        self._reg_write(reg, s, result, rex)
            else:
                imm = self._imm(1 if s == 1 else 2 if s == 2 else 4, signed=True)
                result = self._alu(op, self._reg_read(RAX, s, rex), imm, s)
                if op != 7:
                    self._reg_write(RAX, s, result, rex)
        elif opcode in (0x80, 0x81, 0x83):               # group 1: alu r/m, imm
            s = 1 if opcode == 0x80 else size
            op, operand = self._modrm(rex)
            imm = self._imm(1 if opcode in (0x80, 0x83) else 2 if s == 2 else 4, signed=True)
            operand = self._fix_rip_rel(operand)
            result = self._alu(op & 7, self._get(operand, s, rex), imm, s)
            if (op & 7) != 7:
                self._set(operand, s, result, rex)
        elif opcode in (0x84, 0x85, 0xA8, 0xA9):         # test
            s = 1 if opcode in (0x84, 0xA8) else size
            if opcode in (0x84, 0x85):
                reg, operand = self._modrm(rex)
                self._flags_logic(self._get(operand, s, rex)
                                  & self._reg_read(reg, s, rex), s)
            else:
                imm = self._imm(1 if s == 1 else 2 if s == 2 else 4, signed=True)
                self._flags_logic(self._reg_read(RAX, s, rex) & imm, s)
        elif opcode in (0x86, 0x87):                     # xchg
            s = 1 if opcode == 0x86 else size
            reg, operand = self._modrm(rex)
            old = self._get(operand, s, rex)
            self._set(operand, s, self._reg_read(reg, s, rex), rex)
            self._reg_write(reg, s, old, rex)
        elif 0x50 <= opcode <= 0x57:                     # push reg
            self._push(self.regs[(opcode & 7) + (8 if rex & 1 else 0)])
        elif 0x58 <= opcode <= 0x5F:                     # pop reg
            idx = (opcode & 7) + (8 if rex & 1 else 0)
            self.regs[idx] = self._pop()
        elif opcode in (0x68, 0x6A):                     # push imm
            self._push(self._imm(4 if opcode == 0x68 else 1, signed=True) & MASK64)
        elif opcode == 0x8F:                             # pop r/m
            _reg, operand = self._modrm(rex)
            self._set(operand, 8, self._pop(), rex)
        elif opcode == 0xE8:                             # call rel32
            disp = self._imm(4, signed=True)
            self._push(self._cur)
            nxt = (self._cur + disp) & MASK64
        elif opcode in (0xE9, 0xEB):                     # jmp rel
            disp = self._imm(4 if opcode == 0xE9 else 1, signed=True)
            nxt = (self._cur + disp) & MASK64
        elif 0x70 <= opcode <= 0x7F:                     # jcc rel8
            disp = self._imm(1, signed=True)
            if self._condition(opcode & 0xF):
                nxt = (self._cur + disp) & MASK64
        elif opcode in (0xC3, 0xC2):                     # ret [imm16]
            nxt = self._pop()
            if opcode == 0xC2:
                self.regs[RSP] = (self.regs[RSP] + self._imm(2)) & MASK64
        elif opcode == 0xC9:                             # leave
            self.regs[RSP] = self.regs[RBP]
            self.regs[RBP] = self._pop()
        elif 0x90 <= opcode <= 0x97:                     # nop / xchg rax,reg
            idx = (opcode & 7) + (8 if rex & 1 else 0)
            if idx:
                self.regs[RAX], self.regs[idx] = self.regs[idx], self.regs[RAX]
        elif opcode in (0x98, 0x99):                     # cwde/cdqe, cdq/cqo
            if opcode == 0x98:      # cbw / cwde / cdqe
                src = {2: 1, 4: 2, 8: 4}[size]
                value = self._signed(self._reg_read(RAX, src, rex), src)
                self._reg_write(RAX, size, value, rex)
            elif size == 2:         # cwd: DX from AX sign, rest kept
                self._reg_write(RDX, 2,
                                0xFFFF if self.regs[RAX] >> 15 & 1 else 0, rex)
            elif size == 4:         # cdq
                self._reg_write(RDX, 4,
                                0xFFFFFFFF if self.regs[RAX] >> 31 & 1 else 0, rex)
            else:                   # cqo
                self.regs[RDX] = MASK64 if self.regs[RAX] >> 63 else 0
        elif opcode in (0xF6, 0xF7):                     # group 3
            s = 1 if opcode == 0xF6 else size
            self._group3(rex, s, start)
        elif opcode == 0xFF:                             # group 5
            nxt = self._group5(rex, size, start)
        elif opcode == 0xFE:                             # inc/dec r/m8
            op, operand = self._modrm(rex)
            if (op & 7) > 1:
                raise Blocked("instruction", "fe /%d" % (op & 7), start)
            value = self._get(operand, 1, rex)
            carry = self.cf
            result = self._alu(0 if (op & 7) == 0 else 5, value, 1, 1)
            self.cf = carry
            self._set(operand, 1, result, rex)
        elif opcode in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):   # shifts
            s = 1 if opcode in (0xC0, 0xD0, 0xD2) else size
            op, operand = self._modrm(rex)
            if opcode in (0xC0, 0xC1):
                count = self._imm(1)
                operand = self._fix_rip_rel(operand)
            elif opcode in (0xD2, 0xD3):
                count = self.regs[RCX] & 0xFF
            else:
                count = 1
            # The count mask is 6 bits only for a 64-bit operand;
            # 8/16/32-bit operands mask to 5 bits, so a count of 32
            # on eax/ax/al is a no-op (flags untouched), not a
            # 32-place shift. 8/16-bit counts can still exceed the
            # operand width (up to 31).
            self._shift(op & 7, operand, s,
                        count & (63 if s == 8 else 31), rex)
        elif opcode in (0x69, 0x6B):                     # imul reg, r/m, imm
            reg, operand = self._modrm(rex)
            imm = self._imm((2 if size == 2 else 4) if opcode == 0x69 else 1, signed=True)
            operand = self._fix_rip_rel(operand)
            a = self._signed(self._get(operand, size, rex), size)
            self._imul_flags(a * imm, size)
            self._reg_write(reg, size, a * imm, rex)
        elif opcode in (0xA4, 0xA5, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
                        0xA6, 0xA7):                     # string ops + cmps
            self._string_op(opcode, size, rep)
        elif opcode in (0xA0, 0xA1, 0xA2, 0xA3):         # mov moffs
            s = 1 if opcode in (0xA0, 0xA2) else size
            addr = self._imm(8)
            if opcode in (0xA0, 0xA1):
                self._reg_write(RAX, s,
                                int.from_bytes(self.read(addr, s, pc=start),
                                               "little"), rex)
            else:
                self.write(addr,
                           (self._reg_read(RAX, s, rex)).to_bytes(s, "little"),
                           pc=start)
        elif opcode in (0xE0, 0xE1, 0xE2, 0xE3):         # loopcc / jrcxz
            disp = self._imm(1, signed=True)
            if opcode != 0xE3:
                self.regs[RCX] = (self.regs[RCX] - 1) & MASK64
            take = self.regs[RCX] == 0 if opcode == 0xE3 else \
                self.regs[RCX] != 0 and (opcode == 0xE2
                                         or self.zf == (opcode == 0xE1))
            if take:
                nxt = (self._cur + disp) & MASK64
        elif opcode == 0x9C:                             # pushf
            flags = (self.cf | 2 | self.pf << 2 | self.af << 4
                     | self.zf << 6 | self.sf << 7 | self.df << 10
                     | self.of << 11)
            self._push(flags)
        elif opcode == 0x9D:                             # popf
            flags = self._pop()
            self.cf, self.pf, self.af = flags & 1, flags >> 2 & 1, flags >> 4 & 1
            self.zf, self.sf = flags >> 6 & 1, flags >> 7 & 1
            self.df, self.of = flags >> 10 & 1, flags >> 11 & 1
            self.cf, self.pf, self.af = bool(self.cf), bool(self.pf), bool(self.af)
            self.zf, self.sf = bool(self.zf), bool(self.sf)
            self.df, self.of = bool(self.df), bool(self.of)
        elif opcode == 0x9E:                             # sahf
            ah = self.regs[RAX] >> 8 & 0xFF
            self.sf, self.zf, self.af = bool(ah & 0x80), bool(ah & 0x40), bool(ah & 0x10)
            self.pf, self.cf = bool(ah & 4), bool(ah & 1)
        elif opcode == 0x9F:                             # lahf
            ah = (self.sf << 7 | self.zf << 6 | self.af << 4 | self.pf << 2
                  | 2 | self.cf)
            self.regs[RAX] = (self.regs[RAX] & ~0xFF00) | ah << 8
        elif opcode in (0xF5, 0xF8, 0xF9):               # cmc / clc / stc
            self.cf = not self.cf if opcode == 0xF5 else opcode == 0xF9
        elif opcode == 0xC8:                             # enter imm16, imm8
            frame, level = self._imm(2), self._imm(1) & 31
            self._push(self.regs[RBP])
            temp = self.regs[RSP]
            for i in range(1, level):
                self.regs[RBP] = (self.regs[RBP] - 8) & MASK64
                self._push(int.from_bytes(
                    self.read(self.regs[RBP], 8, pc=start), "little"))
            if level:
                self._push(temp)
            self.regs[RBP] = temp
            self.regs[RSP] = (self.regs[RSP] - frame) & MASK64
        elif opcode == 0xD7:                             # xlat
            addr = (self.regs[RBX] + (self.regs[RAX] & 0xFF)) & MASK64
            self._reg_write(RAX, 1, self.read(addr, 1, pc=start)[0], rex)
        elif opcode in (0xFC, 0xFD):                     # cld / std
            self.df = opcode == 0xFD
        elif opcode == 0xCC:
            raise Blocked("instruction", "int3", start)
        elif opcode == 0xF4:
            raise Blocked("instruction", "hlt", start)
        else:
            raise Blocked("instruction", "opcode %#04x" % opcode, start)
        self.rip = self._cur if nxt is None else nxt

    @staticmethod
    def _signed(value, size):
        bits = size * 8
        return value - (1 << bits) if value >> (bits - 1) else value

    def _imul_flags(self, product, size):
        bits = size * 8
        truncated = self._signed(product & ((1 << bits) - 1), size)
        overflow = product != truncated
        self._flags_logic(product, size)
        self.cf = self.of = overflow

    def _shift(self, op, operand, size, count, rex):
        """Group 2 with `count` already masked by the caller (63 for
        a 64-bit operand, 31 otherwise). A masked count of 0 changes
        no flags; a register destination is still written back at
        operand width, so a 32-bit shift by 0 zero-extends into the
        full register. OF is architecturally defined only for a
        masked count of 1 (and CF for shl/shr is undefined at or
        past the operand width); the values left here for the
        undefined cases are the deterministic last-bit-out / 0."""
        bits = size * 8
        mask = (1 << bits) - 1
        if count == 0:
            if operand[0] == "r":
                self._reg_write(operand[1], size,
                                self._reg_read(operand[1], size, rex), rex)
            return
        value = self._get(operand, size, rex)
        if op in (0, 1):                          # rol / ror
            # The rotation itself is modulo the operand width, but
            # CF still updates when the masked count is a nonzero
            # multiple of the width (e.g. rol al,16 leaves al alone
            # and sets CF to its low bit). SF/ZF/AF/PF are untouched.
            turn = count % bits
            if op == 0:
                result = ((value << turn) | (value >> (bits - turn))) & mask \
                    if turn else value
                self.cf = bool(result & 1)
                if count == 1:
                    self.of = self.cf != bool(result >> (bits - 1))
            else:
                result = ((value >> turn) | (value << (bits - turn))) & mask \
                    if turn else value
                self.cf = bool(result >> (bits - 1))
                if count == 1:
                    self.of = bool(result >> (bits - 1)) != \
                        bool((result >> (bits - 2)) & 1)
            self._set(operand, size, result, rex)
            return
        if op in (4, 6):                          # shl (sal is /6)
            carry = bool((value >> (bits - count)) & 1) \
                if count <= bits else False
            result = (value << count) & mask
        elif op == 5:                             # shr
            carry = bool((value >> (count - 1)) & 1) \
                if count <= bits else False
            result = value >> count if count < bits else 0
        elif op == 7:                             # sar
            signed = self._signed(value, size)
            carry = bool((signed >> (count - 1)) & 1)
            result = (signed >> count) & mask
        elif op in (2, 3):                        # rcl / rcr through carry
            # Rotate the (bits+1)-wide ring value:carry. The masked
            # count is taken modulo bits+1 for the value, but CF is
            # the ring bit that lands in the carry position either
            # way. SF/ZF/PF follow the result here (architecturally
            # undefined for rcl/rcr; deterministic beats stale).
            ring = bits + 1
            turn = count % ring
            wide = value | ((1 if self.cf else 0) << bits)
            if op == 2:
                wide = ((wide << turn) | (wide >> (ring - turn))) \
                    & ((1 << ring) - 1) if turn else wide
            else:
                wide = ((wide >> turn) | (wide << (ring - turn))) \
                    & ((1 << ring) - 1) if turn else wide
            result = wide & mask
            carry = bool(wide >> bits & 1)
            self._flags_logic(result, size)
            self.cf = carry
            if count == 1:
                self.of = self.cf != bool(result >> (bits - 1)) \
                    if op == 2 else \
                    bool(result >> (bits - 1)) != bool(result >> (bits - 2) & 1)
            self._set(operand, size, result, rex)
            return
        self._flags_logic(result, size)
        self.cf = carry
        if count == 1:
            if op in (4, 6):
                self.of = self.cf != self.sf
            elif op == 5:
                self.of = bool(value >> (bits - 1))
            else:                                 # sar
                self.of = False
        self._set(operand, size, result, rex)

    def _group3(self, rex, size, start):
        op, operand = self._modrm(rex)
        op &= 7
        if op == 0:                               # test r/m, imm
            imm = self._imm(1 if size == 1 else 2 if size == 2 else 4,
                            signed=True)  # imm32 sign-extends to 64
            operand = self._fix_rip_rel(operand)
            self._flags_logic(self._get(operand, size, rex) & imm, size)
            return
        value = self._get(operand, size, rex)
        if op == 2:                               # not
            self._set(operand, size, ~value, rex)
        elif op == 3:                             # neg
            result = self._flags_sub(0, value, size)
            self.cf = value != 0
            self._set(operand, size, result, rex)
        elif op in (4, 5):                        # mul / imul (one operand)
            if size == 1:
                a = self._reg_read(RAX, 1, rex)
                product = a * value if op == 4 else \
                    self._signed(a, 1) * self._signed(value, 1)
                self._reg_write(RAX, 2, product, rex)
                self.cf = self.of = product != self._signed(product & 0xFF, 1) \
                    if op == 5 else product > 0xFF
            else:
                a = self.regs[RAX] & ((1 << (size * 8)) - 1)
                if op == 5:
                    product = self._signed(a, size) * self._signed(value, size)
                else:
                    product = a * value
                self._reg_write(RAX, size, product, rex)
                self._reg_write(RDX, size, product >> (size * 8), rex)
                self.cf = self.of = product != self._signed(
                    product & ((1 << (size * 8)) - 1), size) if op == 5 \
                    else product >> (size * 8) != 0
        elif op in (6, 7):                        # div / idiv
            if value == 0:
                raise Blocked("instruction", "divide by zero", start)
            if size == 1:
                dividend = self._reg_read(RAX, 2, rex)
                if op == 7:
                    dividend = self._signed(dividend, 2)
                    divisor = self._signed(value, 1)
                else:
                    divisor = value
                q = abs(dividend) // abs(divisor)
                if (dividend < 0) != (divisor < 0):
                    q = -q
                r = dividend - q * divisor
                if not (-128 <= q <= 127 if op == 7 else q <= 255):
                    raise Blocked("instruction", "divide overflow", start)
                self.regs[RAX] = (self.regs[RAX] & ~0xFFFF) | ((r & 0xFF) << 8) | (q & 0xFF)
            else:
                bits = size * 8
                dividend = (self._reg_read(RDX, size, rex) << bits) | \
                    self._reg_read(RAX, size, rex)
                if op == 7:
                    dividend = self._signed(dividend, size * 2)
                    divisor = self._signed(value, size)
                else:
                    divisor = value
                q = abs(dividend) // abs(divisor)
                if (dividend < 0) != (divisor < 0):
                    q = -q
                r = dividend - q * divisor
                lo = -(1 << (bits - 1)) if op == 7 else 0
                hi = (1 << (bits - 1)) - 1 if op == 7 else (1 << bits) - 1
                if not lo <= q <= hi:
                    raise Blocked("instruction", "divide overflow", start)
                self._reg_write(RAX, size, q, rex)
                self._reg_write(RDX, size, r, rex)
        else:
            raise Blocked("instruction", "group3 /%d" % op, start)

    def _group5(self, rex, size, start):
        op, operand = self._modrm(rex)
        op &= 7
        if op in (0, 1):                          # inc / dec
            value = self._get(operand, size, rex)
            carry = self.cf
            result = self._alu(0 if op == 0 else 5, value, 1, size)
            self.cf = carry
            self._set(operand, size, result, rex)
            return None
        if op == 2:                               # call r/m
            target = self._get(operand, 8, rex)
            self._push(self._cur)
            return target
        if op == 4:                               # jmp r/m
            return self._get(operand, 8, rex)
        if op == 6:                               # push r/m
            self._push(self._get(operand, 8, rex))
            return None
        raise Blocked("instruction", "group5 /%d" % op, start)

    def _string_op(self, opcode, size, rep):
        step = 1 if opcode in (0xA4, 0xA6, 0xAA, 0xAC, 0xAE) else size
        count = self.regs[RCX] if rep in (0xF2, 0xF3) else 1
        if rep in (0xF2, 0xF3):
            self._count(count)
        direction = -step if self.df else step
        for _ in range(count):
            if opcode in (0xA4, 0xA5):            # movs
                self.write(self.regs[RDI], self.read(self.regs[RSI], step, pc=self.rip),
                           pc=self.rip)
                self.regs[RSI] = (self.regs[RSI] + direction) & MASK64
                self.regs[RDI] = (self.regs[RDI] + direction) & MASK64
            elif opcode in (0xAA, 0xAB):          # stos
                self.write(self.regs[RDI],
                           (self.regs[RAX] & ((1 << (step * 8)) - 1)).to_bytes(step, "little"),
                           pc=self.rip)
                self.regs[RDI] = (self.regs[RDI] + direction) & MASK64
            elif opcode in (0xAC, 0xAD):          # lods
                value = int.from_bytes(self.read(self.regs[RSI], step, pc=self.rip), "little")
                self._reg_write(RAX, step, value, 0)
                self.regs[RSI] = (self.regs[RSI] + direction) & MASK64
            elif opcode in (0xA6, 0xA7):          # cmps
                a = int.from_bytes(self.read(self.regs[RSI], step, pc=self.rip), "little")
                b = int.from_bytes(self.read(self.regs[RDI], step, pc=self.rip), "little")
                self._flags_sub(a, b, step)
                self.regs[RSI] = (self.regs[RSI] + direction) & MASK64
                self.regs[RDI] = (self.regs[RDI] + direction) & MASK64
                if rep in (0xF2, 0xF3) and self.zf == (rep == 0xF2):
                    self.regs[RCX] = (self.regs[RCX] - 1) & MASK64
                    return
            else:                                 # scas
                value = int.from_bytes(self.read(self.regs[RDI], step, pc=self.rip), "little")
                self._flags_sub(self._reg_read(RAX, step, 0), value, step)
                self.regs[RDI] = (self.regs[RDI] + direction) & MASK64
                if rep in (0xF2, 0xF3) and self.zf == (rep == 0xF2):
                    self.regs[RCX] = (self.regs[RCX] - 1) & MASK64
                    return
            if rep in (0xF2, 0xF3):
                self.regs[RCX] = (self.regs[RCX] - 1) & MASK64

    def _cpuid(self):
        """A stable, deliberately small CPUID. Vendor GenuineIntel,
        basic leaves to 1 and extended leaves to 0x80000001 only;
        every other leaf (including 7, hypervisor and brand-string
        leaves) reads as zeros, so feature dispatch sees nothing
        beyond what is claimed here. Leaf 1 claims only TSC and
        CMOV, which this VM executes, plus SSE/SSE2, the x86-64
        baseline whose moves are implemented -- no x87/MMX/FXSR,
        no SSSE3/SSE4/AES/POPCNT, and in particular no XSAVE,
        OSXSAVE, AVX or RDRAND, so guest code cannot be steered
        onto instruction paths the VM would only block on. The
        extended leaf claims long mode and SYSCALL, both real
        here. Results are 32-bit values, zero-extended."""
        leaf = self.regs[RAX] & 0xFFFFFFFF
        eax = ebx = ecx = edx = 0
        if leaf == 0:
            eax = 1                               # max basic leaf
            ebx, edx, ecx = struct.unpack("<III", b"GenuineIntel")
        elif leaf == 1:
            eax = 0x000006F0                      # family 6, model 15
            edx = (1 << 4) | (1 << 15) | (1 << 25) | (1 << 26)
            #      TSC        CMOV        SSE         SSE2
        elif leaf == 0x80000000:
            eax = 0x80000001                      # max extended leaf
        elif leaf == 0x80000001:
            edx = (1 << 11) | (1 << 29)           # SYSCALL, long mode
        self.regs[RAX], self.regs[RBX] = eax, ebx
        self.regs[RCX], self.regs[RDX] = ecx, edx

    def _step_0f(self, rex, size, prefix, start):
        opcode = self._imm(1)
        if opcode == 0x05:                        # syscall
            self._syscall()
            return None
        if opcode == 0x0B:
            raise Blocked("instruction", "ud2", start)
        if 0x18 <= opcode <= 0x1F or opcode == 0x0D:
            self._modrm(rex)                      # hint nop / prefetch r/m
            return None
        if opcode == 0xAE:                        # fences / clflush / fxsave
            reg, operand = self._modrm(rex)
            if operand[0] == "r" and (reg & 7) in (5, 6, 7):
                return None                       # lfence/mfence/sfence
            if operand[0] == "m" and (reg & 7) == 7:
                return None                       # clflush
            if operand[0] == "m" and (reg & 7) in (0, 1, 2, 3, 4, 6):
                # fxsave/fxrstor/ldmxcsr/stmxcsr/xsave/xrstor: the
                # guest's SSE state is the xmm file, already kept;
                # a zeroed save area reads as reset state.
                if (reg & 7) in (0, 2, 4):
                    self.write(operand[1], b"\0" * 512, pc=start)
                return None
            raise Blocked("instruction", "0f ae /%d" % (reg & 7), start)
        if opcode in (0xB0, 0xB1, 0xC0, 0xC1):    # cmpxchg / xadd
            s = 1 if opcode in (0xB0, 0xC0) else size
            reg, operand = self._modrm(rex)
            old = self._get(operand, s, rex)
            src = self._reg_read(reg, s, rex)
            if opcode in (0xC0, 0xC1):            # xadd r/m, reg
                self._set(operand, s, self._alu(0, old, src, s), rex)
                self._reg_write(reg, s, old, rex)
            else:                                 # cmpxchg r/m, reg
                self._alu(7, self._reg_read(RAX, s, rex), old, s)
                if self.zf:
                    self._set(operand, s, src, rex)
                else:
                    self._reg_write(RAX, s, old, rex)
            return None
        if opcode in (0xBC, 0xBD, 0xB8):          # bsf/bsr, tzcnt/lzcnt, popcnt
            reg, operand = self._modrm(rex)
            value = self._get(operand, size, rex)
            bits = size * 8
            if opcode == 0xB8:                    # popcnt (F3 prefix)
                if prefix != 0xF3:
                    raise Blocked("instruction", "opcode 0f 0xb8", start)
                result = bin(value).count("1")
                self._flags_logic(result, size)
                self._reg_write(reg, size, result, rex)
                return None
            if prefix == 0xF3 and opcode == 0xBC:  # tzcnt
                result = bits if not value else (value & -value).bit_length() - 1
                self._flags_logic(result, size)
                self.cf = value == 0
                self._reg_write(reg, size, result, rex)
                return None
            if prefix == 0xF3 and opcode == 0xBD:  # lzcnt
                result = bits - value.bit_length() if value else bits
                self._flags_logic(result, size)
                self.cf = value == 0
                self._reg_write(reg, size, result, rex)
                return None
            self.zf = value == 0
            if value:
                result = (value & -value).bit_length() - 1 \
                    if opcode == 0xBC else value.bit_length() - 1
                self._reg_write(reg, size, result, rex)
            return None
        if opcode == 0xC7:                        # group 9
            reg, operand = self._modrm(rex)
            kind = reg & 7
            if kind == 1 and operand[0] == "m":   # cmpxchg8b/16b
                s = 16 if rex & 8 else 8
                old = int.from_bytes(self.read(operand[1], s, pc=start),
                                     "little")
                want = self.regs[RDX] << 64 | self.regs[RAX] \
                    if s == 16 else \
                    (self.regs[RDX] & 0xFFFFFFFF) << 32 | (self.regs[RAX] & 0xFFFFFFFF)
                self.zf = old == want
                if self.zf:
                    new = self.regs[RCX] << 64 | self.regs[RBX] \
                        if s == 16 else \
                        (self.regs[RCX] & 0xFFFFFFFF) << 32 | (self.regs[RBX] & 0xFFFFFFFF)
                    self.write(operand[1], new.to_bytes(s, "little"), pc=start)
                elif s == 16:
                    self.regs[RDX], self.regs[RAX] = old >> 64, old & MASK64
                else:
                    self._reg_write(RDX, 4, old >> 32, rex)
                    self._reg_write(RAX, 4, old, rex)
                return None
            if operand[0] == "r" and kind in (6, 7):
                # rdrand / rdseed: entropy is the VM's rng either way;
                # CF=1 says a value was available.
                value = int.from_bytes(self.rng(size), "little")
                self._reg_write(operand[1], size, value, rex)
                self.cf = True
                self.zf = self.sf = self.of = self.pf = self.af = False
                return None
            raise Blocked("instruction", "0f c7 /%d" % kind, start)
        if opcode == 0xA2:                        # cpuid
            self._cpuid()
            return None
        if opcode == 0x31:                        # rdtsc: instruction count
            ticks = time.monotonic_ns() * 3   # ~3 GHz TSC, real elapsed
            self.regs[RAX] = ticks & 0xFFFFFFFF
            self.regs[RDX] = (ticks >> 32) & 0xFFFFFFFF
            return None
        if 0x80 <= opcode <= 0x8F:                # jcc rel32
            disp = self._imm(4, signed=True)
            return (self._cur + disp) & MASK64 if self._condition(opcode & 0xF) else None
        if opcode in (0xB6, 0xB7, 0xBE, 0xBF):    # movzx / movsx
            s = 1 if opcode in (0xB6, 0xBE) else 2
            reg, operand = self._modrm(rex)
            value = self._get(operand, s, rex)
            if opcode in (0xBE, 0xBF):
                value = self._signed(value, s)
            self._reg_write(reg, size, value, rex)
            return None
        if 0x40 <= opcode <= 0x4F:                # cmov
            reg, operand = self._modrm(rex)
            if self._condition(opcode & 0xF):
                self._reg_write(reg, size, self._get(operand, size, rex), rex)
            return None
        if 0x90 <= opcode <= 0x9F:                # setcc
            _reg, operand = self._modrm(rex)
            self._set(operand, 1, 1 if self._condition(opcode & 0xF) else 0, rex)
            return None
        if opcode == 0xAF:                        # imul reg, r/m
            reg, operand = self._modrm(rex)
            a = self._signed(self._reg_read(reg, size, rex), size)
            b = self._signed(self._get(operand, size, rex), size)
            self._imul_flags(a * b, size)
            self._reg_write(reg, size, a * b, rex)
            return None
        if opcode in (0xA4, 0xA5, 0xAC, 0xAD):   # shld / shrd
            reg, operand = self._modrm(rex)
            if opcode in (0xA4, 0xAC):           # imm8 count
                count = self._imm(1)
                operand = self._fix_rip_rel(operand)
            else:                                # CL count
                count = self.regs[RCX] & 0xFF
            # The count mask is 6 bits only for a 64-bit operand
            # (REX.W upgrades it, Intel SDM SHLD/SHRD); 16/32-bit
            # operands mask to 5 bits, so 32 on eax/ax is a no-op
            # but 32 on rax really shifts 32 places.
            count &= 63 if size == 8 else 31
            if count == 0:
                # Flags untouched; a register destination is still
                # written back at operand width, so a 32-bit double
                # shift by 0 zero-extends (as in _shift).
                if operand[0] == "r":
                    self._reg_write(operand[1], size,
                                    self._reg_read(operand[1], size, rex),
                                    rex)
                return None
            # Read both operands before writing: the destination
            # may be the source register (or RCX, whose low byte
            # was the count -- already captured above).
            dest = self._get(operand, size, rex)
            src = self._reg_read(reg, size, rex)
            bits = size * 8
            mask = (1 << bits) - 1
            # One funnel: shld takes the top half of dest:src
            # shifted left, shrd the bottom half of src:dest
            # shifted right. A 16-bit count of 17..31 is
            # architecturally undefined (result and flags); the
            # funnel value and the flags below are the
            # deterministic choice here.
            if opcode in (0xA4, 0xA5):           # shld
                pair = (dest << bits) | src
                result = (pair << count >> bits) & mask
                carry = bool((pair >> (2 * bits - count)) & 1)
            else:                                # shrd
                pair = (src << bits) | dest
                result = (pair >> count) & mask
                carry = bool((pair >> (count - 1)) & 1)
            self._flags_logic(result, size)      # SF/ZF/PF; AF undefined
            self.cf = carry                      # last bit shifted out
            if count == 1:
                # OF is defined only for a 1-bit shift: set when
                # the sign changed. Above 1 it is undefined and
                # stays cleared from _flags_logic.
                self.of = bool(dest >> (bits - 1)) != bool(result >> (bits - 1))
            self._set(operand, size, result, rex)
            return None
        if opcode in (0xA3, 0xAB, 0xB3, 0xBB, 0xBA):   # bt/bts/btr/btc
            reg, operand = self._modrm(rex)
            bits = size * 8
            if opcode == 0xBA:
                kind = reg & 7
                # Immediate form: the processor ignores the high
                # bits of imm8, so the bit is imm8 modulo the
                # operand width and a memory address never moves
                # (bt qword [rax],200 tests bit 8 at [rax]).
                bit = self._imm(1) % bits
                operand = self._fix_rip_rel(operand)
            else:
                kind = {0xA3: 4, 0xAB: 5, 0xB3: 6, 0xBB: 7}[opcode]
                # Register form: the offset is a signed value of
                # operand width (only that width is read). On a
                # register base it is taken modulo the width. On a
                # memory base the address is bit 0 of a bit string:
                # the access moves by whole operand-size units,
                # floor(offset / bits) * size bytes -- floor, not
                # truncation, so offset -1 on a qword base is bit
                # 63 of the qword 8 bytes below the base.
                offset = self._signed(self._reg_read(reg, size, rex), size)
                bit = offset % bits
                if operand[0] == "m":
                    operand = ("m", (operand[1]
                                     + (offset // bits) * size) & MASK64)
            if kind not in (4, 5, 6, 7):
                raise Blocked("instruction", "bt group /%d" % kind, start)
            value = self._get(operand, size, rex)
            self.cf = bool((value >> bit) & 1)   # old bit; ZF untouched
            if kind == 5:
                value |= 1 << bit
            elif kind == 6:
                value &= ~(1 << bit)
            elif kind == 7:
                value ^= 1 << bit
            if kind != 4:
                self._set(operand, size, value, rex)
            return None
        if opcode in (0xC8,):                     # bswap (0F C8+r)
            pass
        if 0xC8 <= opcode <= 0xCF:                # bswap reg
            idx = (opcode & 7) + (8 if rex & 1 else 0)
            value = self.regs[idx] & ((1 << (size * 8)) - 1)
            self._reg_write(idx, size,
                            int.from_bytes(value.to_bytes(size, "little"), "big"), rex)
            return None
        if opcode == 0x38:                        # SSSE3 three-byte map
            return self._step_0f38(rex, prefix, start)
        if opcode == 0x3A:                        # SSSE3/SSE4 imm8 map
            return self._step_0f3a(rex, prefix, start)
        if opcode in (0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                      0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
                      0x50, 0x6E, 0x7E) or 0x51 <= opcode <= 0x5F \
                or 0x60 <= opcode <= 0x7F \
                or 0xC2 <= opcode <= 0xC6 or 0xD0 <= opcode <= 0xFF:
            return self._sse(opcode, rex, prefix, start)
        raise Blocked("instruction", "opcode 0f %#04x" % opcode, start)

    def _xmm_source(self, operand, width=16):
        if operand[0] == "r":
            return self.xmm[operand[1]] & ((1 << (width * 8)) - 1)
        return int.from_bytes(self.read(operand[1], width, pc=self.rip),
                              "little")

    @staticmethod
    def _lanes(value, bits):
        mask = (1 << bits) - 1
        return [(value >> (i * bits)) & mask for i in range(128 // bits)]

    @staticmethod
    def _pack(values, bits):
        out, mask = 0, (1 << bits) - 1
        for i, value in enumerate(values):
            out |= (value & mask) << (i * bits)
        return out

    def _step_0f38(self, rex, prefix, start):
        """The 0F 38 map: SSSE3 and the SSE4.1 integer ops, plus
        CRC32. The pinned CoreADI slice reaches PSHUFB during
        provisioning even though CPUID does not claim SSSE3, so
        these are implemented without advertising the features
        (claiming them could reroute dispatch elsewhere). The
        whole map is covered so a deeper provisioning path does
        not stop one instruction at a time."""
        opcode = self._imm(1)
        if opcode in (0xF0, 0xF1) and prefix == 0xF2:   # crc32
            reg, operand = self._modrm(rex)
            s = 1 if opcode == 0xF0 else (8 if rex & 8 else 4)
            crc = self._reg_read(reg, 4, rex)
            data = self._get(operand, s, rex).to_bytes(s, "little")
            for byte in data:                    # Castagnoli polynomial
                crc ^= byte
                for _ in range(8):
                    crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
            self._reg_write(reg, 4, crc, rex)
            return None
        if prefix != 0x66:
            raise Blocked("instruction",
                          "opcode 0f 38 %#04x" % opcode, start)
        reg, operand = self._modrm(rex)
        a, b = self.xmm[reg], self._xmm_source(operand)
        lanes, pack = self._lanes, self._pack

        def signed(value, bits):
            return value - (1 << bits) if value >> (bits - 1) else value

        def clamp(v, lo, hi):
            return lo if v < lo else hi if v > hi else v

        if opcode == 0x00:                       # pshufb
            control = b.to_bytes(16, "little")
            data = a.to_bytes(16, "little")
            self.xmm[reg] = int.from_bytes(
                bytes(0 if c & 0x80 else data[c & 0x0F] for c in control),
                "little")
            return None
        # Horizontal add/subtract pairs (SSSE3).
        horiz = {0x01: (16, 1, False), 0x02: (32, 1, False),
                 0x03: (16, 1, True), 0x05: (16, -1, False),
                 0x06: (32, -1, False), 0x07: (16, -1, True)}
        if opcode in horiz:
            bits, sign, sat = horiz[opcode]
            out = []
            for value in (a, b):
                ls = [signed(x, bits) for x in lanes(value, bits)]
                for i in range(0, len(ls), 2):
                    v = ls[i] + sign * ls[i + 1]
                    out.append(clamp(v, -(1 << (bits - 1)),
                                     (1 << (bits - 1)) - 1) if sat else v)
            self.xmm[reg] = pack(out, bits)
            return None
        if opcode == 0x04:                       # pmaddubsw
            out = []
            for x, y in zip(lanes(a, 8), lanes(b, 8)):
                out.append(x * signed(y, 8))
            self.xmm[reg] = pack(
                [clamp(out[i] + out[i + 1], -32768, 32767)
                 for i in range(0, 16, 2)], 16)
            return None
        if opcode in (0x08, 0x09, 0x0A):         # psignb/w/d
            bits = {0x08: 8, 0x09: 16, 0x0A: 32}[opcode]
            out = []
            for x, y in zip(lanes(a, bits), lanes(b, bits)):
                sy = signed(y, bits)
                out.append(0 if sy == 0 else
                           signed(x, bits) if sy > 0 else -signed(x, bits))
            self.xmm[reg] = pack(out, bits)
            return None
        if opcode == 0x0B:                       # pmulhrsw
            out = [((signed(x, 16) * signed(y, 16)) >> 14) + 1 >> 1
                   for x, y in zip(lanes(a, 16), lanes(b, 16))]
            self.xmm[reg] = pack(out, 16)
            return None
        if opcode == 0x1C:                       # pabsb
            self.xmm[reg] = pack([abs(signed(x, 8)) for x in lanes(b, 8)], 8)
            return None
        if opcode == 0x1D:                       # pabsw
            self.xmm[reg] = pack([abs(signed(x, 16)) for x in lanes(b, 16)], 16)
            return None
        if opcode == 0x1E:                       # pabsd
            self.xmm[reg] = pack([abs(signed(x, 32)) for x in lanes(b, 32)], 32)
            return None
        # SSE4.1 sign/zero extension from the low half of the source.
        extend = {0x20: (8, 16, True), 0x21: (8, 32, True),
                  0x22: (8, 64, True), 0x23: (16, 32, True),
                  0x24: (16, 64, True), 0x25: (32, 64, True),
                  0x30: (8, 16, False), 0x31: (8, 32, False),
                  0x32: (8, 64, False), 0x33: (16, 32, False),
                  0x34: (16, 64, False), 0x35: (32, 64, False)}
        if opcode in extend:
            from_bits, to_bits, is_signed = extend[opcode]
            count = 128 // to_bits
            src = lanes(b, from_bits)[:count]
            if is_signed:
                src = [signed(x, from_bits) for x in src]
            self.xmm[reg] = pack(src, to_bits)
            return None
        if opcode == 0x37:                       # pcmpgtq
            self.xmm[reg] = pack(
                [(1 << 64) - 1 if signed(x, 64) > signed(y, 64) else 0
                 for x, y in zip(lanes(a, 64), lanes(b, 64))], 64)
            return None
        if opcode == 0x40:                       # pmulld
            self.xmm[reg] = pack(
                [signed(x, 32) * signed(y, 32)
                 for x, y in zip(lanes(a, 32), lanes(b, 32))], 32)
            return None
        if opcode == 0x41:                       # phminposuw
            words = lanes(b, 16)
            at = min(range(8), key=lambda i: words[i])
            self.xmm[reg] = words[at] | at << 16
            return None
        if opcode == 0x17:                       # ptest
            self.zf = (a & b) == 0
            self.cf = (~a & b) & ((1 << 128) - 1) == 0
            self.of = self.sf = self.pf = self.af = False
            return None
        raise Blocked("instruction",
                      "opcode 0f 38 %#04x" % opcode, start)

    def _step_0f3a(self, rex, prefix, start):
        """The 0F 3A imm8 map: palignr, blends, rounds, inserts
        and extracts. Covered for the same reason as 0F 38."""
        opcode = self._imm(1)
        if prefix != 0x66:
            raise Blocked("instruction",
                          "opcode 0f 3a %#04x" % opcode, start)
        reg, operand = self._modrm(rex)
        imm = self._imm(1)
        operand = self._fix_rip_rel(operand)
        a, b = self.xmm[reg], self._xmm_source(operand)
        lanes, pack = self._lanes, self._pack
        if opcode == 0x0F:                       # palignr
            joined = b.to_bytes(16, "little") + a.to_bytes(16, "little")
            cut = joined[imm:imm + 16] if imm < 32 else b"\0" * 16
            self.xmm[reg] = int.from_bytes(cut.ljust(16, b"\0"), "little")
            return None
        if opcode == 0x0E:                       # pblendw
            self.xmm[reg] = pack(
                [y if imm >> i & 1 else x for i, (x, y) in
                 enumerate(zip(lanes(a, 16), lanes(b, 16)))], 16)
            return None
        if opcode in (0x0C, 0x0D):               # blendps / blendpd
            bits = 32 if opcode == 0x0C else 64
            self.xmm[reg] = pack(
                [y if imm >> i & 1 else x for i, (x, y) in
                 enumerate(zip(lanes(a, bits), lanes(b, bits)))], bits)
            return None
        if opcode in (0x08, 0x09, 0x0A, 0x0B):   # roundps/pd/ss/sd
            import math
            bits = 32 if opcode in (0x08, 0x0A) else 64
            fmt = "<f" if bits == 32 else "<d"

            def rnd(value):
                if not math.isfinite(value):
                    return value
                mode = imm & 3
                if mode == 0:
                    return float(round(value))   # ties to even
                if mode == 1:
                    return float(math.floor(value))
                if mode == 2:
                    return float(math.ceil(value))
                return float(math.trunc(value))

            src = lanes(b, bits)
            out = [struct.unpack(fmt, struct.pack(
                fmt, rnd(struct.unpack(fmt, x.to_bytes(bits // 8, "little"))[0])))[0]
                for x in src]
            vals = [struct.unpack("<I" if bits == 32 else "<Q",
                                  struct.pack(fmt, v))[0] for v in out]
            if opcode in (0x0A, 0x0B):           # scalar: low lane only
                keep = lanes(a, bits)[1:]
                vals = vals[:1] + keep
            self.xmm[reg] = pack(vals, bits)
            return None
        if opcode == 0x14:                       # pextrb r/m8, xmm, imm8
            self._set(operand, 1, lanes(a, 8)[imm & 15], rex)
            return None
        if opcode == 0x15:                       # pextrw r/m16 (SSE4.1 form)
            self._set(operand, 2, lanes(a, 16)[imm & 7], rex)
            return None
        if opcode == 0x16:                       # pextrd/q
            s = 8 if rex & 8 else 4
            self._set(operand, s, lanes(a, s * 8)[imm & (16 // s - 1)], rex)
            return None
        if opcode == 0x17:                       # extractps r/m32
            self._set(operand, 4, lanes(a, 32)[imm & 3], rex)
            return None
        if opcode == 0x20:                       # pinsrb xmm, r/m32, imm8
            word = self._get(operand, 4, rex) & 0xFF
            at = (imm & 15) * 8
            self.xmm[reg] = (a & ~(0xFF << at)) | word << at
            return None
        if opcode == 0x21:                       # insertps
            src = lanes(b, 32)[imm >> 6 & 3]
            out = lanes(a, 32)
            out[imm >> 4 & 3] = src
            for i in range(4):
                if imm >> i & 1:
                    out[i] = 0
            self.xmm[reg] = pack(out, 32)
            return None
        if opcode == 0x22:                       # pinsrd/q
            s = 8 if rex & 8 else 4
            word = self._get(operand, s, rex)
            at = (imm & (16 // s - 1)) * s * 8
            self.xmm[reg] = (a & ~(((1 << (s * 8)) - 1) << at)) | word << at
            return None
        if opcode in (0x40, 0x41):               # dpps / dppd
            bits = 32 if opcode == 0x40 else 64
            fmt = "<f" if bits == 32 else "<d"
            xs = [struct.unpack(fmt, x.to_bytes(bits // 8, "little"))[0]
                  for x in lanes(a, bits)]
            ys = [struct.unpack(fmt, y.to_bytes(bits // 8, "little"))[0]
                  for y in lanes(b, bits)]
            total = sum(x * y for i, (x, y) in enumerate(zip(xs, ys))
                        if imm >> (4 + i) & 1)
            out = [total if imm >> i & 1 else 0.0
                   for i in range(128 // bits)]
            self.xmm[reg] = pack(
                [struct.unpack("<I" if bits == 32 else "<Q",
                               struct.pack(fmt, v))[0] for v in out], bits)
            return None
        if opcode == 0x42:                       # mpsadbw
            src_a = a.to_bytes(16, "little")
            src_b = b.to_bytes(16, "little")
            base_a = (imm & 4) * 2
            base_b = (imm & 1) * 4
            out = []
            for i in range(8):
                out.append(sum(abs(src_a[base_a + i + j]
                                   - src_b[base_b + j]) for j in range(4)))
            self.xmm[reg] = pack(out, 16)
            return None
        raise Blocked("instruction",
                      "opcode 0f 3a %#04x" % opcode, start)

    def _sse_float(self, opcode, rex, prefix, start, reg, operand):
        """SSE/SSE2/SSE3 floating point: packed and scalar single/
        double arithmetic, compares, shuffles and conversions.
        Python floats are doubles; single-precision lanes are
        rounded back through struct on every operation."""
        import math
        lanes, pack = self._lanes, self._pack
        a = self.xmm[reg]
        b = self._xmm_source(operand)

        def floats(value, bits):
            fmt = "<f" if bits == 32 else "<d"
            return [struct.unpack(fmt, x.to_bytes(bits // 8, "little"))[0]
                    for x in lanes(value, bits)]

        def bits_of(values, bits):
            fmt = "<f" if bits == 32 else "<d"
            return [struct.unpack("<I" if bits == 32 else "<Q",
                                  struct.pack(fmt, v))[0] for v in values]

        if opcode == 0xC6:                        # shufps / shufpd
            imm = self._imm(1)
            operand = self._fix_rip_rel(operand)
            b = self._xmm_source(operand)
            if prefix == 0x66:
                src_a, src_b = lanes(a, 64), lanes(b, 64)
                self.xmm[reg] = pack([src_a[imm & 1], src_b[imm >> 1 & 1]], 64)
            else:
                src_a, src_b = lanes(a, 32), lanes(b, 32)
                self.xmm[reg] = pack(
                    [src_a[imm & 3], src_a[imm >> 2 & 3],
                     src_b[imm >> 4 & 3], src_b[imm >> 6 & 3]], 32)
            return None
        if opcode == 0xC2:                        # cmpps/pd/ss/sd imm8
            imm = self._imm(1)
            operand = self._fix_rip_rel(operand)
            b = self._xmm_source(operand)
            bits = 64 if prefix in (0x66, 0xF2) else 32
            scalar = prefix in (0xF2, 0xF3)
            out = []
            for x, y in zip(floats(a, bits), floats(b, bits)):
                if imm & 7 == 0:
                    hit = x == y
                elif imm & 7 == 1:
                    hit = x < y
                elif imm & 7 == 2:
                    hit = x <= y
                elif imm & 7 == 3:
                    hit = math.isnan(x) or math.isnan(y)
                elif imm & 7 == 4:
                    hit = x != y
                elif imm & 7 == 5:
                    hit = not x < y
                elif imm & 7 == 6:
                    hit = not x <= y
                else:
                    hit = not (math.isnan(x) or math.isnan(y))
                out.append((1 << bits) - 1 if hit else 0)
            if scalar:
                out = out[:1] + lanes(a, bits)[1:]
            self.xmm[reg] = pack(out, bits)
            return None
        if opcode in (0x2E, 0x2F):                # ucomiss/d, comiss/d
            bits = 64 if prefix == 0x66 else 32
            x, y = floats(a, bits)[0], floats(b, bits)[0]
            if math.isnan(x) or math.isnan(y):
                self.zf = self.pf = self.cf = True
            elif x > y:
                self.zf = self.pf = self.cf = False
            elif x < y:
                self.zf = self.pf = False
                self.cf = True
            else:
                self.zf = True
                self.pf = self.cf = False
            self.of = self.sf = self.af = False
            return None
        if opcode == 0x2A:                        # cvtpi2ps/pd, cvtsi2ss/sd
            if prefix in (0xF2, 0xF3):            # scalar from r/m32/64
                s = 8 if rex & 8 else 4
                value = self._signed(self._get(operand, s, rex), s)
                bits = 64 if prefix == 0xF2 else 32
                out = bits_of([float(value)], bits) + lanes(a, bits)[1:]
                self.xmm[reg] = pack(out, bits)
            else:                                 # packed from MMX pair
                bits = 64 if prefix == 0x66 else 32
                pair = lanes(b, 32)[:2]
                vals = [float(self._signed(x, 32)) for x in pair]
                if bits == 32:
                    vals += floats(a, 32)[2:]
                self.xmm[reg] = pack(bits_of(vals, bits), bits)
            return None
        if opcode in (0x2C, 0x2D):                # cvtt/cvt ss/sd to int
            bits = 64 if prefix == 0xF2 else 32
            value = floats(b, bits)[0]
            s = 8 if rex & 8 else 4
            if math.isnan(value):
                result = 1 << (s * 8 - 1)
            elif opcode == 0x2C:
                result = math.trunc(value)
            else:
                result = round(value)
            lo, hi = -(1 << (s * 8 - 1)), (1 << (s * 8 - 1)) - 1
            result = result if lo <= result <= hi else lo
            self._reg_write(reg, s, result, rex)
            return None
        if opcode == 0x5A:                        # cvtps2pd/pd2ps/ss2sd/sd2ss
            if prefix == 0xF3:                    # ss -> sd scalar
                out = bits_of([floats(b, 32)[0]], 64) + lanes(a, 64)[1:]
                self.xmm[reg] = pack(out, 64)
            elif prefix == 0xF2:                  # sd -> ss scalar
                out = bits_of([floats(b, 64)[0]], 32) + lanes(a, 32)[1:]
                self.xmm[reg] = pack(out, 32)
            elif prefix == 0x66:                  # pd -> ps
                self.xmm[reg] = pack(bits_of(floats(b, 64), 32), 32)
            else:                                 # ps -> pd (low pair)
                self.xmm[reg] = pack(bits_of(floats(b, 32)[:2], 64), 64)
            return None
        if opcode == 0x5B:                        # cvtdq2ps / cvttps2dq / cvtps2dq
            if prefix == 0xF3:
                self.xmm[reg] = pack(bits_of(
                    [float(self._signed(x, 32)) for x in lanes(b, 32)], 32), 32)
            else:
                vals = []
                for v in floats(b, 32):
                    if math.isnan(v):
                        vals.append(1 << 31)
                    else:
                        r = math.trunc(v) if prefix == 0x66 else round(v)
                        vals.append(r if -2**31 <= r < 2**31 else 1 << 31)
                self.xmm[reg] = pack(vals, 32)
            return None
        if opcode == 0xE6:                        # cvttpd2dq / cvtpd2dq / movq2dq
            if prefix == 0x66:
                vals = []
                for v in floats(b, 64):
                    if math.isnan(v):
                        vals.append(1 << 31)
                    else:
                        r = math.trunc(v)
                        vals.append(r if -2**31 <= r < 2**31 else 1 << 31)
                self.xmm[reg] = pack(vals, 32)
            elif prefix == 0xF3:
                vals = []
                for v in floats(b, 64):
                    if math.isnan(v):
                        vals.append(1 << 31)
                    else:
                        r = round(v)
                        vals.append(r if -2**31 <= r < 2**31 else 1 << 31)
                self.xmm[reg] = pack(vals, 32)
            else:
                raise Blocked("instruction", "sse 0xe6", start)
            return None
        # Arithmetic: 51 sqrt 52 rsqrt 53 rcp 54 and 55 andn 56 or
        # 57 xor 58 add 59 mul 5c sub 5d min 5e div 5f max,
        # 7c hadd 7d hsub d0 addsub.
        bits = 64 if prefix in (0x66, 0xF2) else 32
        scalar = prefix in (0xF2, 0xF3)
        xs, ys = floats(a, bits), floats(b, bits)
        if opcode in (0x54, 0x55, 0x56, 0x57):
            fn = {0x54: lambda x, y: x & y, 0x55: lambda x, y: ~x & y,
                  0x56: lambda x, y: x | y, 0x57: lambda x, y: x ^ y}[opcode]
            self.xmm[reg] = pack(
                [fn(x, y) for x, y in zip(lanes(a, bits), lanes(b, bits))],
                bits)
            return None
        if opcode in (0x51, 0x52, 0x53):
            fn = {0x51: lambda y: math.sqrt(y) if y >= 0 else float("nan"),
                  0x52: lambda y: 1.0 / math.sqrt(y) if y > 0 else
                  float("inf") if y == 0 else float("nan"),
                  0x53: lambda y: 1.0 / y if y else float("inf")}[opcode]
            out = [fn(y) for y in ys]
        elif opcode in (0x7C, 0x7D):              # hadd / hsub (SSE3)
            sign = 1 if opcode == 0x7C else -1
            out = []
            for vals in (xs, ys):
                for i in range(0, len(vals), 2):
                    out.append(vals[i] + sign * vals[i + 1])
        elif opcode == 0xD0:                      # addsubps/pd
            out = [x - y if i % 2 == 0 else x + y
                   for i, (x, y) in enumerate(zip(xs, ys))]
        else:
            fn = {0x58: lambda x, y: x + y, 0x59: lambda x, y: x * y,
                  0x5C: lambda x, y: x - y,
                  0x5D: lambda x, y: y if y < x else x,
                  0x5E: lambda x, y: x / y if y else
                  float("inf") if x > 0 else float("-inf") if x < 0
                  else float("nan"),
                  0x5F: lambda x, y: y if x < y else x}[opcode]
            out = [fn(x, y) for x, y in zip(xs, ys)]
        vals = bits_of(out, bits)
        if scalar:
            vals = vals[:1] + lanes(a, bits)[1:]
        self.xmm[reg] = pack(vals, bits)
        return None

    def _sse(self, opcode, rex, prefix, start):
        """SSE/SSE2 moves and packed-integer arithmetic (the subset a
        compiler emits for hashing/copying; floating arithmetic blocks
        by name). CPUID claims SSE/SSE2 only, so nothing beyond this
        should be dispatched to."""
        reg, operand = self._modrm(rex)

        def source(width=16):
            if operand[0] == "r":
                return self.xmm[operand[1]] & ((1 << (width * 8)) - 1)
            return int.from_bytes(self.read(operand[1], width, pc=self.rip),
                                  "little")

        def lanes(value, bits):
            mask = (1 << bits) - 1
            return [(value >> (i * bits)) & mask
                    for i in range(128 // bits)]

        def pack(values, bits):
            out = 0
            mask = (1 << bits) - 1
            for i, value in enumerate(values):
                out |= (value & mask) << (i * bits)
            return out

        def signed(value, bits):
            return value - (1 << bits) if value >> (bits - 1) else value

        def clamp(value, lo, hi):
            return lo if value < lo else hi if value > hi else value

        if opcode == 0x6E:                        # movd/movq xmm, r/m
            s = 8 if rex & 8 else 4
            self.xmm[reg] = self._get(operand, s, rex)
            return None
        if opcode == 0x7E and prefix != 0xF3:     # movd/movq r/m, xmm
            s = 8 if rex & 8 else 4
            self._set(operand, s, self.xmm[reg], rex)
            return None
        if opcode == 0xD6:                        # movq r/m64, xmm
            # Only the 66-prefixed SSE2 form: the low 64 bits of the
            # xmm register go to a general register or memory, the
            # high half of memory is untouched. F3/F2 are the MMX
            # movq2dq/movdq2q pair, which nothing here dispatches to.
            # Reached at provisioning finish (66 0f d6 04 18).
            if prefix != 0x66:
                raise Blocked("instruction", "sse %#04x" % opcode, start)
            self._set(operand, 8, self.xmm[reg] & MASK64, rex)
            return None
        if opcode == 0x50:                        # movmskps/pd reg, xmm
            if operand[0] != "r":
                raise Blocked("instruction", "movmsk of memory", start)
            bits = 64 if prefix == 0x66 else 32
            value = 0
            for i in range(128 // bits):
                if (self.xmm[operand[1]] >> (i * bits + bits - 1)) & 1:
                    value |= 1 << i
            self._reg_write(reg, 4, value, rex)
            return None
        if opcode == 0xD7:                        # pmovmskb reg, xmm
            if operand[0] != "r":
                raise Blocked("instruction", "pmovmskb of memory", start)
            value = 0
            for i in range(16):
                if (self.xmm[operand[1]] >> (i * 8 + 7)) & 1:
                    value |= 1 << i
            self._reg_write(reg, 4, value, rex)
            return None
        if opcode in (0xC4, 0xC5):                # pinsrw / pextrw
            imm = self._imm(1)
            operand = self._fix_rip_rel(operand)
            if opcode == 0xC4:
                word = self._get(operand, 2, rex) & 0xFFFF
                at = (imm & 7) * 16
                self.xmm[reg] = (self.xmm[reg] & ~(0xFFFF << at)) | (word << at)
            else:
                if operand[0] != "r":
                    raise Blocked("instruction", "pextrw of memory", start)
                self._reg_write(reg, 4,
                                (self.xmm[operand[1]] >> ((imm & 7) * 16)) & 0xFFFF,
                                rex)
            return None
        if opcode in (0x70,):                     # pshufd / pshuflw / pshufhw
            imm = self._imm(1)
            operand = self._fix_rip_rel(operand)
            value = source()
            if prefix == 0x66:
                words = lanes(value, 32)
                self.xmm[reg] = pack([words[(imm >> (2 * i)) & 3]
                                      for i in range(4)], 32)
            elif prefix in (0xF2, 0xF3):
                words = lanes(value, 16)
                half = 0 if prefix == 0xF2 else 4
                for i in range(4):
                    words[half + i] = lanes(value, 16)[half + ((imm >> (2 * i)) & 3)]
                self.xmm[reg] = pack(words, 16)
            else:
                raise Blocked("instruction", "pshufw (MMX)", start)
            return None
        if opcode in (0x71, 0x72, 0x73):          # packed shifts by imm8
            imm = self._imm(1)
            operand = self._fix_rip_rel(operand)
            if operand[0] != "r":
                raise Blocked("instruction", "packed shift of memory", start)
            kind = reg & 7
            value = self.xmm[operand[1]]
            if opcode == 0x73 and kind in (3, 7):  # psrldq / pslldq
                shift = imm * 8
                self.xmm[operand[1]] = (value >> shift) & ((1 << 128) - 1) \
                    if kind == 3 else (value << shift) & ((1 << 128) - 1) \
                    if shift < 128 else 0
                return None
            bits = {0x71: 16, 0x72: 32, 0x73: 64}[opcode]
            out = []
            for lane in lanes(value, bits):
                if kind == 2:                     # psrl
                    out.append(lane >> imm if imm < bits else 0)
                elif kind == 4:                   # psra
                    out.append(signed(lane, bits) >> imm)
                elif kind == 6:                   # psll
                    out.append(lane << imm if imm < bits else 0)
                else:
                    raise Blocked("instruction",
                                  "packed shift /%d" % kind, start)
            self.xmm[operand[1]] = pack(out, bits)
            return None
        if opcode in (0x10, 0x28, 0x6F, 0x7E):    # loads
            if prefix == 0xF3 and opcode == 0x10:  # movss
                self.xmm[reg] = (self.xmm[reg] & ~0xFFFFFFFF) | source(4)
            elif prefix == 0xF2 and opcode == 0x10:  # movsd
                self.xmm[reg] = ((self.xmm[reg] & (MASK64 << 64)) | source(8)
                                 if operand[0] == "r" else source(8))
            elif opcode == 0x7E:                  # movq xmm, xmm/m64
                self.xmm[reg] = source(8)
            else:
                self.xmm[reg] = source(16)
            return None
        if opcode in (0x11, 0x29, 0x7F):          # stores
            if operand[0] == "r" and prefix == 0xF3 and opcode == 0x11:
                self.xmm[operand[1]] = (self.xmm[operand[1]] & ~0xFFFFFFFF) | \
                    (self.xmm[reg] & 0xFFFFFFFF)
            elif operand[0] == "r" and prefix == 0xF2 and opcode == 0x11:
                self.xmm[operand[1]] = (self.xmm[operand[1]] & (MASK64 << 64)) | \
                    (self.xmm[reg] & MASK64)
            elif operand[0] == "r":
                self.xmm[operand[1]] = self.xmm[reg]
            elif prefix == 0xF3 and opcode == 0x11:
                self.write(operand[1],
                           (self.xmm[reg] & 0xFFFFFFFF).to_bytes(4, "little"),
                           pc=self.rip)
            elif prefix == 0xF2 and opcode == 0x11:
                self.write(operand[1],
                           (self.xmm[reg] & MASK64).to_bytes(8, "little"),
                           pc=self.rip)
            else:
                self.write(operand[1], self.xmm[reg].to_bytes(16, "little"),
                           pc=self.rip)
            return None
        if opcode in (0x12, 0x16):                # movlps/movhps and reg forms
            if operand[0] == "r":
                if opcode == 0x12:                # movhlps
                    self.xmm[reg] = (self.xmm[reg] & MASK64) | \
                        ((self.xmm[operand[1]] >> 64) << 64)
                else:                             # movlhps
                    self.xmm[reg] = (self.xmm[reg] & MASK64) | \
                        ((self.xmm[operand[1]] & MASK64) << 64)
            elif opcode == 0x12:
                self.xmm[reg] = (self.xmm[reg] & (MASK64 << 64)) | source(8)
            else:
                self.xmm[reg] = (self.xmm[reg] & MASK64) | (source(8) << 64)
            return None
        if opcode in (0x13, 0x17):                # movlps/movhps store
            half = self.xmm[reg] & MASK64 if opcode == 0x13 \
                else self.xmm[reg] >> 64
            self.write(operand[1], half.to_bytes(8, "little"), pc=self.rip)
            return None

        if opcode in (0x14, 0x15):                # unpcklps/hps, unpcklpd/hpd
            bits = 64 if prefix == 0x66 else 32
            half = (128 // bits) // 2
            left = lanes(self.xmm[reg], bits)
            right = lanes(source(), bits)
            left = left[half:] if opcode == 0x15 else left[:half]
            right = right[half:] if opcode == 0x15 else right[:half]
            out = []
            for x, y in zip(left, right):
                out += [x, y]
            self.xmm[reg] = pack(out, bits)
            return None
        if opcode in (0x2B, 0xE7):                # movntps/pd/dq store
            if operand[0] != "r":
                self.write(operand[1],
                           self.xmm[reg].to_bytes(16, "little"), pc=self.rip)
            return None
        if opcode == 0xF7:                        # maskmovdqu
            mask = self.xmm[reg].to_bytes(16, "little")
            data = source().to_bytes(16, "little")
            for i in range(16):
                if mask[i] & 0x80:
                    self.write((self.regs[RDI] + i) & MASK64,
                               bytes([data[i]]), pc=self.rip)
            return None
        if opcode == 0xF0 and prefix == 0xF2:     # lddqu
            self.xmm[reg] = source()
            return None
        if opcode in (0x2A, 0x2C, 0x2D, 0x5A, 0xE6,
                      0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
                      0x58, 0x59, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
                      0xC2, 0xC6, 0x2E, 0x2F, 0x7C, 0x7D, 0xD0):
            return self._sse_float(opcode, rex, prefix, start, reg, operand)

        # Packed integer binary ops: xmm[reg] = f(xmm[reg], source).
        a, b = self.xmm[reg], source()
        logic = {0xDB: a & b, 0xDF: ~a & b, 0xEB: a | b, 0xEF: a ^ b}
        if opcode in logic:
            self.xmm[reg] = logic[opcode] & ((1 << 128) - 1)
            return None
        unpack = {0x60: (8, 0), 0x61: (16, 0), 0x62: (32, 0), 0x6C: (64, 0),
                  0x68: (8, 1), 0x69: (16, 1), 0x6A: (32, 1), 0x6D: (64, 1)}
        if opcode in unpack:
            bits, high = unpack[opcode]
            half = (128 // bits) // 2
            left = lanes(a, bits)[half:] if high else lanes(a, bits)[:half]
            right = lanes(b, bits)[half:] if high else lanes(b, bits)[:half]
            out = []
            for x, y in zip(left, right):
                out += [x, y]
            self.xmm[reg] = pack(out, bits)
            return None
        packs = {0x63: (16, 8, True), 0x6B: (32, 16, True),
                 0x67: (16, 8, False)}
        if opcode in packs:
            from_bits, to_bits, is_signed = packs[opcode]
            out = []
            for value in lanes(a, from_bits) + lanes(b, from_bits):
                v = signed(value, from_bits) if is_signed else value
                if is_signed:
                    v = clamp(v, -(1 << (to_bits - 1)), (1 << (to_bits - 1)) - 1)
                else:
                    v = clamp(signed(value, from_bits), 0, (1 << to_bits) - 1)
                out.append(v)
            self.xmm[reg] = pack(out, to_bits)
            return None
        shifts = {0xD1: (16, 2), 0xD2: (32, 2), 0xD3: (64, 2),
                  0xE1: (16, 4), 0xE2: (32, 4),
                  0xF1: (16, 6), 0xF2: (32, 6), 0xF3: (64, 6)}
        if opcode in shifts:
            bits, kind = shifts[opcode]
            count = b & MASK64
            out = []
            for lane in lanes(a, bits):
                if kind == 2:
                    out.append(lane >> count if count < bits else 0)
                elif kind == 4:
                    out.append(signed(lane, bits) >> min(count, bits - 1)
                               if count < bits else
                               -1 if signed(lane, bits) < 0 else 0)
                else:
                    out.append(lane << count if count < bits else 0)
            self.xmm[reg] = pack(out, bits)
            return None
        lane_ops = {}
        for bits, add, sub, eq, gt in ((8, 0xFC, 0xF8, 0x74, 0x64),
                                       (16, 0xFD, 0xF9, 0x75, 0x65),
                                       (32, 0xFE, 0xFA, 0x76, 0x66),
                                       (64, 0xD4, 0xFB, None, None)):
            lane_ops[add] = (bits, lambda x, y, bits=bits: x + y)
            lane_ops[sub] = (bits, lambda x, y, bits=bits: x - y)
            if eq is not None:
                lane_ops[eq] = (bits, lambda x, y, bits=bits:
                                (1 << bits) - 1 if x == y else 0)
                lane_ops[gt] = (bits, lambda x, y, bits=bits:
                                (1 << bits) - 1
                                if signed(x, bits) > signed(y, bits) else 0)
        lane_ops.update({
            0xEC: (8, lambda x, y: clamp(signed(x, 8) + signed(y, 8), -128, 127)),
            0xED: (16, lambda x, y: clamp(signed(x, 16) + signed(y, 16),
                                          -32768, 32767)),
            0xDC: (8, lambda x, y: clamp(x + y, 0, 255)),
            0xDD: (16, lambda x, y: clamp(x + y, 0, 65535)),
            0xE8: (8, lambda x, y: clamp(signed(x, 8) - signed(y, 8), -128, 127)),
            0xE9: (16, lambda x, y: clamp(signed(x, 16) - signed(y, 16),
                                          -32768, 32767)),
            0xD8: (8, lambda x, y: clamp(x - y, 0, 255)),
            0xD9: (16, lambda x, y: clamp(x - y, 0, 65535)),
            0xD5: (16, lambda x, y: signed(x, 16) * signed(y, 16)),
            0xE5: (16, lambda x, y: (signed(x, 16) * signed(y, 16)) >> 16),
            0xE4: (16, lambda x, y: (x * y) >> 16),
            0xDA: (8, lambda x, y: min(x, y)),
            0xDE: (8, lambda x, y: max(x, y)),
            0xEA: (16, lambda x, y: min(signed(x, 16), signed(y, 16))),
            0xEE: (16, lambda x, y: max(signed(x, 16), signed(y, 16))),
            0xE0: (8, lambda x, y: (x + y + 1) >> 1),
            0xE3: (16, lambda x, y: (x + y + 1) >> 1),
        })
        if opcode in lane_ops:
            bits, fn = lane_ops[opcode]
            self.xmm[reg] = pack([fn(x, y) for x, y in
                                  zip(lanes(a, bits), lanes(b, bits))], bits)
            return None
        if opcode == 0xF4:                        # pmuludq
            out = [(x & 0xFFFFFFFF) * (y & 0xFFFFFFFF)
                   for x, y in zip(lanes(a, 64), lanes(b, 64))]
            self.xmm[reg] = pack(out, 64)
            return None
        if opcode == 0xF5:                        # pmaddwd
            left, right = lanes(a, 16), lanes(b, 16)
            out = [signed(left[i], 16) * signed(right[i], 16) +
                   signed(left[i + 1], 16) * signed(right[i + 1], 16)
                   for i in range(0, 8, 2)]
            self.xmm[reg] = pack(out, 32)
            return None
        if opcode == 0xF6:                        # psadbw
            out = []
            for half in (0, 8):
                total = sum(abs(x - y) for x, y in
                            zip(lanes(a, 8)[half:half + 8],
                                lanes(b, 8)[half:half + 8]))
                out += [total, 0]
            self.xmm[reg] = pack(out, 16)
            return None
        raise Blocked("instruction", "sse %#04x" % opcode, start)


# -- whitelisted fake answers -------------------------------------------------
# Each handler gets (vm, args) and returns rax. None of them touches the
# host filesystem, network, or process table; anything identity-shaped is
# "not there" unless the VM's caller supplied it explicitly.

def _imp_malloc(vm, args):
    return vm.alloc(args[0])


def _imp_calloc(vm, args):
    total = args[0] * args[1]
    if total > vm.max_memory:
        return 0
    addr = vm.alloc(total)
    if addr:
        vm.write(addr, b"\0" * total)
    return addr


def _imp_realloc(vm, args):
    addr, size = args[0], args[1]
    if not addr:
        return vm.alloc(size)
    if size == 0:
        return 0
    new = vm.alloc(size)
    if new:
        old = vm._allocs.get(addr, 0)
        vm.write(new, vm.read(addr, min(old, size)))
    return new


def _imp_free(vm, args):
    vm._allocs.pop(args[0], None)
    return 0


def _imp_memset(vm, args):
    addr, value, size = args[0], args[1] & 0xFF, args[2]
    if size > vm.max_memory:
        raise MemoryFault(addr, "memset past the memory cap")
    vm._count(size // 64 + 1)
    vm.write(addr, bytes([value]) * size)
    return addr


def _imp_memcpy(vm, args):
    dst, src, size = args[0], args[1], args[2]
    vm._count(size // 64 + 1)
    vm.write(dst, vm.read(src, size))
    return dst


def _imp_memmove(vm, args):
    return _imp_memcpy(vm, args)          # read() copies first: overlap-safe


def _imp_memcmp(vm, args):
    a = vm.read(args[0], args[2])
    b = vm.read(args[1], args[2])
    return (a > b) - (a < b)


def _imp_strlen(vm, args):
    return len(vm.read_cstr(args[0], cap=1 << 20))


def _imp_strcpy(vm, args):
    data = vm.read_cstr(args[1], cap=1 << 20)
    vm.write(args[0], data + b"\0")
    return args[0]


def _imp_strncpy(vm, args):
    raw = vm.read(args[1], args[2])
    end = raw.find(b"\0")
    data = raw if end < 0 else raw[:end]
    vm.write(args[0], data + b"\0" * (args[2] - len(data)))
    return args[0]


def _imp_strcmp(vm, args):
    a, b = vm.read_cstr(args[0]), vm.read_cstr(args[1])
    return (a > b) - (a < b)


def _imp_exit(vm, args):
    raise GuestExit(args[0] & 0xFF)


def _imp_abort(vm, args):
    raise GuestExit(134)


def _imp_errno(vm, args):
    return ERRNO_ADDR


def _imp_getpid(vm, args):
    return 4242                            # a fixed fake, not the host pid


def _imp_time(vm, args):
    now = int(time.time())
    if args[0]:
        vm.write(args[0], struct.pack("<q", now))
    return now


def _imp_gettimeofday(vm, args):
    if args[0]:
        now = time.time()
        vm.write(args[0], struct.pack("<qq", int(now), int((now % 1) * 1e6)))
    return 0


def _imp_clock_gettime(vm, args):
    if args[1]:
        now = time.time()
        vm.write(args[1], struct.pack("<qq", int(now), int((now % 1) * 1e9)))
    return 0


def _imp_arc4random_buf(vm, args):
    vm.write(args[0], vm.rng(args[1]))
    return 0


def _imp_sysctlbyname(vm, args):
    """Identity-shaped: only what the caller explicitly supplied."""
    name = vm.read_cstr(args[0]).decode("utf-8", "replace")
    answer = vm.sysctl_answers.get(name)
    if answer is None:
        vm.set_errno(2)                    # ENOENT
        return MASK64                      # -1
    if isinstance(answer, str):
        answer = answer.encode() + b"\0"
    if args[2]:
        cap = struct.unpack("<Q", vm.read(args[2], 8))[0]
        vm.write(args[2], struct.pack("<Q", len(answer)))
        if args[1]:
            if cap < len(answer):
                vm.set_errno(12)            # ENOMEM: size needed is in *lenp
                return MASK64
            vm.write(args[1], answer)
    return 0


def _imp_getenv(vm, args):
    name = vm.read_cstr(args[0]).decode("utf-8", "replace")
    value = vm.env.get(name)
    if value is None:
        return 0
    addr = vm.alloc(len(value) + 1)
    if addr:
        vm.write(addr, value.encode() + b"\0")
    return addr


def _imp_write(vm, args):
    """write(fd, buf, n): counted, discarded. Contents are never logged
    or shown -- guest output may be identity data."""
    vm.read(args[1], args[2])              # still bounds-checked
    return args[2]


def _imp_pthread_self(vm, args):
    return 1


def _imp_pthread_mutex_lock(vm, args):
    return 0                               # single-threaded guest


def _imp_zero(vm, args):
    return 0


def _imp_getuid(vm, args):
    return 501                             # a fixed fake, not the host uid


def _imp_gethostuuid(vm, args):
    vm.write(args[0], vm.host_uuid[:16].ljust(16, b"\0"))
    return 0


def _imp_umask(vm, args):
    old, vm._umask = vm._umask, args[0] & 0o7777
    return old


def _imp_open(vm, args):
    path = vm.read_cstr(args[0]).decode("utf-8", "replace")
    flags = args[1]
    if path in vm.dirs:
        vm.set_errno(21)                   # EISDIR
        return MASK64
    if path not in vm.files:
        if not flags & 0x0200:             # O_CREAT
            vm.set_errno(2)                # ENOENT
            return MASK64
        parent = path.rsplit("/", 1)[0] or "/"
        if parent not in vm.dirs:
            vm.set_errno(2)
            return MASK64
        vm.files[path] = bytearray()
    if flags & 0x0400:                     # O_TRUNC
        vm.files[path] = bytearray()
    fd = vm._next_fd
    vm._next_fd += 1
    vm._fds[fd] = [path, len(vm.files[path]) if flags & 0x0008 else 0]
    return fd


def _imp_read(vm, args):
    entry = vm._fds.get(args[0])
    if entry is None:
        vm.set_errno(9)                    # EBADF
        return MASK64
    path, offset = entry
    data = bytes(vm.files[path][offset:offset + args[2]])
    if data:
        vm.write(args[1], data)
    entry[1] += len(data)
    return len(data)


def _imp_write_file(vm, args):
    entry = vm._fds.get(args[0])
    if entry is None:
        return _imp_write(vm, args)        # stdout/stderr: counted, dropped
    path, offset = entry
    data = vm.read(args[1], args[2])
    buf = vm.files[path]
    if offset > len(buf):
        buf.extend(b"\0" * (offset - len(buf)))
    buf[offset:offset + len(data)] = data
    entry[1] = offset + len(data)
    return len(data)


def _imp_close(vm, args):
    vm._fds.pop(args[0], None)
    return 0


def _imp_unlink(vm, args):
    path = vm.read_cstr(args[0]).decode("utf-8", "replace")
    if vm.files.pop(path, None) is None:
        vm.set_errno(2)
        return MASK64
    return 0


def _imp_stat(vm, args, path_at=0):
    """lstat/stat(path, buf) / fstat(fd, buf): Darwin struct stat
    (INODE64) -- st_dev 0, st_mode 4, st_nlink 6, st_ino 8, st_uid 16,
    st_gid 20, st_rdev 24, times 32..64, st_size 96, st_blocks 104,
    st_blksize 112."""
    directory = False
    if path_at is None:
        entry = vm._fds.get(args[0])
        if entry is None:
            vm.set_errno(9)
            return MASK64
        path = entry[0]
        size = len(vm.files[path])
    else:
        path = vm.read_cstr(args[path_at]).decode("utf-8", "replace")
        if path in vm.dirs:
            directory, size = True, 0
        elif path in vm.files:
            size = len(vm.files[path])
        else:
            vm.set_errno(2)
            return MASK64
    vm.write(args[1], b"\0" * 144)
    mode = 0o40755 if directory else 0o100600
    ino = 2 + (sum(path.encode()) % 100000)
    vm.write(args[1], struct.pack("<iHHQIIi", 1, mode,
                                  2 if directory else 1, ino, 501, 20, 0))
    now = int(time.time())
    for at in (32, 48, 64, 80):             # atime/mtime/ctime/birthtime
        vm.write(args[1] + at, struct.pack("<qq", now, 0))
    vm.write(args[1] + 96, struct.pack("<q", size))
    vm.write(args[1] + 104, struct.pack("<q", (size + 511) // 512))
    vm.write(args[1] + 112, struct.pack("<i", 4096))
    return 0


def _imp_ftruncate(vm, args):
    entry = vm._fds.get(args[0])
    if entry is None:
        vm.set_errno(9)
        return MASK64
    buf = vm.files[entry[0]]
    if args[1] < len(buf):
        del buf[args[1]:]
    else:
        buf.extend(b"\0" * (args[1] - len(buf)))
    return 0


def _imp_cf_object(vm, args):
    """A fake CoreFoundation object: one heap cell, never dereferenced
    by the host; CFRelease and friends answer zero."""
    return vm.alloc(64) or 0


def _imp_mkdir(vm, args):
    path = vm.read_cstr(args[0]).decode("utf-8", "replace")
    if path in vm.dirs or path in vm.files:
        vm.set_errno(17)                   # EEXIST
        return MASK64
    parent = path.rsplit("/", 1)[0] or "/"
    if parent not in vm.dirs:
        vm.set_errno(2)
        return MASK64
    vm.dirs.add(path)
    return 0


def _imp_chmod(vm, args):
    path = vm.read_cstr(args[0]).decode("utf-8", "replace")
    if path in vm.files or path in vm.dirs:
        return 0
    vm.set_errno(2)
    return MASK64


def _imp_objc_msg_send(vm, args):
    """Only the NSProcessInfo questions CoreADI asks. The selector is a
    plain C string pointer in this image. Unknown selectors answer 0,
    which is also what messaging nil does."""
    receiver, selector = args[0], args[1]
    if not receiver:
        return 0
    try:
        sel = vm.read_cstr(selector, cap=128).decode("utf-8", "replace")
    except VMError:
        return 0
    if sel == "processInfo":
        if not vm._process_info:
            vm._process_info = vm.alloc(64)
            vm.objects[vm._process_info] = ("processInfo", None)
        return vm._process_info
    if sel == "operatingSystem":
        return 5                           # NSMACHOperatingSystem
    if sel == "isOperatingSystemAtLeastVersion:":
        return 1
    return 0


def _data_marker(vm, name):
    for marker, symbol in vm.data_values.items():
        if symbol == name:
            return marker
    cell = vm.address_for(name)      # creates the cell + marker
    return struct.unpack("<Q", vm.read(cell, 8))[0]


def _imp_cf_url_create(vm, args):
    """CFURLCreateFromFileSystemRepresentation(alloc, path, len, isDir):
    remember which path this fake URL stands for."""
    length = min(args[2], 4096)
    try:
        path = vm.read(args[1], length).decode("utf-8", "replace")
    except VMError:
        path = ""
    obj = vm.alloc(64)
    if obj:
        vm.objects[obj] = ("url", path)
    return obj


def _imp_cf_url_copy_property(vm, args):
    """CFURLCopyResourcePropertyForKey(url, key, out, error). The key is
    the data-import marker the guest loaded; answer by key identity."""
    url, key, out = args[0], args[1], args[2]
    if not out:
        return 0
    key_name = vm.data_values.get(key)
    if key_name is None and key in vm.objects:
        key_name = vm.objects[key][1]
    path = vm.objects.get(url, (None, ""))[1] or ""
    if key_name == "kCFURLIsDirectoryKey":
        marker = _data_marker(vm, "kCFBooleanTrue" if path in vm.dirs
                              else "kCFBooleanFalse")
        vm.write(out, struct.pack("<Q", marker))
        return 1
    if key_name == "kCFURLIsHiddenKey":
        vm.write(out, struct.pack("<Q", _data_marker(vm, "kCFBooleanFalse")))
        return 1
    if key_name in ("kCFURLFileSecurityKey", "kCFURLTypeIdentifierKey"):
        obj = vm.alloc(64)
        if obj:
            vm.objects[obj] = ("property", key_name)
        vm.write(out, struct.pack("<Q", obj))
        return 1
    return 0


def _imp_one(vm, args):
    return 1


def _imp_fcntl(vm, args):
    """fcntl(fd, cmd, ...): F_GETPATH (50) writes the fd's path into
    the caller's MAXPATHLEN buffer; CoreADI asks it for its lock file
    and reads the buffer afterwards, so answering 0 without writing
    leaves stale stack bytes where a path should be."""
    if args[1] == 50:                       # F_GETPATH
        entry = vm._fds.get(args[0])
        if entry is None:
            vm.set_errno(9)                 # EBADF
            return MASK64
        path = entry[0].encode()[:1023]
        vm.write(args[2], path + b"\0" * (1024 - len(path)))
    return 0


def _imp_statfs(vm, args):
    """statfs(path, buf): a plausible local APFS volume. All-zero
    fields read as a filesystem with no type, no space and no mount
    point, which is not a machine CoreADI would provision on."""
    buf = bytearray(2168)
    struct.pack_into("<IiQQQQQ", buf, 0, 4096, 4096,
                     1 << 22, 1 << 21, 1 << 21, 1 << 20, 1 << 20)
    struct.pack_into("<I", buf, 60, 0x1A)   # f_type
    struct.pack_into("<I", buf, 64, 0x1000)  # f_flags: MNT_LOCAL
    buf[72:77] = b"apfs\0"
    buf[88:90] = b"/\0"
    buf[1112:1124] = b"/dev/disk1s1"
    vm.write(args[1], bytes(buf))
    return 0


_IMPORTS = {
    "malloc": _imp_malloc, "calloc": _imp_calloc, "realloc": _imp_realloc,
    "free": _imp_free, "memset": _imp_memset, "memcpy": _imp_memcpy,
    "memmove": _imp_memmove, "memcmp": _imp_memcmp, "strlen": _imp_strlen,
    "strcpy": _imp_strcpy, "strncpy": _imp_strncpy, "strcmp": _imp_strcmp,
    "exit": _imp_exit, "_exit": _imp_exit, "abort": _imp_abort,
    "__error": _imp_errno, "getpid": _imp_getpid, "time": _imp_time,
    "gettimeofday": _imp_gettimeofday, "clock_gettime": _imp_clock_gettime,
    "arc4random_buf": _imp_arc4random_buf,
    "arc4random": lambda vm, a: int.from_bytes(vm.rng(4), "little"),
    "sysctlbyname": _imp_sysctlbyname, "getenv": _imp_getenv,
    "write": _imp_write_file, "read": _imp_read, "open": _imp_open,
    "close": _imp_close, "unlink": _imp_unlink, "ftruncate": _imp_ftruncate,
    "lstat$INODE64": _imp_stat, "stat$INODE64": _imp_stat,
    "fstat$INODE64": lambda vm, a: _imp_stat(vm, a, path_at=None),
    "statfs$INODE64": _imp_statfs,
    "mkdir": _imp_mkdir, "chmod": _imp_chmod, "fchmod": _imp_zero,
    "lockf": _imp_zero, "fcntl": _imp_fcntl, "notify_post": _imp_zero,
    "getuid": _imp_getuid, "gethostuuid": _imp_gethostuuid,
    "umask": _imp_umask,
    "CFRelease": _imp_zero, "CFErrorGetCode": _imp_zero,
    "CFErrorGetDomain": _imp_cf_object,
    "CFURLCreateFromFileSystemRepresentation": _imp_cf_url_create,
    "CFURLCopyResourcePropertyForKey": _imp_cf_url_copy_property,
    "CFURLSetResourcePropertyForKey": _imp_one,
    "CFFileSecuritySetMode": _imp_one,
    "CSBackupIsItemExcluded": _imp_zero,
    "CSBackupSetItemExcluded": _imp_one,
    "objc_msgSend": _imp_objc_msg_send,
    "NSVersionOfRunTimeLibrary": lambda vm, a: 0x00010000,  # int32 current_version
    "pthread_rwlock_init": _imp_zero, "pthread_rwlock_destroy": _imp_zero,
    "pthread_rwlock_rdlock": _imp_zero, "pthread_rwlock_wrlock": _imp_zero,
    "pthread_rwlock_unlock": _imp_zero,
    "pthread_self": _imp_pthread_self,
    "pthread_mutex_lock": _imp_pthread_mutex_lock,
    "pthread_mutex_unlock": _imp_pthread_mutex_lock,
    # The last two binds in the pinned slice: a stack-check failure
    # is a guest abort, and dyld_stub_binder should never be reached
    # (every lazy slot is bound at load) -- if it is, that is a
    # loader bug and stops loudly instead of answering fake.
    "__stack_chk_fail": _imp_abort,
}


def _sys_write(vm, args):
    return _imp_write_file(vm, args)


def _sys_read(vm, args):
    return 0                               # EOF: no host input for the guest


def _sys_exit(vm, args):
    raise GuestExit(args[0] & 0xFF)


def _sys_mmap(vm, args):
    """Anonymous private mmap only, from the capped heap."""
    _addr, size, _prot, flags = args[0], args[1], args[2], args[3]
    if not flags & 0x1000:                 # MAP_ANON
        return -22                         # EINVAL, BSD carry convention
    addr = vm.alloc(size, align=4096)
    return addr if addr else -12           # ENOMEM


def _sys_munmap(vm, args):
    return 0


def _sys_getpid(vm, args):
    return 4242


def _sys_gettimeofday(vm, args):
    return _imp_gettimeofday(vm, args)


def _sys_from_import(handler):
    """An import handler as a syscall: imports answer -1 with errno
    stored, syscalls answer -errno with carry set (_syscall)."""
    def run(vm, args):
        result = handler(vm, args)
        if result == MASK64:
            errno = struct.unpack("<i", vm.read(ERRNO_ADDR, 4))[0]
            return -(errno or 1)
        return result
    return run


def _sys_access(vm, args):
    path = vm.read_cstr(args[0]).decode("utf-8", "replace")
    return 0 if path in vm.files or path in vm.dirs else -2


def _sys_lseek(vm, args):
    entry = vm._fds.get(args[0])
    if entry is None:
        return -9                          # EBADF
    offset, whence = args[1], args[2]
    if offset >= 1 << 63:
        offset -= 1 << 64
    base = 0 if whence == 0 else entry[1] if whence == 1 \
        else len(vm.files[entry[0]])
    entry[1] = max(0, base + offset)
    return entry[1]


_BSD = 0x2000000
_SYSCALLS = {
    _BSD + 1: _sys_exit,                   # exit
    _BSD + 3: _sys_from_import(_imp_read),  # read (virtual files)
    _BSD + 4: _sys_write,                  # write
    _BSD + 5: _sys_from_import(_imp_open),  # open
    _BSD + 6: _sys_from_import(_imp_close),  # close
    _BSD + 10: _sys_from_import(_imp_unlink),  # unlink
    _BSD + 15: _sys_from_import(_imp_chmod),  # chmod
    _BSD + 20: _sys_getpid,                # getpid
    _BSD + 24: lambda vm, a: 501,          # getuid
    _BSD + 25: lambda vm, a: 501,          # geteuid
    _BSD + 33: _sys_access,                # access
    _BSD + 39: lambda vm, a: 4242,         # getpgrp
    _BSD + 43: lambda vm, a: 20,           # getegid
    _BSD + 47: lambda vm, a: 20,           # getgid
    _BSD + 54: lambda vm, a: -25,          # ioctl: ENOTTY, no terminal
    _BSD + 73: _sys_munmap,                # munmap
    _BSD + 74: lambda vm, a: 0,            # mprotect: permissions stay fake
    _BSD + 92: _sys_from_import(_imp_fcntl),  # fcntl
    _BSD + 116: _sys_gettimeofday,         # gettimeofday
    _BSD + 136: _sys_from_import(_imp_mkdir),  # mkdir
    _BSD + 137: lambda vm, a: -2,          # rmdir: dirs are structural
    _BSD + 188: _sys_from_import(_imp_stat),  # stat
    _BSD + 189: _sys_from_import(
        lambda vm, a: _imp_stat(vm, a, path_at=None)),  # fstat
    _BSD + 190: _sys_from_import(_imp_stat),  # lstat
    _BSD + 197: _sys_mmap,                 # mmap
    _BSD + 199: _sys_lseek,                # lseek
    _BSD + 200: lambda vm, a: -2,          # truncate: no such path answer
    _BSD + 201: _sys_from_import(_imp_ftruncate),  # ftruncate
    _BSD + 202: lambda vm, a: -2,          # sysctl: nothing supplied, ENOENT
    _BSD + 157: _sys_from_import(_imp_statfs),  # statfs
    _BSD + 338: _sys_from_import(_imp_statfs),  # statfs64
}

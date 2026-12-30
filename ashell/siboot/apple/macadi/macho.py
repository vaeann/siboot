"""A bounds-checked reader for 64-bit x86-64 Mach-O files.

Written from the Mach-O format itself (mach-o/loader.h, mach-o/nlist.h);
no third-party parser is copied or needed. It answers only what the
emulator in vm.py asks: segments and sections to map, where execution
starts, the symbol table, the indirect-symbol slots lazy binding would
fill, and the libraries named. It does not verify code signatures, apply
relocations or chained fixups, or decrypt anything -- a real ADI library
that needs those will not load correctly, and vm.py says so rather than
guessing.

Every offset from the file is checked against the file's length and
against plain caps, so a truncated or hostile file is refused with
MachOError instead of being followed.
"""

import struct
from dataclasses import dataclass, field

MH_MAGIC_64 = 0xFEEDFACF          # thin 64-bit, little-endian as stored
FAT_MAGIC = 0xCAFEBABE            # fat, big-endian as stored
FAT_MAGIC_64 = 0xCAFEBABF
CPU_X86_64 = 0x01000007
CPU_ARM64 = 0x0100000C

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_UUID = 0x1B
LC_UNIXTHREAD = 0x5
LC_MAIN = 0x80000028
LC_BUILD_VERSION = 0x32
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
_DYLIB_COMMANDS = (LC_LOAD_DYLIB, LC_ID_DYLIB, LC_LOAD_WEAK_DYLIB,
                   LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB)

MH_EXECUTE, MH_DYLIB, MH_BUNDLE = 2, 6, 8

# Section types (low byte of section flags) the emulator cares about.
S_LAZY_SYMBOL_POINTERS = 0x7
S_NON_LAZY_SYMBOL_POINTERS = 0x6
S_SYMBOL_STUBS = 0x8
S_ZEROFILL = 0x1
S_THREAD_LOCAL_ZEROFILL = 0x12

VM_PROT_READ, VM_PROT_WRITE, VM_PROT_EXECUTE = 1, 2, 4

MAX_FILE = 256 * 1024 * 1024
MAX_COMMANDS = 1024
MAX_SEGMENTS = 128
MAX_SECTIONS = 4096
MAX_SYMBOLS = 1_000_000
MAX_INDIRECT = 1_000_000


class MachOError(ValueError):
    """The bytes are not a Mach-O this reader will touch, and why."""


@dataclass
class Section:
    name: str
    segment: str
    addr: int
    size: int
    offset: int
    flags: int
    reserved1: int = 0        # indirect-symbol index for pointer/stub sections
    reserved2: int = 0        # stub size for S_SYMBOL_STUBS

    @property
    def type(self):
        return self.flags & 0xFF

    @property
    def zerofill(self):
        return self.type in (S_ZEROFILL, S_THREAD_LOCAL_ZEROFILL)


@dataclass
class Segment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    maxprot: int
    initprot: int
    sections: list = field(default_factory=list)

    def holds(self, addr, size=1):
        return self.vmaddr <= addr and addr + size <= self.vmaddr + self.vmsize


@dataclass
class Symbol:
    name: str
    type: int
    sect: int                 # 1-based section index, 0 = none
    desc: int
    value: int                # address when defined, 0 when undefined

    @property
    def undefined(self):
        return (self.type & 0x0E) == 0 and self.value == 0

    @property
    def external(self):
        return bool(self.type & 0x01)


@dataclass
class MachO:
    data: bytes               # the thin slice, when the file was fat
    filetype: int
    flags: int
    segments: list = field(default_factory=list)
    sections: list = field(default_factory=list)   # flat, in file order
    symbols: list = field(default_factory=list)
    indirect: list = field(default_factory=list)   # symbol indices, dysymtab
    dylibs: list = field(default_factory=list)
    uuid: bytes = b""
    entry_fileoff: int = None  # LC_MAIN, an offset into the file
    thread_rip: int = None     # LC_UNIXTHREAD x86-64 state
    slide_base: int = 0        # vmaddr of the first segment (usually __TEXT)
    rebases: list = field(default_factory=list)  # vmaddrs dyld slides
    binds: list = field(default_factory=list)    # (vmaddr, name, addend)

    # -- lookups ---------------------------------------------------------
    def segment(self, name):
        return next((s for s in self.segments if s.name == name), None)

    def section(self, segment, name):
        return next((s for s in self.sections
                     if s.segment == segment and s.name == name), None)

    def symbol(self, name):
        """A defined symbol by name (with or without the leading _)."""
        for want in (name, "_" + name.lstrip("_")):
            for sym in self.symbols:
                if sym.name == want and not sym.undefined:
                    return sym
        return None

    def undefined_symbols(self):
        return [s.name for s in self.symbols if s.undefined and s.name]

    def entry(self):
        """Where execution starts, as a vmaddr, or None.

        LC_MAIN names a file offset, which lands in __TEXT; LC_UNIXTHREAD
        carries a ready-made rip. A dylib has neither -- its caller names
        an exported symbol instead (vm.VM.call_symbol)."""
        if self.thread_rip:
            return self.thread_rip
        if self.entry_fileoff is None:
            return None
        for seg in self.segments:
            if seg.fileoff <= self.entry_fileoff < seg.fileoff + seg.filesize:
                return seg.vmaddr + (self.entry_fileoff - seg.fileoff)
        raise MachOError("LC_MAIN entry offset %#x is in no segment" % self.entry_fileoff)

    def fileoff_of(self, addr):
        for seg in self.segments:
            if seg.holds(addr) and addr - seg.vmaddr < seg.filesize:
                return seg.fileoff + (addr - seg.vmaddr)
        return None

    def read_at(self, addr, size):
        off = self.fileoff_of(addr)
        if off is None or off + size > len(self.data):
            raise MachOError("no file bytes at %#x" % addr)
        return self.data[off:off + size]

    def indirect_slots(self):
        """[(slot vmaddr, symbol name)] for lazy/non-lazy pointer sections:
        the slots dyld would fill with an imported function's address.
        The emulator fills them with its own stub addresses. Stub sections
        are code (jmp through the slot), so they are not listed."""
        out = []
        for sec in self.sections:
            if sec.type not in (S_LAZY_SYMBOL_POINTERS, S_NON_LAZY_SYMBOL_POINTERS):
                continue
            stride = 8
            count = sec.size // stride
            for i in range(count):
                idx = sec.reserved1 + i
                if idx >= len(self.indirect):
                    break
                sym_idx = self.indirect[idx]
                if sym_idx < len(self.symbols):
                    out.append((sec.addr + i * stride, self.symbols[sym_idx].name))
        return out


def _name(raw):
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace")


def _thin(data):
    """The x86-64 slice of a fat file, or the file itself when thin."""
    if len(data) < 4:
        raise MachOError("too short to be a Mach-O")
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
        if len(data) < 8:
            raise MachOError("truncated fat header")
        count = struct.unpack_from(">I", data, 4)[0]
        if count > 64:
            raise MachOError("fat file claims %d slices" % count)
        wide = magic_be == FAT_MAGIC_64
        step = 32 if wide else 20
        for i in range(count):
            at = 8 + i * step
            if at + step > len(data):
                raise MachOError("truncated fat slice table")
            cpu = struct.unpack_from(">I", data, at)[0]
            if wide:
                off, size = struct.unpack_from(">QQ", data, at + 8)
            else:
                off, size = struct.unpack_from(">II", data, at + 8)
            if cpu == CPU_X86_64:
                if off + size > len(data):
                    raise MachOError("x86-64 slice runs past the file")
                return data[off:off + size]
        raise MachOError("fat file has no x86-64 slice (this emulator is x86-64 only)")
    return data


def parse(data):
    """Parse bytes into a MachO, or raise MachOError saying why not."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise MachOError("Mach-O input must be bytes")
    if len(data) > MAX_FILE:
        raise MachOError("file over the %d-byte cap" % MAX_FILE)
    data = _thin(bytes(data))
    if len(data) < 32:
        raise MachOError("truncated Mach-O header")
    magic, cpu, _sub, filetype, ncmds, sizeofcmds, flags, _res = \
        struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        raise MachOError("not a 64-bit little-endian Mach-O (magic %#x)" % magic)
    if cpu != CPU_X86_64:
        raise MachOError("cpu type %#x is not x86-64; this emulator runs x86-64 only" % cpu)
    if ncmds > MAX_COMMANDS:
        raise MachOError("%d load commands, over the cap" % ncmds)
    if 32 + sizeofcmds > len(data):
        raise MachOError("load commands run past the file")

    macho = MachO(data=data, filetype=filetype, flags=flags)
    symtab = dysymtab = dyld_info = None
    at, end = 32, 32 + sizeofcmds
    for _ in range(ncmds):
        if at + 8 > end:
            raise MachOError("truncated load command")
        cmd, size = struct.unpack_from("<II", data, at)
        if size < 8 or at + size > end:
            raise MachOError("load command %#x has a bad size %d" % (cmd, size))
        body = data[at:at + size]
        if cmd == LC_SEGMENT_64:
            _segment(macho, body)
        elif cmd == LC_MAIN:
            if size < 24:
                raise MachOError("short LC_MAIN")
            macho.entry_fileoff = struct.unpack_from("<Q", body, 8)[0]
        elif cmd == LC_UNIXTHREAD:
            macho.thread_rip = _thread_rip(body)
        elif cmd == LC_SYMTAB:
            if size < 24:
                raise MachOError("short LC_SYMTAB")
            symtab = struct.unpack_from("<IIII", body, 8)
        elif cmd == LC_DYSYMTAB:
            if size < 80:
                raise MachOError("short LC_DYSYMTAB")
            dysymtab = struct.unpack_from("<18I", body, 8)
        elif cmd == LC_UUID:
            macho.uuid = body[8:24]
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            if size < 48:
                raise MachOError("short LC_DYLD_INFO")
            dyld_info = struct.unpack_from("<10I", body, 8)
        elif cmd in _DYLIB_COMMANDS:
            if size >= 12:
                off = struct.unpack_from("<I", body, 8)[0]
                if 12 <= off < size:
                    macho.dylibs.append(_name(body[off:]))
        at += size

    if macho.segments:
        macho.slide_base = macho.segments[0].vmaddr
    if symtab:
        _symbols(macho, symtab)
    if dysymtab:
        _indirect(macho, dysymtab)
    if dyld_info:
        _dyld_fixups(macho, dyld_info)
    return macho


def _segment(macho, body):
    if len(body) < 72:
        raise MachOError("short LC_SEGMENT_64")
    if len(macho.segments) >= MAX_SEGMENTS:
        raise MachOError("too many segments")
    name = _name(body[8:24])
    vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", body, 24)
    maxprot, initprot, nsects = struct.unpack_from("<III", body, 56)
    if filesize > vmsize:
        raise MachOError("segment %s: filesize over vmsize" % name)
    if filesize and fileoff + filesize > len(macho.data):
        raise MachOError("segment %s runs past the file" % name)
    if len(body) < 72 + nsects * 80:
        raise MachOError("segment %s: sections run past the command" % name)
    if len(macho.sections) + nsects > MAX_SECTIONS:
        raise MachOError("too many sections")
    seg = Segment(name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot)
    for i in range(nsects):
        s = body[72 + i * 80:72 + (i + 1) * 80]
        addr, ssize = struct.unpack_from("<QQ", s, 32)
        offset, _align, _reloff, _nreloc, sflags, r1, r2 = \
            struct.unpack_from("<IIIIIII", s, 48)
        sec = Section(_name(s[0:16]), _name(s[16:32]) or name,
                      addr, ssize, offset, sflags, r1, r2)
        if not sec.zerofill and ssize and offset + ssize > len(macho.data):
            raise MachOError("section %s,%s runs past the file" % (sec.segment, sec.name))
        seg.sections.append(sec)
        macho.sections.append(sec)
    macho.segments.append(seg)


def _thread_rip(body):
    # LC_UNIXTHREAD: cmd, size, flavor, count, then the state. x86_THREAD_STATE64
    # is flavor 4; rip is the 17th 64-bit register in it.
    if len(body) < 16:
        return None
    flavor, count = struct.unpack_from("<II", body, 8)
    if flavor != 4 or count < 42 or len(body) < 16 + 17 * 8:
        return None
    return struct.unpack_from("<Q", body, 16 + 16 * 8)[0]


def _symbols(macho, symtab):
    symoff, nsyms, stroff, strsize = symtab
    if nsyms > MAX_SYMBOLS:
        raise MachOError("%d symbols, over the cap" % nsyms)
    if symoff + nsyms * 16 > len(macho.data) or stroff + strsize > len(macho.data):
        raise MachOError("symbol or string table runs past the file")
    strings = macho.data[stroff:stroff + strsize]
    for i in range(nsyms):
        strx, stype, sect, desc, value = struct.unpack_from(
            "<IBBhQ", macho.data, symoff + i * 16)
        name = ""
        if strx:
            if strx >= len(strings):
                raise MachOError("symbol %d name offset outside the string table" % i)
            name = _name(strings[strx:])
        macho.symbols.append(Symbol(name, stype, sect, desc, value))


def _indirect(macho, dysymtab):
    # dysymtab fields: ilocalsym nlocalsym iextdefsym nextdefsym iundefsym
    # nundefsym tocoff ntoc modtaboff nmodtab extrefsymoff nextrefsyms
    # indirectsymoff nindirectsyms extreloff nextrel locreloff nlocrel
    off, count = dysymtab[12], dysymtab[13]
    if count > MAX_INDIRECT:
        raise MachOError("%d indirect symbols, over the cap" % count)
    if off + count * 4 > len(macho.data):
        raise MachOError("indirect symbol table runs past the file")
    macho.indirect = list(struct.unpack_from("<%dI" % count, macho.data, off)) if count else []


def _uleb(stream, at):
    """One ULEB128 at `at`: (value, next offset). Bounded like the rest."""
    value = shift = 0
    while True:
        if at >= len(stream) or shift > 63:
            raise MachOError("dyld opcode stream runs past its end")
        byte = stream[at]
        at += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, at
        shift += 7


def _sleb(stream, at):
    value = shift = 0
    while True:
        if at >= len(stream) or shift > 63:
            raise MachOError("dyld opcode stream runs past its end")
        byte = stream[at]
        at += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                value -= 1 << shift
            return value, at


def _dyld_fixups(macho, info):
    """LC_DYLD_INFO opcode streams -> macho.rebases / macho.binds.

    Written from mach-o/fixup-chains.h's predecessor, the dyld-info
    opcode set in mach-o/loader.h: rebase/bind/weak-bind/lazy-bind
    streams name the pointers dyld would slide or fill with an imported
    symbol's address. Only 64-bit pointer fixups are accepted; anything
    else is refused rather than half-applied."""
    (rebase_off, rebase_size, bind_off, bind_size, weak_off, weak_size,
     lazy_off, lazy_size, _export_off, _export_size) = info

    def stream(off, size):
        if size == 0:
            return b""
        if off + size > len(macho.data):
            raise MachOError("dyld opcode stream runs past the file")
        return macho.data[off:off + size]

    def segment(index):
        if index >= len(macho.segments):
            raise MachOError("dyld fixup names segment %d" % index)
        return macho.segments[index]

    # -- rebase stream ---------------------------------------------------
    data, at = stream(rebase_off, rebase_size), 0
    seg, offset, fixup_type = None, 0, 1     # REBASE_TYPE_POINTER
    while at < len(data):
        op, imm = data[at] & 0xF0, data[at] & 0x0F
        at += 1
        if op == 0x00:                       # DONE
            break
        elif op == 0x10:                     # SET_TYPE_IMM
            fixup_type = imm
        elif op == 0x20:                     # SET_SEGMENT_AND_OFFSET_ULEB
            seg, (offset, at) = segment(imm), _uleb(data, at)
        elif op == 0x30:                     # ADD_ADDR_ULEB
            step, at = _uleb(data, at)
            offset += step
        elif op == 0x40:                     # ADD_ADDR_IMM_SCALED
            offset += imm * 8
        elif op in (0x50, 0x60, 0x70, 0x80):
            if seg is None or fixup_type != 1:
                raise MachOError("dyld rebase without segment/pointer type")
            if op == 0x50:                   # DO_REBASE_IMM_TIMES
                count, step = imm, 8
            elif op == 0x60:                 # DO_REBASE_ULEB_TIMES
                count, at = _uleb(data, at)
                step = 8
            elif op == 0x70:                 # DO_REBASE_ADD_ADDR_ULEB
                count, (step, at) = 1, _uleb(data, at)
                step += 8
            else:                            # DO_REBASE_ULEB_TIMES_SKIPPING_ULEB
                count, at = _uleb(data, at)
                skip, at = _uleb(data, at)
                step = skip + 8
            if count > MAX_INDIRECT:
                raise MachOError("dyld rebase count over the cap")
            for _ in range(count):
                macho.rebases.append(seg.vmaddr + offset)
                offset += step
        else:
            raise MachOError("unknown dyld rebase opcode %#x" % op)

    # -- bind / weak-bind / lazy-bind streams ----------------------------
    def binds(data, lazy=False):
        at, seg, offset, fixup_type = 0, None, 0, 1
        name, addend = None, 0
        while at < len(data):
            op, imm = data[at] & 0xF0, data[at] & 0x0F
            at += 1
            if op == 0x00:                   # DONE (lazy: next entry)
                if not lazy:
                    break
                seg, name, addend = None, None, 0
            elif op in (0x10, 0x20, 0x30):   # SET_DYLIB_ORDINAL_*
                if op == 0x20:
                    _ord, at = _uleb(data, at)
            elif op == 0x40:                 # SET_SYMBOL_TRAILING_FLAGS_IMM
                end = data.find(b"\0", at)
                if end < 0:
                    raise MachOError("dyld bind symbol runs past its stream")
                name = _name(data[at:end])
                at = end + 1
            elif op == 0x50:                 # SET_TYPE_IMM
                fixup_type = imm
            elif op == 0x60:                 # SET_ADDEND_SLEB
                addend, at = _sleb(data, at)
            elif op == 0x70:                 # SET_SEGMENT_AND_OFFSET_ULEB
                seg, (offset, at) = segment(imm), _uleb(data, at)
            elif op == 0x80:                 # ADD_ADDR_ULEB (signed delta, wrapped)
                step, at = _uleb(data, at)
                offset += step - (1 << 64) if step >= 1 << 63 else step
            elif op in (0x90, 0xA0, 0xB0, 0xC0):
                if seg is None or name is None or fixup_type != 1:
                    raise MachOError("dyld bind without segment/symbol/pointer type")
                if op == 0x90:               # DO_BIND
                    count, step = 1, 8
                elif op == 0xA0:             # DO_BIND_ADD_ADDR_ULEB
                    count, (step, at) = 1, _uleb(data, at)
                    step += 8
                elif op == 0xB0:             # DO_BIND_ADD_ADDR_IMM_SCALED
                    count, step = 1, imm * 8 + 8
                else:                        # DO_BIND_ULEB_TIMES_SKIPPING_ULEB
                    count, at = _uleb(data, at)
                    skip, at = _uleb(data, at)
                    step = skip + 8
                if count > MAX_INDIRECT:
                    raise MachOError("dyld bind count over the cap")
                for _ in range(count):
                    macho.binds.append((seg.vmaddr + offset, name, addend))
                    offset += step
            elif op == 0xA0 and lazy:        # SET_SEGMENT_AND_OFFSET_ULEB (lazy form)
                seg, (offset, at) = segment(imm), _uleb(data, at)
            else:
                raise MachOError("unknown dyld bind opcode %#x" % op)

    binds(stream(bind_off, bind_size))
    binds(stream(weak_off, weak_size))
    binds(stream(lazy_off, lazy_size), lazy=True)

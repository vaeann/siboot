"""The macadi emulator prototype against synthetic code only.

A hand-built x86-64 Mach-O carries each snippet as _main; nothing here
loads a real Apple library, touches the network, or mints an identity.

    python3 -I tests/test_macadi_vm.py"""

import os
import struct
import sys
import threading
import unittest

# No helpers import: this test needs nothing but the stdlib, so it runs
# anywhere the interpreter does.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from siboot.apple.macadi import macho, vm  # noqa: E402

TEXT = 0x100000000
CODE = TEXT + 0x1000
DATA = TEXT + 0x4000
GOT = DATA


def build(code, cpu=0x01000007, base=TEXT):
    """A thin x86-64 Mach-O: __TEXT/__text holding `code` at CODE,
    __DATA with a lazy-pointer __got slot for _malloc and a __data
    section, LC_MAIN at the code, symbols _main/_malloc/_objc_msgSend."""
    strings = b"\0_main\0_malloc\0_objc_msgSend\0"
    strx = {"_main": 1, "_malloc": 7, "_objc_msgSend": 15}
    dylib = b"/usr/lib/libSystem.B.dylib\0"
    dylib_cmd = struct.pack("<IIIIII", 0xC, 24 + len(dylib) + 7 & ~7,
                            24, 0, 0, 0) + dylib
    dylib_cmd = dylib_cmd.ljust(struct.unpack_from("<I", dylib_cmd, 4)[0], b"\0")
    commands = b""

    def segment(name, vmaddr, vmsize, fileoff, filesize, prot, sections):
        out = struct.pack("<II16sQQQQIIII", 0x19, 72 + 80 * len(sections),
                          name, vmaddr, vmsize, fileoff, filesize,
                          7, prot, len(sections), 0)
        for sname, addr, size, offset, flags, r1 in sections:
            out += struct.pack("<16s16sQQIIIIIIII", sname, name, addr, size,
                               offset, 3, 0, 0, flags, r1, 0, 0)
        return out

    commands += segment(b"__TEXT", base, 0x4000, 0, 0x4000, 5,
                        [(b"__text", base + 0x1000, len(code), 0x1000, 0x80000400, 0)])
    commands += segment(b"__DATA", base + 0x4000, 0x1000, 0x4000, 0x1000, 3,
                        [(b"__got", base + 0x4000, 8, 0x4000, 7, 0),
                         (b"__data", base + 0x4100, 0x100, 0x4100, 0, 0)])
    commands += struct.pack("<IIQQ", 0x80000028, 24, 0x1000, 0)   # LC_MAIN
    symoff, stroff = 0x4200, 0x4300
    commands += struct.pack("<IIIIII", 0x2, 24, symoff, 3, stroff, len(strings))
    dysym = [0] * 18
    dysym[12], dysym[13] = 0x4280, 1                              # indirect: [_malloc]
    commands += struct.pack("<II18I", 0xB, 80, *dysym)
    commands += dylib_cmd
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, cpu, 3, 2,
                         6, len(commands), 0, 0)
    blob = bytearray(0x5000)
    blob[:32] = header
    blob[32:32 + len(commands)] = commands
    blob[0x1000:0x1000 + len(code)] = code
    for i, (name, stype, sect, value) in enumerate([
            ("_main", 0x0F, 1, base + 0x1000), ("_malloc", 0x01, 0, 0),
            ("_objc_msgSend", 0x01, 0, 0)]):
        struct.pack_into("<IBBhQ", blob, symoff + i * 16,
                         strx[name], stype, sect, 0, value)
    struct.pack_into("<I", blob, 0x4280, 1)
    blob[stroff:stroff + len(strings)] = strings
    return bytes(blob)


def run(code, args=(), **kw):
    machine = vm.VM(build(code), **kw)
    return machine, machine.run_entry(args)


def call_stub(machine, name):
    """Code that tail-calls an import stub with the args it was given."""
    return b"\x48\xb8" + struct.pack("<Q", machine.stub_for(name)) + b"\xff\xd0\xc3"


class MachOParsing(unittest.TestCase):
    def test_segments_sections_entry_symbols(self):
        image = macho.parse(build(b"\x31\xc0\xc3"))
        self.assertEqual([s.name for s in image.segments], ["__TEXT", "__DATA"])
        self.assertEqual(image.section("__TEXT", "__text").addr, CODE)
        self.assertEqual(image.section("__DATA", "__got").type, 7)
        self.assertEqual(image.entry(), CODE)
        self.assertEqual(image.symbol("main").value, CODE)
        self.assertEqual(image.undefined_symbols(), ["_malloc", "_objc_msgSend"])
        self.assertEqual(image.indirect_slots(), [(GOT, "_malloc")])
        self.assertEqual(image.dylibs, ["/usr/lib/libSystem.B.dylib"])

    def test_fat_picks_x86_64_slice(self):
        thin = build(b"\x31\xc0\xc3")
        fat = bytearray(struct.pack(">7I", 0xCAFEBABE, 1, 0x01000007, 3,
                                    0x4000, len(thin), 14))
        fat += b"\0" * (0x4000 - len(fat))
        self.assertEqual(macho.parse(bytes(fat) + thin).entry(), CODE)

    def test_rejects_wrong_cpu_truncation_and_garbage(self):
        with self.assertRaises(macho.MachOError):
            macho.parse(build(b"\xc3", cpu=0x0100000C))      # arm64
        with self.assertRaises(macho.MachOError):
            macho.parse(build(b"\xc3")[:40])
        with self.assertRaises(macho.MachOError):
            macho.parse(b"not a mach-o at all, honestly........")
        broken = bytearray(build(b"\xc3"))
        struct.pack_into("<Q", broken, 32 + 40, 0x999999)    # __TEXT filesize
        with self.assertRaises(macho.MachOError):
            macho.parse(bytes(broken))


class Instructions(unittest.TestCase):
    def check(self, code, args, want):
        _m, result = run(code, args)
        self.assertEqual(result.return_value, want, code.hex())

    def test_arithmetic_and_control_flow(self):
        # sum 1..n: xor eax,eax; test rdi,rdi; je done; loop: add rax,rdi;
        # dec rdi; jne loop; done: ret
        self.check(bytes.fromhex("31c04885ff74084801f848ffcf75f8c3"), (10,), 55)
        self.check(bytes.fromhex("31c04885ff74084801f848ffcf75f8c3"), (0,), 0)
        # call helper (inc rax), then double
        self.check(bytes.fromhex("4889f8e8040000004801c0c348ffc0c3"), (21,), 44)
        # signed compare + jcc
        code = bytes.fromhex("4839f77c06b801000000c3b8ffffffffc3")
        self.check(code, (3, 9), 0xFFFFFFFF)   # mov eax,-1 zero-extends
        self.check(code, (9, 3), 1)
        # imul imm, shl
        self.check(bytes.fromhex("89f869c003000000c1e002c3"), (7,), 84)
        # div / idiv remainder
        self.check(bytes.fromhex("4889f831d248f7f6c3"), (100, 7), 14)
        self.check(bytes.fromhex("4889f8489948f7fe4889d0c3"),
                   ((1 << 64) - 100, 7), (1 << 64) - 2)
        # push/pop, cmov, setcc+movzx
        self.check(bytes.fromhex("5758c3"), (12345,), 12345)
        cmov = bytes.fromhex("4885ffb801000000b9020000000f44c1c3")
        self.check(cmov, (0,), 2)
        self.check(cmov, (5,), 1)
        self.check(bytes.fromhex("4839f70f9cc00fb6c0c3"), (3, 9), 1)
        # high-byte registers and 32-bit zero-extension
        self.check(bytes.fromhex("b412b0340fb7c0c3"), (), 0x1234)
        self.check(bytes.fromhex("48c7c0ffffffffb805000000c3"), (), 5)
        # shifts and logic: (x >> 4) & 0xff ^ 0x5a
        self.check(bytes.fromhex("4889f848c1e8044825ff0000004883f05ac3"), (0x1234,), 0x23 ^ 0x5A)
        # lea rip-relative
        self.check(bytes.fromhex("488d0500000000c3"), (), CODE + 7)
        # sign-extended imm8 flags: add rax,-1 carries out iff rax != 0;
        # cmp rax,-1 borrows iff rax < 0xffff...ff. setc al; movzx eax,al
        add_neg = bytes.fromhex("4889f84883c0ff0f92c00fb6c0c3")
        self.check(add_neg, (0,), 0)
        self.check(add_neg, (1,), 1)
        cmp_neg = bytes.fromhex("4889f84883f8ff0f92c00fb6c0c3")
        self.check(cmp_neg, (0,), 1)
        self.check(cmp_neg, ((1 << 64) - 1,), 0)
        # test rax,-1 (imm32 sign-extended): a high bit alone is nonzero.
        # mov rax,rdi; test rax,-1; sete al; movzx eax,al; ret
        test_neg = bytes.fromhex("4889f848a9ffffffff0f94c00fb6c0c3")
        self.check(test_neg, (1 << 63,), 0)
        self.check(test_neg, (0,), 1)

    def test_memory_and_string_ops(self):
        machine = vm.VM(build(bytes.fromhex("488937488b07c3")))  # mov [rdi],rsi; mov rax,[rdi]
        cell = machine.alloc(8)
        self.assertEqual(machine.run_entry((cell, 0xDEADBEEF)).return_value, 0xDEADBEEF)
        self.assertEqual(struct.unpack("<Q", machine.read(cell, 8))[0], 0xDEADBEEF)
        # rep movsb
        machine2 = vm.VM(build(bytes.fromhex("4889d1fcf3a4c3")))
        src, dst = machine2.alloc(5), machine2.alloc(5)
        machine2.write(src, b"hello")
        machine2.run_entry((dst, src, 5))
        self.assertEqual(machine2.read(dst, 5), b"hello")
        # SSE move of 16 bytes
        machine3 = vm.VM(build(bytes.fromhex("0f10070f110631c0c3")))
        src, dst = machine3.alloc(16), machine3.alloc(16)
        machine3.write(src, bytes(range(16)))
        machine3.run_entry((src, dst))
        self.assertEqual(machine3.read(dst, 16), bytes(range(16)))

    def test_faults_and_unsupported(self):
        with self.assertRaises(vm.MemoryFault):       # mov rax,[0]
            run(bytes.fromhex("488b042500000000c3"))
        with self.assertRaises(vm.MemoryFault):       # write into __TEXT
            run(b"\x48\xc7\x05" + struct.pack("<i", -7) + struct.pack("<I", 1) + b"\xc3")
        with self.assertRaises(vm.Blocked) as caught:  # ud2
            run(bytes.fromhex("0f0b"))
        self.assertEqual(caught.exception.kind, "instruction")
        with self.assertRaises(vm.Blocked):           # divide by zero
            run(bytes.fromhex("4889f831d248f7f6c3"), (1, 0))


class ShiftCounts(unittest.TestCase):
    """Count masking: 6 bits for 64-bit operands, 5 bits otherwise,
    so 32 on a 32/16/8-bit operand is a no-op, not a full shift."""

    def test_32bit_count_masked_to_5_bits(self):
        # mov ecx,esi; mov eax,edi; shl eax,cl; ret
        code = bytes.fromhex("89f189f8d3e0c3")
        machine, result = run(code, (0x80000001, 33))   # masked to 1
        self.assertEqual(result.return_value, 2)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)                    # count 1: CF^SF
        # cmp edi,edi (ZF=1); mov rax,rdi; mov ecx,esi; shl eax,cl
        code = bytes.fromhex("39ff4889f889f1d3e0c3")
        machine, result = run(code, (0xFFFFFFFF12345678, 32))
        # Masked count 0: flags untouched, but the 32-bit write
        # still zero-extends rax.
        self.assertEqual(result.return_value, 0x12345678)
        self.assertTrue(machine.zf)
        self.assertFalse(machine.cf)
        # shr/sar/rol/ror by 32 are likewise no-ops; by 33, one place.
        machine, result = run(bytes.fromhex("89f189f8d3e8c3"),
                              (0x80000000, 33))         # shr eax,cl
        self.assertEqual(result.return_value, 0x40000000)
        self.assertFalse(machine.cf)
        self.assertTrue(machine.of)                    # old top bit
        machine, result = run(bytes.fromhex("39ff89f189f8d3f8c3"),
                              (0x80000000, 32))         # sar eax,cl
        self.assertEqual(result.return_value, 0x80000000)
        self.assertTrue(machine.zf)                    # preset, untouched
        machine, result = run(bytes.fromhex("89f189f8d3f8c3"),
                              (0x80000000, 31))         # sar eax,31
        self.assertEqual(result.return_value, 0xFFFFFFFF)
        self.assertFalse(machine.cf)   # last bit out is original bit 30
        self.assertTrue(machine.sf)
        machine, result = run(bytes.fromhex("89f189f8d3f8c3"),
                              (0xC0000000, 31))
        self.assertEqual(result.return_value, 0xFFFFFFFF)
        self.assertTrue(machine.cf)
        machine, result = run(bytes.fromhex("39ff89f189f8d3c0c3"),
                              (0x80000000, 33))         # rol eax,cl
        self.assertEqual(result.return_value, 1)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)
        machine, result = run(bytes.fromhex("89f189f8d3c8c3"), (1, 33))
        self.assertEqual(result.return_value, 0x80000000)   # ror eax,1
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)
        # Immediate form masks the same way; sal (/6) is shl.
        machine, result = run(bytes.fromhex("4889f8c1e020c3"),
                              (0xFFFFFFFF12345678,))    # shl eax,32
        self.assertEqual(result.return_value, 0x12345678)
        _m, result = run(bytes.fromhex("89f8c1f001c3"), (21,))
        self.assertEqual(result.return_value, 42)       # sal eax,1

    def test_64bit_count_masked_to_6_bits(self):
        # cmp edi,edi; mov rax,rdi; mov ecx,esi; shl rax,cl; ret
        code = bytes.fromhex("39ff4889f889f148d3e0c3")
        machine, result = run(code, ((1 << 63) | 1, 64))
        self.assertEqual(result.return_value, (1 << 63) | 1)
        self.assertTrue(machine.zf)                    # flags untouched
        machine, result = run(code, ((1 << 63) | 1, 65))
        self.assertEqual(result.return_value, 2)
        self.assertTrue(machine.cf)

    def test_16_and_8bit_counts_can_exceed_width(self):
        # mov rax,rdi; mov ecx,esi; shl ax,cl; ret
        code = bytes.fromhex("4889f889f166d3e0c3")
        value = 0x123456789ABCDEF0
        _m, result = run(code, (value, 32))             # masked to 0
        self.assertEqual(result.return_value, value)    # upper bits kept
        machine, result = run(code, (value, 17))        # past the width
        self.assertEqual(result.return_value, 0x123456789ABC0000)
        self.assertTrue(machine.zf)
        machine, result = run(code, (value, 1))
        self.assertEqual(result.return_value, 0x123456789ABCBDE0)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.sf)
        self.assertFalse(machine.of)                   # CF == SF
        # shr al,cl: 33 masks to 1, 32 to 0, 8 empties the byte.
        code = bytes.fromhex("4889f889f1d2e8c3")
        value = 0x123456789ABCDE81
        machine, result = run(code, (value, 33))
        self.assertEqual(result.return_value, 0x123456789ABCDE40)
        self.assertTrue(machine.cf)
        _m, result = run(code, (value, 32))
        self.assertEqual(result.return_value, value)
        machine, result = run(code, (value, 8))
        self.assertEqual(result.return_value, 0x123456789ABCDE00)
        self.assertTrue(machine.zf)
        # sar al,31 sign-fills; sar al,32 is a no-op.
        code = bytes.fromhex("4889f889f1d2f8c3")
        machine, result = run(code, (0x123456789ABCDE81, 31))
        self.assertEqual(result.return_value, 0x123456789ABCDEFF)
        self.assertTrue(machine.cf)
        _m, result = run(code, (0x123456789ABCDE81, 32))
        self.assertEqual(result.return_value, 0x123456789ABCDE81)
        # rol al by a nonzero multiple of 8: byte unchanged, CF is
        # still written, SF/ZF are not (cmp preset ZF=1).
        code = bytes.fromhex("39ff4889f889f1d2c0c3")
        machine, result = run(code, (0x123456789ABCDE81, 16))
        self.assertEqual(result.return_value, 0x123456789ABCDE81)
        self.assertTrue(machine.cf)                    # low bit of 0x81
        self.assertTrue(machine.zf)
        machine, result = run(code, (0x123456789ABCDE81, 9))
        self.assertEqual(result.return_value, 0x123456789ABCDE03)
        self.assertTrue(machine.cf)
        # OF is defined only for a masked count of 1, not 9.
        machine, result = run(code, (0x123456789ABCDE81, 1))
        self.assertEqual(result.return_value, 0x123456789ABCDE03)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)
        # ror al,8: byte unchanged, CF is its top bit.
        code = bytes.fromhex("39ff4889f889f1d2c8c3")
        machine, result = run(code, (0x123456789ABCDE81, 8))
        self.assertEqual(result.return_value, 0x123456789ABCDE81)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.zf)


class DoubleShift(unittest.TestCase):
    """shld/shrd (0F A4/A5/AC/AD): the destination shifts and the
    vacated bits come from the source register -- its top bits for
    shld, its bottom bits for shrd. Count mask is 6 bits for a
    64-bit operand, 5 bits otherwise."""

    def test_64bit_imm_and_cl(self):
        # mov rax,rdi; shld rax,rsi,4; ret
        code = bytes.fromhex("4889f8480fa4f004c3")
        machine, result = run(code, (0x123456789ABCDEF0,
                                     0xFEDCBA9876543210))
        self.assertEqual(result.return_value, 0x23456789ABCDEF0F)
        self.assertTrue(machine.cf)            # dest bit 60 was 1
        self.assertFalse(machine.of)           # count > 1: cleared
        # mov rax,rdi; shrd rax,rsi,4; ret
        code = bytes.fromhex("4889f8480facf004c3")
        machine, result = run(code, (0x123456789ABCDEF0,
                                     0xFEDCBA9876543210))
        self.assertEqual(result.return_value, 0x0123456789ABCDEF)
        self.assertFalse(machine.cf)           # dest bit 3 was 0
        # CL forms: mov rax,rdi; mov ecx,edx; shld/shrd rax,rsi,cl
        for opcode, want in [(0xA5, 0x23456789ABCDEF0F),
                             (0xAD, 0x0123456789ABCDEF)]:
            code = bytes.fromhex("4889f889d1480f") + bytes([opcode]) \
                + bytes.fromhex("f0c3")
            _m, result = run(code, (0x123456789ABCDEF0,
                                    0xFEDCBA9876543210, 4))
            self.assertEqual(result.return_value, want)
        # Overlap: shld rax,rax,4 fills from its own top bits.
        _m, result = run(bytes.fromhex("4889f8480fa4c004c3"),
                         (0x123456789ABCDEF0,))
        self.assertEqual(result.return_value, 0x23456789ABCDEF01)

    def test_count_masking(self):
        # 64-bit: imm32 really shifts 32 (mask is 6 bits, not 5);
        # the source's top half lands in the low half.
        code = bytes.fromhex("4889f8480fa4f020c3")   # shld rax,rsi,32
        machine, result = run(code, (0xFFFFFFFF00000000,
                                     0x0123456789ABCDEF))
        self.assertEqual(result.return_value, 0x0000000001234567)
        self.assertTrue(machine.cf)            # dest bit 32 was 1
        code = bytes.fromhex("4889f8480facf020c3")   # shrd rax,rsi,32
        machine, result = run(code, (0x00000000FFFFFFFF,
                                     0x0123456789ABCDEF))
        self.assertEqual(result.return_value, 0x89ABCDEF00000000)
        self.assertTrue(machine.cf)            # dest bit 31 was 1
        # imm64 masks to 0: destination and flags untouched
        # (cmp edi,edi presets ZF; mov rax,rdi).
        code = bytes.fromhex("39ff4889f8480fa4f040c3")
        machine, result = run(code, (0x123456789ABCDEF0,
                                     0xFEDCBA9876543210))
        self.assertEqual(result.return_value, 0x123456789ABCDEF0)
        self.assertTrue(machine.zf)
        self.assertFalse(machine.cf)
        # CL 65 masks to 1.
        code = bytes.fromhex("4889f889d1480fa5f0c3")
        _m, result = run(code, (0x4000000000000000, 0x8000000000000000,
                                65))
        self.assertEqual(result.return_value, 0x8000000000000001)
        # 32-bit: imm32 masks to 0 -- flags untouched, but the
        # 32-bit write-back still zero-extends rax.
        code = bytes.fromhex("39ff4889f80fa4f020c3")  # shld eax,esi,32
        machine, result = run(code, (0xFFFFFFFF12345678, 0x9ABCDEF0))
        self.assertEqual(result.return_value, 0x12345678)
        self.assertTrue(machine.zf)
        self.assertFalse(machine.cf)
        # imm33 masks to 1.
        code = bytes.fromhex("4889f80fa4f021c3")      # shld eax,esi,33
        machine, result = run(code, (0xFFFFFFFF40000000, 0x80000000))
        self.assertEqual(result.return_value, 0x80000001)
        self.assertFalse(machine.cf)           # dest bit 31 was 0
        self.assertTrue(machine.of)            # sign changed, count 1
        self.assertTrue(machine.sf)

    def test_16bit_and_flags(self):
        # mov rax,rdi; shld ax,si,4; ret -- upper bits kept.
        code = bytes.fromhex("4889f8660fa4f004c3")
        machine, result = run(code, (0x123456789ABC1234, 0xFEDC))
        self.assertEqual(result.return_value, 0x123456789ABC234F)
        self.assertTrue(machine.cf)            # dest bit 12 was 1
        # shrd ax,si,4
        code = bytes.fromhex("4889f8660facf004c3")
        machine, result = run(code, (0x123456789ABC1234, 0xFEDC))
        self.assertEqual(result.return_value, 0x123456789ABCC123)
        self.assertFalse(machine.cf)           # dest bit 3 was 0
        # Count 16: the whole source lands in ax.
        code = bytes.fromhex("4889f8660fa4f010c3")
        machine, result = run(code, (0x123456789ABC0001, 0xBEEF))
        self.assertEqual(result.return_value, 0x123456789ABCBEEF)
        self.assertTrue(machine.cf)            # dest bit 0 was 1
        # 1-bit shrd: CF is the old low bit, OF the sign change.
        code = bytes.fromhex("4889f8480facf001c3")   # shrd rax,rsi,1
        machine, result = run(code, (0x7FFFFFFFFFFFFFFF,
                                     0x0000000000000001))
        self.assertEqual(result.return_value, 0xBFFFFFFFFFFFFFFF)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)
        self.assertTrue(machine.sf)
        self.assertFalse(machine.zf)
        # Result zero sets ZF/PF.
        code = bytes.fromhex("4889f8480fa4f004c3")   # shld rax,rsi,4
        machine, result = run(code, (0xF000000000000000, 0))
        self.assertEqual(result.return_value, 0)
        self.assertTrue(machine.cf)            # dest bit 60 was 1
        self.assertTrue(machine.zf)
        self.assertTrue(machine.pf)

    def test_memory_destination(self):
        # shld qword [rdi],rsi,4; xor eax,eax; ret
        machine = vm.VM(build(bytes.fromhex("480fa4370431c0c3")))
        cell = machine.alloc(8)
        machine.write(cell, struct.pack("<Q", 0x123456789ABCDEF0))
        machine.run_entry((cell, 0xFEDCBA9876543210))
        self.assertEqual(struct.unpack("<Q", machine.read(cell, 8))[0],
                         0x23456789ABCDEF0F)
        # mov ecx,edx; shrd qword [rdi],rsi,cl; xor eax,eax; ret
        machine = vm.VM(build(bytes.fromhex("89d1480fad3731c0c3")))
        cell = machine.alloc(8)
        machine.write(cell, struct.pack("<Q", 0x123456789ABCDEF0))
        machine.run_entry((cell, 0xFEDCBA9876543210, 4))
        self.assertEqual(struct.unpack("<Q", machine.read(cell, 8))[0],
                         0x0123456789ABCDEF)
        # RIP-relative with an imm8 after the displacement: the
        # immediate shifts the base (see _fix_rip_rel).
        target = DATA + 0x100
        shld = b"\x48\x0f\xa4\x35" + struct.pack(
            "<i", target - (CODE + 9)) + b"\x04"
        load = b"\x48\x8b\x05" + struct.pack(
            "<i", target - (CODE + 9 + 7)) + b"\xc3"
        machine = vm.VM(build(shld + load))
        machine.write(target, struct.pack("<Q", 0x123456789ABCDEF0))
        result = machine.run_entry((0, 0xFEDCBA9876543210))
        self.assertEqual(result.return_value, 0x23456789ABCDEF0F)


class BitTest(unittest.TestCase):
    """bt/bts/btr/btc: register offsets on memory are signed and
    move the access by whole operand-size units; immediate offsets
    are taken modulo the width and never move the address."""

    SETC = "0f92c00fb6c0c3"      # setc al; movzx eax,al; ret

    def mem(self, code, writes):
        machine = vm.VM(build(bytes.fromhex(code)))
        buf = machine.alloc(64)
        base = buf + 32
        for rel, fmt, value in writes:
            machine.write(base + rel, struct.pack(fmt, value))
        return machine, base

    def word(self, machine, base, rel, fmt):
        return struct.unpack(fmt, machine.read(base + rel,
                                               struct.calcsize(fmt)))[0]

    def test_memory_register_offset_64bit(self):
        machine, base = self.mem("480fa337" + self.SETC,   # bt [rdi],rsi
                                 [(8, "<Q", 1 << 1), (-8, "<Q", 1 << 63),
                                  (-16, "<Q", 1 << 63)])
        for offset, want in [(65, 1), (64, 0), (-1, 1), (-64, 0),
                             (-65, 1), (0, 0)]:
            result = machine.run_entry((base, offset & vm.MASK64))
            self.assertEqual(result.return_value, want, offset)
        # bts at -8 sets bit 56 of the qword below the base.
        machine, base = self.mem("480fab37" + self.SETC,
                                 [(-8, "<Q", 1), (0, "<Q", 0)])
        result = machine.run_entry((base, (-8) & vm.MASK64))
        self.assertEqual(result.return_value, 0)           # old bit
        self.assertEqual(self.word(machine, base, -8, "<Q"), 1 | (1 << 56))
        self.assertEqual(self.word(machine, base, 0, "<Q"), 0)
        # btr at 67 clears bit 3 one qword up; btc at -65 flips
        # bit 63 two qwords down.
        machine, base = self.mem("480fb337" + self.SETC,
                                 [(8, "<Q", (1 << 3) | (1 << 1))])
        self.assertEqual(machine.run_entry((base, 67)).return_value, 1)
        self.assertEqual(self.word(machine, base, 8, "<Q"), 1 << 1)
        machine, base = self.mem("480fbb37" + self.SETC, [(-16, "<Q", 0)])
        self.assertEqual(
            machine.run_entry((base, (-65) & vm.MASK64)).return_value, 0)
        self.assertEqual(self.word(machine, base, -16, "<Q"), 1 << 63)
        # ZF is left alone (cmp edi,edi presets it).
        machine, base = self.mem("39ff480fa337" + self.SETC,
                                 [(0, "<Q", 1)])
        machine.run_entry((base, 0))
        self.assertTrue(machine.cf)
        self.assertTrue(machine.zf)

    def test_memory_register_offset_32_and_16bit(self):
        # Only the operand-width part of the offset register is
        # read, signed: garbage above esi/si must not leak in.
        machine, base = self.mem("0fa337" + self.SETC,     # bt [rdi],esi
                                 [(-4, "<I", 1 << 31), (4, "<I", 1),
                                  (-8, "<I", 1 << 31)])
        garbage = 0xDEADBEEF00000000
        for offset, want in [(garbage | 0xFFFFFFFF, 1),    # esi = -1
                             (32, 1),
                             (garbage | 0xFFFFFFDF, 1)]:   # esi = -33
            result = machine.run_entry((base, offset))
            self.assertEqual(result.return_value, want, hex(offset))
        machine, base = self.mem("0fab37" + self.SETC,     # bts [rdi],esi
                                 [(-4, "<I", 1), (0, "<I", 0)])
        result = machine.run_entry((base, 0xFFFFFFF8))
        self.assertEqual(result.return_value, 0)
        self.assertEqual(self.word(machine, base, -4, "<I"), 1 | (1 << 24))
        self.assertEqual(self.word(machine, base, 0, "<I"), 0)
        machine, base = self.mem("660fa337" + self.SETC,   # bt [rdi],si
                                 [(-2, "<H", 1 << 15), (2, "<H", 1)])
        self.assertEqual(
            machine.run_entry((base, 0xDEADBEEF0000FFFF)).return_value, 1)
        self.assertEqual(machine.run_entry((base, 16)).return_value, 1)
        machine, base = self.mem("660fab37" + self.SETC,   # bts [rdi],si
                                 [(-2, "<H", 1), (0, "<H", 0)])
        result = machine.run_entry((base, 0xFFF8))         # si = -8
        self.assertEqual(result.return_value, 0)
        self.assertEqual(self.word(machine, base, -2, "<H"), 1 | (1 << 8))
        self.assertEqual(self.word(machine, base, 0, "<H"), 0)

    def test_register_base_and_immediate_offsets(self):
        # Register base: offset modulo the width.
        code = bytes.fromhex("4889f8480fa3f0" + self.SETC)  # bt rax,rsi
        for value, offset, want in [(2, 65, 1), (1 << 63, -1, 1),
                                    (1, 64, 1), (2, 64, 0)]:
            _m, result = run(code, (value, offset & vm.MASK64))
            self.assertEqual(result.return_value, want, (value, offset))
        # bts eax,esi writes eax (zero-extended); bt eax,esi does not.
        machine, result = run(bytes.fromhex("4889f80fabf0c3"),
                              (0xFFFFFFFF00000000, 33))
        self.assertEqual(result.return_value, 2)
        self.assertFalse(machine.cf)
        _m, result = run(bytes.fromhex("4889f80fa3f0c3"),
                         (0xFFFFFFFF00000000, 0))
        self.assertEqual(result.return_value, 0xFFFFFFFF00000000)
        # Immediate: high bits ignored, address does not move.
        machine, base = self.mem("480fba27c8" + self.SETC,  # bt [rdi],200
                                 [(0, "<Q", 1 << 8), (24, "<Q", 0)])
        self.assertEqual(machine.run_entry((base,)).return_value, 1)
        machine, base = self.mem("0fba2723" + self.SETC,    # bt [rdi],35
                                 [(0, "<I", 1 << 3), (4, "<I", 0)])
        self.assertEqual(machine.run_entry((base,)).return_value, 1)
        machine, base = self.mem("660fba2718" + self.SETC,  # bt [rdi],24
                                 [(0, "<H", 1 << 8), (2, "<H", 0)])
        self.assertEqual(machine.run_entry((base,)).return_value, 1)
        machine, base = self.mem("480fba2fff" + self.SETC,  # bts [rdi],255
                                 [(0, "<Q", 0), (24, "<Q", 0xFF)])
        self.assertEqual(machine.run_entry((base,)).return_value, 0)
        self.assertEqual(self.word(machine, base, 0, "<Q"), 1 << 63)
        self.assertEqual(self.word(machine, base, 24, "<Q"), 0xFF)
        _m, result = run(bytes.fromhex("4889f80fbae821c3"),
                         (0xFFFFFFFF00000000,))             # bts eax,33
        self.assertEqual(result.return_value, 2)


class SibAddressing(unittest.TestCase):
    """The r12/r13 encoding corners: base field 101 + mod 00 is
    no-base+disp32 even with REX.B (not [r13]); index field 100 is
    no-index only without REX.X (with it, r12)."""

    def check(self, code, args, want):
        _m, result = run(bytes.fromhex(code), args)
        self.assertEqual(result.return_value, want, code)

    def test_base_field_5_mod_0_is_no_base_even_with_rex_b(self):
        # mov r13,rdi; lea rax,[rcx+0x20] (REX.B set, SIB base 101)
        self.check("4989fd498d040d20000000c3",
                   (0x11110000, 0, 0, 0x22220000), 0x22220020)
        # r13 as a base needs a displacement: lea rax,[r13+0]
        self.check("4989fd498d4500c3", (0x11110000,), 0x11110000)
        # ModRM rm 101 + mod 00 with REX.B is RIP-relative, not [r13]:
        # the lea sits at CODE+3 and is 7 bytes long.
        self.check("4989fd498d0500000000c3", (0x11110000,), CODE + 10)

    def test_index_r12_and_no_index(self):
        # mov r12,rdi; lea rax,[rsi+r12*4]
        self.check("4989fc4a8d04a6c3", (0x100, 0x1000), 0x1400)
        # Same SIB without REX.X: index field 100 is no index at
        # all (rsp is not added, scale is ignored).
        self.check("488d04a6c3", (0, 0x1000), 0x1000)
        # mov r12,rdi; lea rax,[r12]: SIB base 100 + REX.B is r12,
        # and its index field 100 without REX.X adds nothing twice.
        self.check("4989fc498d0424c3", (0x12345000,), 0x12345000)
        # mov r13,rdi; mov r12,rsi; lea rax,[r13+r12*2+8]
        self.check("4989fd4989f44b8d446508c3", (0x1000, 0x100), 0x1208)


class Cpuid(unittest.TestCase):
    # mov rbx,-1; mov rdx,-1; mov eax,edi; mov ecx,esi; cpuid; ret
    CODE = bytes.fromhex("48c7c3ffffffff48c7c2ffffffff89f889f10fa2c3")

    def leaf(self, leaf, subleaf=0):
        machine, _result = run(self.CODE, (leaf, subleaf))
        regs = machine.regs
        return (regs[vm.RAX], regs[vm.RBX], regs[vm.RCX], regs[vm.RDX])

    def test_vendor_and_max_leaves(self):
        eax, ebx, ecx, edx = self.leaf(0)
        self.assertEqual(eax, 1)
        vendor = struct.pack("<III", ebx, edx, ecx)
        self.assertEqual(vendor, b"GenuineIntel")
        eax, ebx, ecx, edx = self.leaf(0x80000000)
        self.assertEqual((eax, ebx, ecx, edx), (0x80000001, 0, 0, 0))
        # Results are 32-bit values, zero-extended (rbx/rdx started
        # at -1), and stable across runs.
        for value in self.leaf(0) + self.leaf(1):
            self.assertLess(value, 1 << 32)
        self.assertEqual(self.leaf(1), self.leaf(1))

    def test_feature_bits_are_conservative(self):
        eax, ebx, ecx, edx = self.leaf(1)
        self.assertEqual(eax, 0x000006F0)      # family 6, model 15
        self.assertEqual(ebx, 0)
        self.assertEqual(ecx, 0)               # no SSSE3/SSE4/AES/
        #                                        POPCNT/XSAVE/AVX/RDRAND
        self.assertEqual(edx, (1 << 4) | (1 << 15) | (1 << 25) | (1 << 26))
        #                      TSC        CMOV        SSE         SSE2
        _eax, _ebx, ecx, edx = self.leaf(0x80000001)
        self.assertEqual(ecx, 0)               # no LAHF/LZCNT/...
        self.assertEqual(edx, (1 << 11) | (1 << 29))   # SYSCALL, LM
        # Leaves past the advertised maxima read as zeros, so no
        # AVX2/BMI/SHA (leaf 7) or hypervisor path can be taken.
        for leaf in (2, 7, 0x40000000, 0x80000002, 0xFFFFFFFF):
            self.assertEqual(self.leaf(leaf), (0, 0, 0, 0), hex(leaf))


class ImportsAndSyscalls(unittest.TestCase):
    def test_got_slot_reaches_whitelisted_malloc(self):
        # mov rax,[rip+disp to __got]; call rax; ret
        code = b"\x48\x8b\x05" + struct.pack("<i", GOT - (CODE + 7)) + b"\xff\xd0\xc3"
        _m, result = run(code, (64,))
        self.assertGreaterEqual(result.return_value, vm.HEAP_BASE)
        _m, result = run(code, (1 << 40,))            # past the heap cap
        self.assertEqual(result.return_value, 0)

    def test_memset_memcpy_strlen_via_stubs(self):
        machine = vm.VM()
        buf = machine.alloc(16)
        machine.load(build(call_stub(machine, "memset")))
        machine.run_entry((buf, 0x41, 4))
        self.assertEqual(machine.read(buf, 6), b"AAAA\0\0")
        machine2 = vm.VM()
        buf2 = machine2.alloc(16)
        machine2.write(buf2, b"AAAA\0")
        machine2.load(build(call_stub(machine2, "strlen")))
        self.assertEqual(machine2.run_entry((buf2,)).return_value, 4)
        with self.assertRaises(vm.VMError):   # one image per VM
            machine2.load(build(b"\xc3"))

    def test_unknown_import_blocks_and_logs_only_the_stuck_point(self):
        logs = []
        machine = vm.VM(log=logs.append)
        machine.load(build(call_stub(machine, "dlopen")))
        with self.assertRaises(vm.Blocked) as caught:
            machine.run_entry((0x1122334455667788,))
        self.assertEqual((caught.exception.kind, caught.exception.detail),
                         ("import", "dlopen"))
        self.assertEqual(logs[0]["detail"], "dlopen")
        self.assertNotIn("1122334455667788", repr(logs))

    def test_sysctl_and_env_are_not_invented(self):
        machine = vm.VM()
        name = machine.alloc(32)
        machine.write(name, b"hw.model\0")
        machine.load(build(call_stub(machine, "sysctlbyname")))
        self.assertEqual(machine.run_entry((name, 0, 0, 0, 0)).return_value,
                         (1 << 64) - 1)
        machine = vm.VM(sysctl_answers={"hw.model": "FakeBook1,1"})
        name, out, sizep = machine.alloc(32), machine.alloc(32), machine.alloc(8)
        machine.write(name, b"hw.model\0")
        machine.write(sizep, struct.pack("<Q", 32))
        machine.load(build(call_stub(machine, "sysctlbyname")))
        self.assertEqual(machine.run_entry((name, out, sizep, 0, 0)).return_value, 0)
        self.assertEqual(machine.read_cstr(out), b"FakeBook1,1")
        machine = vm.VM()
        name = machine.alloc(8)
        machine.write(name, b"HOME\0")
        machine.load(build(call_stub(machine, "getenv")))
        self.assertEqual(machine.run_entry((name,)).return_value, 0)

    def test_syscalls_whitelist(self):
        # mov rax,0x2000004 (write); syscall; ret
        code = bytes.fromhex("48c7c0040000020f05c3")
        machine = vm.VM(build(code))
        buf = machine.alloc(6)
        machine.write(buf, b"secret")
        self.assertEqual(machine.run_entry((1, buf, 6)).return_value, 6)
        # socket (0x2000061) is not whitelisted: no network for the guest
        code = bytes.fromhex("48c7c0610000020f05c3")
        with self.assertRaises(vm.Blocked) as caught:
            run(code, (buf, 0))
        self.assertEqual(caught.exception.kind, "syscall")


class Limits(unittest.TestCase):
    def test_instruction_cap(self):
        with self.assertRaises(vm.LimitExceeded):
            run(b"\xeb\xfe", max_instructions=1000)   # jmp $

    def test_time_cap(self):
        with self.assertRaises(vm.LimitExceeded):
            run(b"\xeb\xfe", max_instructions=10 ** 12, max_seconds=0.05)

    def test_cancel_before_and_during(self):
        event = threading.Event()
        event.set()
        with self.assertRaises(vm.Cancelled):
            run(b"\x31\xc0\xc3", cancel=event)
        calls = {"n": 0}

        def cancel():
            calls["n"] += 1
            return calls["n"] > 3

        with self.assertRaises(vm.Cancelled):
            run(b"\xeb\xfe", cancel=cancel)

    def test_single_instance_lock(self):
        machine = vm.VM()
        machine.load(build(call_stub(machine, "malloc")))

        def reenter(m, args):
            return m.run_entry((8,)).return_value     # must get Busy

        machine.add_handler("malloc", reenter)
        with self.assertRaises(vm.Busy):
            machine.run_entry((8,))
        # and the lock is released afterwards
        machine.add_handler("malloc", lambda m, a: m.alloc(a[0]))
        self.assertGreater(machine.run_entry((8,)).return_value, 0)

    def test_zero_based_dylib_is_slid(self):
        # lea rax,[rip]; ret -- linked at 0, must run slid, null unmapped
        machine = vm.VM(build(bytes.fromhex("488d0500000000c3"), base=0))
        self.assertEqual(machine.slide, 0x100000000)
        self.assertEqual(machine.call_symbol("main").return_value,
                         0x100000000 + 0x1007)
        with self.assertRaises(vm.MemoryFault):
            machine.read(0, 8)

    def test_dyld_rebase_and_bind_streams(self):
        # Rebase: type pointer, segment 1 offset 0x10, do once.
        # Bind: ordinal 1, symbol _malloc, type pointer, addend 5,
        # segment 1 offset 0x18, do bind. Lazy: segment 1 offset 0x20.
        rebase = bytes([0x11, 0x21, 0x10, 0x51, 0x00])
        bind = (bytes([0x11, 0x40]) + b"_malloc\0" +
                bytes([0x51, 0x60, 0x05, 0x71, 0x18, 0x90, 0x00]))
        lazy = bytes([0x71, 0x20, 0x40]) + b"_free\0" + bytes([0x90, 0x00])
        blob = rebase + bind + lazy
        image = macho.MachO(data=blob, filetype=6, flags=0)
        image.segments = [macho.Segment("__TEXT", 0, 0x1000, 0, 0, 7, 5),
                          macho.Segment("__DATA", 0x4000, 0x1000, 0, 0, 7, 3)]
        info = (0, len(rebase), len(rebase), len(bind), 0, 0,
                len(rebase) + len(bind), len(lazy), 0, 0)
        macho._dyld_fixups(image, info)
        self.assertEqual(image.rebases, [0x4010])
        self.assertEqual(image.binds, [(0x4018, "_malloc", 5),
                                       (0x4020, "_free", 0)])

    def test_memory_cap(self):
        with self.assertRaises(vm.LimitExceeded):
            vm.VM(build(b"\xc3"), max_memory=1024)


class CoreADIBlockers(unittest.TestCase):
    """Regressions found running the real CoreADI slice offline."""

    def test_rex40_setne_writes_sil_not_dh(self):
        # mov edx,0x12345678; cmp eax,1 (eax=0: not equal);
        # setne sil (40 0f 95 c6); movzx eax,sil; ret
        code = bytes.fromhex("ba7856341283f801400f95c6400fb6c6c3")
        _m, result = run(code)
        self.assertEqual(result.return_value, 1)
        # same, returning rdx: untouched by the sil write
        code = bytes.fromhex("ba7856341283f801400f95c64889d0c3")
        _m, result = run(code)
        self.assertEqual(result.return_value, 0x12345678)
        # without REX the same ModRM is dh
        code = bytes.fromhex("ba0000000083f8010f95c689d0c3")
        _m, result = run(code)
        self.assertEqual(result.return_value, 0x100)

    def test_16bit_immediate_is_two_bytes(self):
        # mov word [rdi],0x1234; movzx eax,word [rdi]; ret
        # Reading imm32 here desyncs RIP into the next instruction.
        machine = vm.VM(build(bytes.fromhex("66c70734120fb707c3")))
        cell = machine.alloc(8)
        self.assertEqual(machine.run_entry((cell,)).return_value, 0x1234)

    def test_pshufd_and_packed_add(self):
        # movdqu xmm0,[rdi]; pshufd xmm0,xmm0,0x1b; movdqu [rsi],xmm0; ret
        machine = vm.VM(build(bytes.fromhex("f30f6f07660f70c01bf30f7f06c3")))
        src, dst = machine.alloc(16), machine.alloc(16)
        machine.write(src, struct.pack("<4I", 1, 2, 3, 4))
        machine.run_entry((src, dst))
        self.assertEqual(struct.unpack("<4I", machine.read(dst, 16)),
                         (4, 3, 2, 1))
        # movdqu xmm0,[rdi]; movdqu xmm1,[rsi]; paddb xmm0,xmm1;
        # movdqu [rdx],xmm0; ret
        machine = vm.VM(build(bytes.fromhex(
            "f30f6f07f30f6f0e660ffcc1f30f7f02c3")))
        a, b, dst = machine.alloc(16), machine.alloc(16), machine.alloc(16)
        machine.write(a, bytes([200] * 16))
        machine.write(b, bytes([100] * 16))
        machine.run_entry((a, b, dst))
        self.assertEqual(machine.read(dst, 16), bytes([44] * 16))

    def test_pshufb(self):
        # The pinned CoreADI slice's only 0F 38 instruction, reached
        # during provisioning start. Ann's exact encoding first:
        # movdqu xmm1,[rdi]; movdqu xmm8,[rsi];
        # pshufb xmm1,xmm8 (66 41 0f 38 00 c8); movdqu [rdx],xmm1; ret
        # The source is the control: high bit zeroes, low nibble
        # indexes the destination's own bytes.
        machine = vm.VM(build(bytes.fromhex(
            "f30f6f0ff3440f6f0666410f3800c8f30f7f0ac3")))
        data, control, dst = (machine.alloc(16) for _ in range(3))
        machine.write(data, bytes(range(16)))
        machine.write(control, bytes(
            [15, 14, 0x80, 0, 1, 0x8F, 7, 7,
             3, 2, 1, 0, 0xFF, 10, 11, 12]))
        machine.run_entry((data, control, dst))
        self.assertEqual(machine.read(dst, 16), bytes(
            [15, 14, 0, 0, 1, 0, 7, 7, 3, 2, 1, 0, 0, 10, 11, 12]))
        # memory control: movdqu xmm0,[rdi]; pshufb xmm0,[rsi];
        # movdqu [rdx],xmm0; ret
        machine = vm.VM(build(bytes.fromhex(
            "f30f6f07660f380006f30f7f02c3")))
        data, control, dst = (machine.alloc(16) for _ in range(3))
        machine.write(data, bytes(range(16, 32)))
        machine.write(control, bytes([0] * 16))
        machine.run_entry((data, control, dst))
        self.assertEqual(machine.read(dst, 16), bytes([16] * 16))
        # an unimplemented 0F 38 opcode still blocks by name
        with self.assertRaises(vm.Blocked):
            run(bytes.fromhex("660f38dbc0c3"))    # aesenc xmm0,xmm0

    def test_movq_store(self):
        # Reached at provisioning finish. Ann's exact encoding:
        # movdqu xmm0,[rdi]; mov rax,rsi; xor ebx,ebx;
        # movq [rax+rbx],xmm0 (66 0f d6 04 18); ret
        # Only the low 64 bits land; the high half of the
        # destination is untouched.
        machine = vm.VM(build(bytes.fromhex(
            "f30f6f074889f031db660fd60418c3")))
        src, dst = machine.alloc(16), machine.alloc(16)
        machine.write(src, struct.pack("<2Q", 0x1122334455667788,
                                       0x99AABBCCDDEEFF00))
        machine.write(dst, b"\xFF" * 16)
        machine.run_entry((src, dst))
        self.assertEqual(machine.read(dst, 16),
                         struct.pack("<Q", 0x1122334455667788) + b"\xFF" * 8)
        # register form with REX.B: movdqu xmm0,[rdi];
        # movq r8,xmm0 (66 49 0f d6 c0); mov rax,r8; ret
        machine = vm.VM(build(bytes.fromhex(
            "f30f6f0766490fd6c04c89c0c3")))
        src = machine.alloc(16)
        machine.write(src, struct.pack("<2Q", 0xDEADBEEFCAFEBABE, 1))
        self.assertEqual(machine.run_entry((src,)).return_value,
                         0xDEADBEEFCAFEBABE)
        # F3 is movq2dq (MMX), still blocked by name
        with self.assertRaises(vm.Blocked):
            run(bytes.fromhex("f30fd6c0c3"))

    def _call_import(self, machine, name, args):
        if machine.image is None:
            # mov rax,rdi; shift args down; jmp rax (stub in first arg)
            machine.load(build(bytes.fromhex(
                "4889f84889f74889d64889ca4c89c1ffe0c3")))
        return machine.run_entry((machine.stub_for(name),) + args).return_value

    def test_objc_process_info_and_stat_layout(self):
        machine = vm.VM()
        receiver = machine.alloc(64)
        selector = machine.alloc(64)
        machine.write(selector, b"processInfo\0")
        info = self._call_import(machine, "objc_msgSend",
                                 (receiver, selector))
        self.assertTrue(info)
        machine.write(selector, b"operatingSystem\0")
        self.assertEqual(self._call_import(machine, "objc_msgSend",
                                           (info, selector)), 5)  # NSMACHOperatingSystem
        machine.write(selector, b"isOperatingSystemAtLeastVersion:\0")
        self.assertEqual(self._call_import(machine, "objc_msgSend",
                                           (info, selector)), 1)
        # lstat on the store directory: Darwin layout, st_size at 96
        path = machine.alloc(64)
        machine.write(path, b"/Users/Shared/adi\0")
        buf = machine.alloc(144)
        self.assertEqual(self._call_import(machine, "lstat$INODE64",
                                           (path, buf)), 0)
        mode = struct.unpack("<H", machine.read(buf + 4, 2))[0]
        self.assertEqual(mode, 0o40755)
        self.assertEqual(struct.unpack("<q", machine.read(buf + 96, 8))[0], 0)
        machine.write(path, b"/Users/Shared/adi/nope.pb\0")
        self.assertEqual(self._call_import(machine, "lstat$INODE64",
                                           (path, buf)), (1 << 64) - 1)

    def test_fcntl_getpath_umask_and_statfs(self):
        machine = vm.VM(files={"/Users/Shared/adi/adi-gb.lck": b""})
        path = machine.alloc(64)
        machine.write(path, b"/Users/Shared/adi/adi-gb.lck\0")
        fd = self._call_import(machine, "open", (path, 0))
        buf = machine.alloc(1024)
        machine.write(buf, b"X" * 1024)
        self.assertEqual(self._call_import(machine, "fcntl", (fd, 50, buf)), 0)
        self.assertEqual(machine.read_cstr(buf),
                         b"/Users/Shared/adi/adi-gb.lck")
        # umask returns the previous mask, save/restore style
        self.assertEqual(self._call_import(machine, "umask", (0,)), 0o022)
        self.assertEqual(self._call_import(machine, "umask", (0o022,)), 0)
        # statfs: a local APFS volume, not all zeros
        sbuf = machine.alloc(2168)
        self.assertEqual(self._call_import(machine, "statfs$INODE64",
                                           (path, sbuf)), 0)
        self.assertEqual(struct.unpack("<I", machine.read(sbuf, 4))[0], 4096)
        self.assertEqual(machine.read_cstr(sbuf + 72), b"apfs")
        self.assertEqual(machine.read_cstr(sbuf + 88), b"/")

    def test_cf_url_directory_property_by_key_identity(self):
        machine = vm.VM()
        path = machine.alloc(64)
        machine.write(path, b"/Users/Shared/adi")
        url = self._call_import(
            machine, "CFURLCreateFromFileSystemRepresentation",
            (0, path, len(b"/Users/Shared/adi"), 1))
        self.assertTrue(url)
        key_cell = machine.address_for("kCFURLIsDirectoryKey")
        key = struct.unpack("<Q", machine.read(key_cell, 8))[0]
        out = machine.alloc(8)
        self.assertEqual(self._call_import(
            machine, "CFURLCopyResourcePropertyForKey", (url, key, out, 0)), 1)
        true_cell = machine.address_for("kCFBooleanTrue")
        want = struct.unpack("<Q", machine.read(true_cell, 8))[0]
        self.assertEqual(struct.unpack("<Q", machine.read(out, 8))[0], want)


class AuditCoverage(unittest.TestCase):
    """Instructions past the provisioning-finish point, covered in
    one sweep so a deeper path does not stop one opcode at a time:
    rcl/rcr, xadd/cmpxchg, bit scans, popcnt, crc32, loop, flags
    push/pop, SSSE3/SSE4.1 three-byte maps, SSE float."""

    def check(self, code, want, args=()):
        _m, result = run(bytes.fromhex(code), args)
        self.assertEqual(result.return_value, want, code)

    def test_rcl_rcr_through_carry(self):
        # mov al,0x80; stc; rcl al,1; movzx eax,al -> 1, carry out
        self.check("b080f9d0d00fb6c0c3", 1)
        # mov al,1; clc; rcr al,1 -> al 0, carry out; setc al
        self.check("b001f8d0d80f92c00fb6c0c3", 1)
        # mov al,0; stc; rcr al,1; movzx eax,al -> 0x80
        self.check("b000f9d0d80fb6c0c3", 0x80)

    def test_xadd_cmpxchg(self):
        # mov eax,5; mov ecx,7; xadd eax,ecx; add eax,ecx -> 12+5
        self.check("b805000000b9070000000fc1c801c8c3", 17)
        # mov eax,5; mov ecx,9; mov edx,5; cmpxchg ecx,edx; mov eax,ecx
        self.check("b809000000b909000000ba050000000fb1d189c8c3", 5)
        # mismatch: eax takes the memory value
        self.check("b804000000b909000000ba050000000fb1d1c3", 9)

    def test_bit_scans_and_popcnt(self):
        self.check("b8400000000fbcc0c3", 6)          # bsf eax, 0x40
        self.check("b8400000000fbdc0c3", 6)          # bsr
        self.check("b8f0000000f30fb8c0c3", 4)        # popcnt
        self.check("31c0f30fbcc0c3", 32)             # tzcnt of 0
        self.check("31c0f30fbdc0c3", 32)             # lzcnt of 0

    def test_loop_and_flags(self):
        # xor eax,eax; mov ecx,5; inc eax; loop -4
        self.check("31c0b905000000ffc0e2fcc3", 5)
        # stc; pushf; clc; popf; setc al; movzx eax,al
        self.check("f99cf89d0f92c00fb6c0c3", 1)
        # mov ah,0x41; sahf; lahf; shr eax,8; and eax,0xff
        self.check("b4419e9fc1e80825ff000000c3", 0x43)

    def test_crc32(self):
        # crc32 eax, byte [rdi] with rdi pointing at DATA (zeroed)
        _m, result = run(bytes.fromhex("31c0f20f38f007c3"), (DATA,))
        self.assertEqual(result.return_value, 0)

    def test_ssse3_sse41(self):
        # xmm0 words [1,2,0..]; phaddw xmm0,xmm0; movd eax,xmm0 -> 3
        self.check("b801000200660f6ec0660f3801c0660f7ec0c3", 3)
        # pmaddubsw: bytes [2,3] x signed [4,5] -> word 23
        self.check("b803020000660f6ec0b805040000660f6ec8660f3804c1660f7ec0c3", 23)
        # pabsb of -5 -> 5
        self.check("b8fb000000660f6ec0660f381cc0660f7ec0c3", 5)
        # pmovsxbw: byte 0x80 -> word 0xff80
        self.check("b880000000660f6ec0660f3820c0660f7ec0c3", 0xFF80)
        # palignr xmm0,xmm0,4 on dword 0x11223344 -> 0
        self.check("b844332211660f6ec0660f3a0fc004660f7ec0c3", 0)
        # pblendw imm 1: low word from source
        self.check("b801000000660f6ec0b802000000660f6ec8660f3a0ec101660f7ec0c3", 2)
        # pinsrb/pextrb round trip at byte 3
        self.check("31c0660f6ec0b87f000000660f3a20c003660f3a14c003c3", 0x7F)

    def test_sse_float(self):
        # addss 1.5 + 1.5 = 3.0
        self.check("b80000c03f660f6ec0f30f58c0660f7ec0c3", 0x40400000)
        # cvtsi2ss eax=7 -> 7.0f; cvttss2si back -> 7
        self.check("b807000000f30f2ac0f30f2cc0c3", 7)
        # sqrtss 9.0 -> 3.0
        self.check("b800001041660f6ec0f30f51c0660f7ec0c3", 0x40400000)
        # ucomiss equal sets ZF: setz al
        self.check("b80000c03f660f6ec00f2ec00f94c00fb6c0c3", 1)

    def test_stack_chk_fail_is_guest_abort(self):
        machine = vm.VM(build(b"\xc3"))
        with self.assertRaises(vm.GuestExit):
            machine.call(machine.stub_for("___stack_chk_fail"))



if __name__ == "__main__":
    unittest.main(verbosity=2)

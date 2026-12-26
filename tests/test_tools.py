#!/usr/bin/env python3
"""Unit tests for elfprep64.py, lift64.py, and gen_vulkan64.py."""

import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

import audit_pe64  # noqa: E402
import cli as recomp_cli  # noqa: E402
import gen_opengl64  # noqa: E402
import gen_status  # noqa: E402
import gen_vulkan64  # noqa: E402
import lift64  # noqa: E402
import peprep64  # noqa: E402
import recomp_exe  # noqa: E402
import x86dec  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402


class TestLift64(unittest.TestCase):
    def test_capstone_x86dec_32_and_64(self):
        if not x86dec.available():
            self.skipTest("libcapstone not installed")
        # x86_64: lea rcx, [rip + 0x10]; lock xadd dword ptr [rdi], eax; rep movsb; ret
        code64 = bytes([
            0x48, 0x8D, 0x0D, 0x10, 0x00, 0x00, 0x00,
            0xF0, 0x0F, 0xC1, 0x07,
            0xF3, 0xA4,
            0xC3,
        ])
        dec64 = x86dec.decode_insns(code64, 0x7000001000, is_arch32=False)
        self.assertIsNotNone(dec64)
        self.assertEqual([d[2] for d in dec64], ["lea", "lock xadd", "rep movsb", "ret"])
        self.assertEqual(dec64[0][0], 0x7000001000)
        # Ensure parsed instructions lift cleanly with zero unimplemented entries
        unimpl = []
        raw64 = x86dec.decode_raw(code64, 0x7000001000, is_arch32=False)
        for line in raw64.splitlines():
            ins = lift64._parse_capstone_line(line)
            self.assertIsNotNone(ins)
            lift64.lift_insn(ins, {0x7000001000}, False, unimpl)
        self.assertEqual(unimpl, [])
        # x86-32: mov eax, dword ptr [ebp + 8]; add eax, 1; ret
        code32 = bytes([0x8B, 0x45, 0x08, 0x83, 0xC0, 0x01, 0xC3])
        dec32 = x86dec.decode_insns(code32, 0x10001000, is_arch32=True)
        self.assertEqual([d[2] for d in dec32], ["mov", "add", "ret"])

    def test_parse_mem_rip_relative(self):
        w, expr = lift64.parse_mem("qword ptr [rip + 0x1125]", 0x700000133B)
        self.assertEqual(w, 64)
        self.assertIn("0x700000133bULL", expr)
        self.assertIn("0x1125ULL", expr)

    def test_parse_mem_fs_canary(self):
        w, expr = lift64.parse_mem("qword ptr fs:[0x28]", 0x7000001000)
        self.assertEqual(w, 64)
        self.assertIn("c->fs_base +", expr)
        self.assertIn("0x28ULL", expr)

    def test_parse_mem_sib_negative_disp(self):
        w, expr = lift64.parse_mem("dword ptr [rbp + rcx*4 - 0x10]", 0x7000001000)
        self.assertEqual(w, 32)
        self.assertIn("c->rbp", expr)
        self.assertIn("c->rcx", expr)
        self.assertIn("* 4ULL", expr)
        self.assertIn("- 0x10ULL", expr)

    def test_32bit_write_zero_extends(self):
        ins = lift64.Insn(0x1000, 3, "mov eax, ebx", "", "mov", ["eax", "ebx"])
        unimpl = []
        code = lift64.lift_insn(ins, {0x1000}, False, unimpl)
        self.assertEqual(unimpl, [])
        self.assertIn("SET32(c->rax", code)

    def test_lock_xadd(self):
        ins = lift64.Insn(0x1000, 5, "lock xadd qword ptr [rdi], rax", "lock", "xadd", ["qword ptr [rdi]", "rax"])
        unimpl = []
        code = lift64.lift_insn(ins, {0x1000}, False, unimpl)
        self.assertEqual(unimpl, [])
        self.assertIn("__atomic_fetch_add", code)

    def test_cmpxchg16b(self):
        ins = lift64.Insn(0x1000, 5, "lock cmpxchg16b xmmword ptr [r9]", "lock", "cmpxchg16b", ["xmmword ptr [r9]"])
        unimpl = []
        code = lift64.lift_insn(ins, {0x1000}, False, unimpl)
        self.assertEqual(unimpl, [])
        self.assertIn("__atomic_compare_exchange_n((__uint128_t *)", code)

    def test_sse_scalar_and_packed(self):
        for txt in (
            "addsd xmm0, xmm1",
            "mulss xmm2, dword ptr [rdi]",
            "xorps xmm0, xmm0",
            "pshufd xmm0, xmm1, 0xe4",
            "pshufb xmm0, xmm1",
            "palignr xmm0, xmm1, 0x4",
            "ptest xmm0, xmm1",
            "pmovzxbd xmm0, dword ptr [rsi]",
            "pmovsxdq xmm1, qword ptr [rcx - 0x10]",
            "cmpltps xmm3, xmmword ptr [rcx + 0x10]",
            "roundss xmm0, xmm1, 0x1",
            "roundps xmm0, xmm1, 0x2",
            "blendvps xmm1, xmm2, xmm0",
            "dpps xmm0, xmm1, 0x71",
            "insertps xmm0, xmm1, 0x10",
            "extractps eax, xmm0, 0x2",
            "pextrd eax, xmm0, 0x2",
            "pinsrd xmm0, eax, 0x1",
        ):
            pfx, mnem, ops = lift64.parse_insn_text(txt)
            ins = lift64.Insn(0x1000, 4, txt, pfx, mnem, ops)
            unimpl = []
            code = lift64.lift_insn(ins, {0x1000}, False, unimpl)
            self.assertEqual(unimpl, [], f"failed on {txt}")
            self.assertTrue(len(code) > 0)

    def test_movsd_mem_xmm_not_string_op(self):
        txt = "movsd qword ptr [rsp + 0x58], xmm1"
        pfx, mnem, ops = lift64.parse_insn_text(txt)
        ins = lift64.Insn(0x1000, 6, txt, pfx, mnem, ops)
        unimpl = []
        code = lift64.lift_insn(ins, {0x1000}, False, unimpl)
        self.assertEqual(unimpl, [])
        self.assertIn("W64(", code)
        self.assertIn("xmm[1].q[0]", code)
        self.assertNotIn("c->rsi", code)

    def test_cet_nop_and_msvc_setjmp(self):
        pfx, mnem, ops = lift64.parse_insn_text("rdsspq r10")
        ins = lift64.Insn(0x1000, 5, "rdsspq r10", pfx, mnem, ops)
        unimpl = []
        self.assertEqual(lift64.lift_insn(ins, {0x1000}, False, unimpl), "/* nop */")
        self.assertEqual(unimpl, [])
        caller = lift64.LiftedFunc(0x2000, "caller", [
            lift64.Insn(0x2000, 5, "call 0x3000", "", "call", ["0x3000"]),
            lift64.Insn(0x2005, 1, "ret", "", "ret", []),
        ])
        code = lift64.emit_function_c(caller, unimpl, {0x3000})
        self.assertIn("sigjmp_buf _sjb_0;", code)
        self.assertIn("rt_setjmp_save(c->rcx, &_sjb_0, c);", code)

    def test_avx_fma_and_crc32(self):
        for txt in (
            "vzeroupper",
            "vzeroall",
            "vmovdqu ymm0, ymmword ptr [rdi]",
            "vmovdqu ymmword ptr [rdi], ymm0",
            "vmovaps ymm1, ymm2",
            "vmovups xmm0, xmmword ptr [rsi]",
            "vmovss xmm0, xmm1, xmm2",
            "vmovsd xmm0, xmm1, xmm2",
            "vaddps ymm0, ymm1, ymm2",
            "vsubpd xmm0, xmm1, xmm2",
            "vmulss xmm0, xmm1, dword ptr [rdi]",
            "vdivsd xmm0, xmm1, xmm2",
            "vpxor ymm0, ymm1, ymm2",
            "vpand xmm0, xmm1, xmm2",
            "vpor ymm0, ymm1, ymmword ptr [rdi]",
            "vpshufd ymm0, ymm1, 0x1b",
            "vinsertf128 ymm0, ymm1, xmm2, 0x1",
            "vextractf128 xmm0, ymm1, 0x1",
            "vbroadcastss ymm0, dword ptr [rdi]",
            "vbroadcastsd ymm0, qword ptr [rdi]",
            "vfmadd213ss xmm0, xmm1, xmm2",
            "vfmadd231sd xmm0, xmm1, xmm2",
            "vfmsub213ss xmm0, xmm1, xmm2",
            "vfnmadd231sd xmm0, xmm1, xmm2",
            "vfmadd213ps ymm0, ymm1, ymm2",
            "vfmadd231pd ymm0, ymm1, ymm2",
            "vcomiss xmm0, xmm1",
            "vucomisd xmm0, xmm1",
            "vcvtdq2pd ymm0, xmm1",
            "vpmovmskb eax, ymm0",
            "crc32 eax, dword ptr [rdi]",
            "crc32 rax, rcx",
        ):
            pfx, mnem, ops = lift64.parse_insn_text(txt)
            ins = lift64.Insn(0x1000, 4, txt, pfx, mnem, ops)
            unimpl = []
            code = lift64.lift_insn(ins, {0x1000}, False, unimpl)
            self.assertEqual(unimpl, [], f"failed on {txt}")
            self.assertTrue(len(code) > 0)

    def test_dead_flag_elimination(self):
        insns = [
            lift64.Insn(0x1000, 3, "xor eax, eax", "", "xor", ["eax", "eax"]),
            lift64.Insn(0x1003, 3, "add rax, rbx", "", "add", ["rax", "rbx"]),
            lift64.Insn(0x1006, 3, "shl rax, 2", "", "shl", ["rax", "2"]),
            lift64.Insn(0x1009, 3, "cmp rax, rcx", "", "cmp", ["rax", "rcx"]),
            lift64.Insn(0x100c, 2, "je 0x1014", "", "je", ["0x1014"]),
            lift64.Insn(0x100e, 3, "add rax, 1", "", "add", ["rax", "1"]),
            lift64.Insn(0x1011, 3, "adc rdx, 0", "", "adc", ["rdx", "0"]),
            lift64.Insn(0x1014, 1, "ret", "", "ret", []),
        ]
        dead = lift64.compute_dead_flags(insns)
        # First three ALU ops are killed by cmp; cmp and add-before-adc stay live.
        self.assertEqual(dead[:5], [True, True, True, False, False])
        self.assertFalse(dead[5])
        unimpl = []
        code = lift64.emit_function_c(lift64.LiftedFunc(0x1000, "f", insns), unimpl)
        self.assertEqual(unimpl, [])
        self.assertNotIn("f_shl(", code)
        self.assertIn("f_add(c, _r_rax, 0x1ULL, 64)", code)
        self.assertIn("f_adc(c, _r_rdx, 0x0ULL, 64)", code)

    def test_godot4_insns_and_atomics(self):
        for txt, needle in (
            ("xchg dword ptr [r10], ecx", "__atomic_exchange_n"),
            ("mfence", "__atomic_thread_fence"),
            ("cpuid", "0x00982201"),
            ("vcvtph2ps xmm0, xmm1", "rt_f16_to_f32"),
            ("vcvtps2ph xmm0, xmm1, 0x0", "rt_f32_to_f16"),
            ("shrx eax, ecx, edx", ">>"),
            ("bzhi rax, rcx, rdx", "SET64"),
            ("andn eax, ecx, edx", "~"),
            ("movsldup xmm0, xmm1", "xmm[0]"),
            ("blendps xmm0, xmm1, 0x5", "xmm[0]"),
            ("phminposuw xmm0, xmm1", "xmm[0]"),
            ("fpatan", "atan2"),
            ("fsincos", "sin("),
        ):
            pfx, mnem, ops = lift64.parse_insn_text(txt)
            ins = lift64.Insn(0x1000, 4, txt, pfx, mnem, ops)
            unimpl = []
            code = lift64.lift_insn(ins, {0x1000}, False, unimpl)
            self.assertEqual(unimpl, [], f"failed on {txt}")
            self.assertIn(needle, code, f"missing {needle} for {txt}")
        # Verify stack-local [rsp] ops use RS/WS and known direct calls emit fn_...(c).
        insns = [
            lift64.Insn(0x1000, 4, "mov eax, dword ptr [rsp + 0x10]", "", "mov", ["eax", "dword ptr [rsp + 0x10]"]),
            lift64.Insn(0x1004, 4, "mov dword ptr [rsp + 0x18], eax", "", "mov", ["dword ptr [rsp + 0x18]", "eax"]),
            lift64.Insn(0x1008, 5, "call 0x2000", "", "call", ["0x2000"]),
            lift64.Insn(0x100d, 5, "jmp 0x2010", "", "jmp", ["0x2010"]),
        ]
        unimpl = []
        code = lift64.emit_function_c(lift64.LiftedFunc(0x1000, "opt", insns), unimpl, direct_addrs={0x2000, 0x2010})
        self.assertEqual(unimpl, [])
        self.assertIn("RS32(", code)
        self.assertIn("WS32(", code)
        self.assertIn("fn_2000(c);", code)
        self.assertIn("fn_2010(c); return;", code)

    def test_extended_isa_and_crypto(self):
        cases = [
            # AES-NI + PCLMULQDQ (SSE & VEX)
            "aesenc xmm0, xmm1",
            "aesenclast xmm0, xmmword ptr [rax]",
            "aesdec xmm2, xmm3",
            "aesdeclast xmm2, xmm3",
            "aesimc xmm0, xmm1",
            "aeskeygenassist xmm0, xmm1, 0x01",
            "pclmulqdq xmm0, xmm1, 0x11",
            "vaesenc xmm0, xmm1, xmm2",
            "vaesenclast xmm0, xmm1, xmm2",
            "vaesdec xmm0, xmm1, xmm2",
            "vaesdeclast xmm0, xmm1, xmm2",
            "vaesimc xmm0, xmm1",
            "vaeskeygenassist xmm0, xmm1, 0x02",
            "vpclmulqdq xmm0, xmm1, xmm2, 0x00",
            # SHA-NI
            "sha1rnds4 xmm0, xmm1, 0x0",
            "sha1nexte xmm0, xmm1",
            "sha1msg1 xmm0, xmm1",
            "sha1msg2 xmm0, xmm1",
            "sha256rnds2 xmm0, xmm1, xmm0",
            "sha256msg1 xmm0, xmm1",
            "sha256msg2 xmm0, xmm1",
            # BMI1 / BMI2 / ADX / MOVBE / GP / XSAVE
            "bextr rax, rbx, rcx",
            "blsi eax, ebx",
            "blsmsk rax, rbx",
            "blsr ecx, edx",
            "mulx r8, r9, r10",
            "pdep rax, rbx, rcx",
            "pext eax, ebx, ecx",
            "adcx rax, rbx",
            "adox ecx, edx",
            "movbe eax, dword ptr [rdi]",
            "movbe qword ptr [rsi], rax",
            "xlatb",
            "lodsd",
            "loop 0x1000",
            "enter 0x20, 0x0",
            "fxsave [rsp]",
            "fxrstor [rsp]",
            # SSE3 / SSSE3 / SSE4.1 / SSE4.2
            "pcmpestri xmm0, xmm1, 0x0c",
            "pcmpestrm xmm0, xmm1, 0x40",
            "pcmpistrm xmm0, xmm1, 0x08",
            "haddpd xmm0, xmm1",
            "hsubps xmm0, xmm1",
            "hsubpd xmm0, xmm1",
            "blendpd xmm0, xmm1, 0x2",
            "dppd xmm0, xmm1, 0x31",
            "mpsadbw xmm0, xmm1, 0x0",
            "phaddw xmm0, xmm1",
            "phaddsw xmm0, xmm1",
            "phsubw xmm0, xmm1",
            "phsubd xmm0, xmm1",
            "phsubsw xmm0, xmm1",
            "pmaddubsw xmm0, xmm1",
            "pmulhrsw xmm0, xmm1",
            "psignb xmm0, xmm1",
            "psignw xmm0, xmm1",
            "psignd xmm0, xmm1",
            # AVX / AVX2 / FMA3 (128-bit & 256-bit)
            "vbroadcasti128 ymm0, xmmword ptr [rax]",
            "vpbroadcastb ymm0, xmm1",
            "vpbroadcastd ymm0, dword ptr [rax]",
            "vpbroadcastq ymm0, xmm1",
            "vperm2i128 ymm0, ymm1, ymm2, 0x21",
            "vperm2f128 ymm0, ymm1, ymm2, 0x30",
            "vpermq ymm0, ymm1, 0x4e",
            "vpermd ymm0, ymm1, ymm2",
            "vpermps ymm0, ymm1, ymm2",
            "vpermilps ymm0, ymm1, 0x1b",
            "vpermilpd ymm0, ymm1, ymm2",
            "vpsllvd ymm0, ymm1, ymm2",
            "vpsrlvq ymm0, ymm1, ymm2",
            "vpsravd ymm0, ymm1, ymm2",
            "vpmaskmovd ymm0, ymm1, ymmword ptr [rax]",
            "vmaskmovps ymmword ptr [rax], ymm1, ymm2",
            "vgatherdps ymm0, dword ptr [rax + ymm1*4], ymm2",
            "vpgatherdq ymm0, qword ptr [rax + xmm1*8], ymm2",
            "vmovmskps eax, ymm0",
            "vmovmskpd eax, ymm0",
            "vptest ymm0, ymm1",
            "vtestps ymm0, ymm1",
            "vpblendd ymm0, ymm1, ymm2, 0x55",
            "vfmadd132ps ymm0, ymm1, ymm2",
            "vfmsub213pd ymm0, ymm1, ymm2",
            "vfnmadd231ps ymm0, ymm1, ymm2",
            "vfnmsub132pd xmm0, xmm1, xmm2",
            # VSIB scale-before-register (LLVM objdump format)
            "vpgatherdd xmm0, dword ptr [rax + 4*xmm4], xmm2",
            # MMX (mm0..mm7)
            "movq mm0, qword ptr [rax]",
            "movd mm1, eax",
            "paddw mm0, mm1",
            "psubusb mm0, mm1",
            "pmullw mm0, mm1",
            "pmulhw mm0, mm1",
            "pmaddwd mm0, mm1",
            "pxor mm0, mm1",
            "por mm0, mm1",
            "pand mm0, mm1",
            "psllw mm0, 0x2",
            "psrad mm0, 0x3",
            "punpcklbw mm0, mm1",
            "packuswb mm0, mm1",
            "pshufw mm0, mm1, 0xe4",
            "pcmpeqb mm0, mm1",
            "pmovmskb eax, mm0",
            # x87 integer-mem & fcompi
            "fiadd dword ptr [rax]",
            "fisub dword ptr [rcx]",
            "fimul word ptr [rdx]",
            "ficomp dword ptr [rsi]",
            "fcompi st(1)",
            "fcompp",
            # AVX-512 ZMM, opmask k0..k7, broadcast {1to16}
            "kmovw k1, eax",
            "kandw k2, k1, k3",
            "kortestw k1, k2",
            "vmovdqu32 zmm0 {k1}{z}, zmmword ptr [rax]",
            "vmovdqu64 zmmword ptr [rax] {k1}, zmm1",
            "vpxord zmm1, zmm2, zmm3",
            "vpaddd zmm0 {k2}, zmm1, dword ptr [rcx]{1to16}",
            "vfmadd213ps zmm0, zmm1, zmm2",
            "vpbroadcastd zmm0, eax",
            "vpcmpeqd k1, zmm0, zmm1",
            "vpmovm2d zmm0, k1",
            "vpmovd2m k2, zmm0",
            "vextracti64x4 ymm0, zmm1, 0x1",
            "vinserti64x4 zmm0, zmm1, ymm2, 0x1",
            "vpermq zmm0, zmm1, 0x4e",
            "vfmaddsub213ps ymm0, ymm1, ymm2",
            "vfmsubadd231pd ymm0, ymm1, ymm2",
            "vcvtps2pd ymm0, xmm1",
            "vcvtpd2ps xmm0, ymm1",
            "vcvtpd2dq xmm0, ymm1",
            "vpmovsxwd ymm0, xmm1",
            "vpaddd ymm0, ymm1, ymm2",
            "vpshufb ymm0, ymm1, ymm2",
            "vpalignr ymm0, ymm1, ymm2, 0x4",
            "vblendps ymm0, ymm1, ymm2, 0xa",
            "vroundps ymm0, ymm1, 0x1",
            "vsqrtps ymm0, ymm1",
            "vmovshdup ymm0, ymm1",
            "vhaddps ymm0, ymm1, ymm2",
            "vpaddd xmm0, xmm1, xmm0",
            "vcomiss xmm0, xmm1",
            "vucomisd xmm0, xmm1",
            "vpshufd ymm0, ymm1, 0x1b",
            "rdfsbase rax",
            "rdgsbase eax",
            "wrfsbase rax",
            "wrgsbase rbx",
            "salc",
            "femms",
            # x87 FPU completion
            "fptan",
            "fxtract",
            "fucomip st(0), st(1)",
            "ftst",
            "ffree st(0)",
            "fincstp",
            "fdecstp",
        ]
        lifted_stmts = []
        for txt in cases:
            pfx, mnem, ops = lift64.parse_insn_text(txt)
            ins = lift64.Insn(0x1000, 4, txt, pfx, mnem, ops)
            unimpl = []
            code = lift64.lift_insn(ins, {0x1000}, False, unimpl)
            self.assertEqual(unimpl, [], f"UNIMPLEMENTED: {txt}")
            lifted_stmts.append(code)

        # Compile EVERY lifted C snippet + execute FIPS-197 AES-128, PCLMULQDQ, SHA-NI, BMI2, SSE4.2 self-checks!
        rt_dir = os.path.join(os.path.dirname(__file__), "..", "runtime")
        c_src = (
            '#include "cpu64.h"\n#include <assert.h>\n#include <stdio.h>\n'
            'void _compile_check(CPU64 *c) {\nL_1000:\n'
            + "\n".join(f"  {s}" for s in lifted_stmts)
            + '\n}\n'
            'static Xmm128 aes128_expand(Xmm128 k, Xmm128 g) {\n'
            '  uint32_t t = g.d[3];\n'
            '  k.d[0] ^= t; k.d[1] ^= k.d[0]; k.d[2] ^= k.d[1]; k.d[3] ^= k.d[2];\n'
            '  return k;\n'
            '}\n'
            'int main(void) {\n'
            '  /* FIPS-197 Appendix B AES-128 vector */\n'
            '  static const uint8_t pt[16] = {0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34};\n'
            '  static const uint8_t ky[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};\n'
            '  static const uint8_t ct[16] = {0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32};\n'
            '  static const uint8_t rcon[10] = {1,2,4,8,16,32,64,128,27,54};\n'
            '  Xmm128 rk[11], st;\n'
            '  memcpy(&rk[0], ky, 16); memcpy(&st, pt, 16);\n'
            '  for (int i = 0; i < 10; i++) rk[i+1] = aes128_expand(rk[i], f_aeskeygenassist(rk[i], rcon[i]));\n'
            '  st.q[0] ^= rk[0].q[0]; st.q[1] ^= rk[0].q[1];\n'
            '  for (int i = 1; i < 10; i++) st = f_aesenc(st, rk[i], 0);\n'
            '  st = f_aesenc(st, rk[10], 1);\n'
            '  assert(memcmp(&st, ct, 16) == 0);\n'
            '  /* Decrypt back via f_aesimc + f_aesdec */\n'
            '  st.q[0] ^= rk[10].q[0]; st.q[1] ^= rk[10].q[1];\n'
            '  for (int i = 9; i >= 1; i--) st = f_aesdec(st, f_aesimc(rk[i]), 0);\n'
            '  st = f_aesdec(st, rk[0], 1);\n'
            '  assert(memcmp(&st, pt, 16) == 0);\n'
            '  /* PCLMULQDQ */\n'
            '  Xmm128 pa = {.q = {0x3ULL, 0}}, pb = {.q = {0x5ULL, 0}};\n'
            '  Xmm128 pr = f_pclmulqdq(pa, pb, 0x00);\n'
            '  assert(pr.q[0] == 0xFULL && pr.q[1] == 0ULL);\n'
            '  /* BMI2 PDEP / PEXT */\n'
            '  assert(f_pdep(0x5ULL, 0x00FF00FFULL) == 0x5ULL);\n'
            '  assert(f_pext(0xA5A5ULL, 0x0F0FULL) == 0x55ULL);\n'
            '  assert(f_pdep(f_pext(0x123456789ABCDEF0ULL, 0xF0F0F0F0F0F0F0F0ULL), 0xF0F0F0F0F0F0F0F0ULL) == 0x1030507090B0D0F0ULL);\n'
            '  /* SSE4.2 PCMPESTRI / PCMPESTRM */\n'
            '  CPU64 cpu = {0}; Xmm128 s1 = {0}, s2 = {0};\n'
            '  memcpy(&s1, "lo", 2); memcpy(&s2, "hello", 5);\n'
            '  cpu.rax = 2; cpu.rdx = 5;\n'
            '  f_pcmpestri(&cpu, s1, s2, 0x0c);\n'
            '  assert(cpu.rcx == 3 && cpu.cf == 1);\n'
            '  f_pcmpestrm(&cpu, s1, s2, 0x0c);\n'
            '  assert(cpu.xmm[0].d[0] == (1U << 3));\n'
            '  return 0;\n'
            '}\n'
        )
        with tempfile.TemporaryDirectory() as d:
            c_path = os.path.join(d, "isa_check.c")
            bin_path = os.path.join(d, "isa_check")
            with open(c_path, "w") as f:
                f.write(c_src)
            r = subprocess.run(["clang", "-O1", "-Wall", "-Wextra", "-Wno-unused-label", "-Wno-unused-parameter", f"-I{rt_dir}", c_path, "-lm", "-o", bin_path], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"clang failed:\n{r.stderr}")
            r2 = subprocess.run([bin_path], capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, f"isa_check failed:\n{r2.stderr}")

    def test_leaf_gpr_promotion(self):
        insns = []
        addr = 0x4000
        for txt in ("xor eax, eax", "add eax, edi", "add eax, esi", "add eax, edi", "ret", "nop"):
            pfx, mnem, ops = lift64.parse_insn_text(txt)
            insns.append(lift64.Insn(addr, 2, txt, pfx, mnem, ops))
            addr += 2
        fn = lift64.LiftedFunc(0x4000, "leaf_sum", insns)
        code = lift64.emit_function_c(fn, [], direct_addrs={addr})
        self.assertIn("CPU64 * __restrict c", code)
        self.assertIn("uint64_t _r_rax = c->rax", code)
        self.assertIn("c->rax = _r_rax;", code)
        self.assertNotIn(f"fn_{addr:x}(c)", code)

        # Verify 64-bit pushf/popf, 32-bit pushfd/popfd, and format-safe unimplemented emission
        self.assertIn("push64(c,", lift64.lift_insn(lift64.Insn(0x1000, 1, "pushf", [], "pushf", []), set(), False, []))
        self.assertIn("pop64(c)", lift64.lift_insn(lift64.Insn(0x1000, 1, "popf", [], "popf", []), set(), False, []))
        p32 = lift64.lift_insn(lift64.Insn(0x1000, 1, "pushfd", [], "pushfd", []), set(), False, [], is_arch32=True)
        self.assertIn("push32(c,", p32)
        self.assertNotIn("pack_rflags", p32)
        un = []
        fn_un = lift64.LiftedFunc(0x5000, "avx512_unimpl", [
            lift64.Insn(0x5000, 4, "vpermq ymm0 {k7}, ymm1, 0", [], "vpermq", ["ymm0 {k7}", "ymm1", "0"]),
        ])
        self.assertIn("fputs(", lift64.emit_function_c(fn_un, un))

    def test_lifter_regressions(self):
        # 1. Leaf GPR promotion must be skipped when SSE4.2 f_pcmp* mutates c->rcx directly.
        insns = []
        addr = 0x6000
        for txt in ("pcmpistri xmm0, xmmword ptr [rax], 0x0c", "add rax, rcx", "add rax, rcx", "ret"):
            pfx, mnem, ops = lift64.parse_insn_text(txt)
            insns.append(lift64.Insn(addr, 4, txt, pfx, mnem, ops))
            addr += 4
        code = lift64.emit_function_c(lift64.LiftedFunc(0x6000, "pcmp_leaf", insns), [])
        self.assertIn("f_pcmpistri(", code)
        self.assertNotIn("_r_rcx", code)

        # 2. bt/bts [mem], reg must compute signed floor-div byte offset rather than masking bit to 0..31.
        for txt in ("bt dword ptr [rax], ecx", "bts qword ptr [rax], rcx"):
            pfx, mnem, ops = lift64.parse_insn_text(txt)
            ins = lift64.Insn(0x7000, 4, txt, pfx, mnem, ops)
            unimpl = []
            stmt = lift64.lift_insn(ins, {0x7000}, False, unimpl)
            self.assertEqual(unimpl, [])
            self.assertIn("_bo / 8", stmt)
            self.assertIn("& 7U", stmt)

        # 3. _is_msvc_setjmp must accept both GNU [rcx + 8] and Apple llvm-objdump [rcx + 0x8].
        for off8 in ("[rcx + 8]", "[rcx + 0x8]"):
            sj = [
                lift64.Insn(0x8000, 3, "mov qword ptr [rcx], rdx", "", "mov", ["qword ptr [rcx]", "rdx"]),
                lift64.Insn(0x8003, 4, f"mov qword ptr {off8}, rbx", "", "mov", [f"qword ptr {off8}", "rbx"]),
                lift64.Insn(0x8007, 4, "mov qword ptr [rcx + 0x18], rbp", "", "mov", ["qword ptr [rcx + 0x18]", "rbp"]),
            ] + [lift64.Insn(0x800b + i, 1, "nop", "", "nop", []) for i in range(10)]
            self.assertTrue(lift64._is_msvc_setjmp(lift64.LiftedFunc(0x8000, "_setjmp", sj)))

    def test_unity_class_userdata_reads_follow_the_api_name(self):
        import struct
        base = 0x7001000000
        fn_ptr, off, name = 0x300, 0x308, 0x200
        img = bytearray(0x400)

        def put(pos, code, tgt):
            img[pos:pos + len(code)] = code
            pos += len(code)
            img[pos:pos + 4] = struct.pack("<i", tgt - (pos + 4))
            return pos + 4

        img[name:name + 31] = b"mono_class_get_userdata_offset\0"
        put(put(0x10, b"\x48\x8d\x15", name), b"\x48\x89\x05", fn_ptr)       # lea rdx, name; mov [fn], rax
        put(put(0x40, b"\xff\x15", fn_ptr), b"\x89\x05", off)                # call [fn]; mov [off], eax
        p = put(0x80, b"\x48\x63\x0d", off)                                  # Unity 2022: rcx + rax
        img[p:p + 4] = b"\x48\x8b\x14\x01"
        q = put(0xC0, b"\x48\x63\x05", off)                                  # Unity 6: other registers, gap
        img[q:q + 11] = b"\x45\x0f\xb6\xd9\x4c\x8b\xd2" + b"\x4e\x8b\x0c\x00"
        ov = lift64._unity_class_userdata_overrides(bytes(img), base)
        self.assertEqual(ov, {
            base + p: "SET64(c->rdx, rt_mono_class_get_userdata(c->rax));",
            base + q + 7: "SET64(c->r9, rt_mono_class_get_userdata(c->r8));",
        })
        self.assertEqual(lift64._unity_class_userdata_overrides(bytes(0x400), base), {})

    def test_lea_rip_targets_are_function_candidates(self):
        self.assertEqual(lift64._lea_rip_targets([
            lift64.Insn(0x1000, 7, "", "", "lea", ["rax", "[rip + 0x10]"]),
            lift64.Insn(0x1007, 7, "", "", "lea", ["rcx", "[rip - 0x7]"]),
            lift64.Insn(0x100E, 4, "", "", "lea", ["rcx", "[rax + 0x10]"]),
        ]), {0x1017, 0x1007})

    def test_unity_serialized_list_size_uses_host_offset(self):
        base = 0x7000100000
        read = bytes.fromhex("48 8b 45 bf 8b 48 18 89 4d 8f 48 8d 55 97 33 c9 ff 15")
        write = bytes.fromhex("83 7d df 01 75 3d 48 8b 45 bf 8b 4d 9f 89 48 18 48 8b 05")
        self.assertEqual(lift64._unity_list_size_sites(read + write, base), set())
        sites = lift64._unity_list_size_sites(read + bytes(115) + write, base)
        self.assertEqual(sites, {base + 4, base + 146})
        fn = lift64.LiftedFunc(base, "unity_serializer", [
            lift64.Insn(base + 4, 3, "", "", "mov", ["ecx", "dword ptr [rax + 0x18]"]),
            lift64.Insn(base + 146, 3, "", "", "mov", ["dword ptr [rax + 0x18]", "ecx"]),
            lift64.Insn(base + 149, 3, "", "", "mov", ["edx", "dword ptr [rax + 0x18]"]),
            lift64.Insn(base + 152, 1, "", "", "ret", []),
        ])
        code = lift64.emit_function_c(fn, [], unity_list_size_sites=sites)
        self.assertIn("SET32(_r_rcx, R32(rt_mono_list_size_address(_r_rax)))", code)
        self.assertIn("W32(rt_mono_list_size_address(_r_rax), GET32(_r_rcx))", code)
        self.assertEqual(code.count("rt_mono_list_size_address"), 2)

    def test_audit_fix_lifter_semantics(self):
        def _lift(txt: str, is_arch32: bool = False) -> str:
            pfx, mnem, ops = lift64.parse_insn_text(txt)
            unimpl = []
            code = lift64.lift_insn(lift64.Insn(0x1000, 4, txt, pfx, mnem, ops), {0x1000}, False, unimpl, is_arch32=is_arch32)
            self.assertEqual(unimpl, [], f"failed on {txt}")
            return code

        # 1. shld/shrd preserve CF across f_logic
        shld = _lift("shld eax, ebx, 1")
        shrd = _lift("shrd eax, ebx, 1")
        for s in (shld, shrd):
            self.assertIn("uint8_t _cf =", s)
            self.assertIn("c->cf = _cf;", s)
            self.assertLess(s.index("f_logic("), s.index("c->cf = _cf;"))

        # 2. AVX-512 signed vs unsigned vpcmpgt
        self.assertIn("int64_t _a = (int64_t)_a0.sd[_i]", _lift("vpcmpgtd k1, zmm0, zmm1"))
        self.assertIn("uint64_t _a = (uint64_t)_a0.d[_i]", _lift("vpcmpgtud k1, zmm0, zmm1"))

        # 3. lock bts/btr/btc use atomic fetch ops and overflow-safe floor division
        lbts = _lift("lock bts dword ptr [rdi], ecx")
        lbtr = _lift("lock btr qword ptr [rdi], rcx")
        lbtc_imm = _lift("lock btc dword ptr [rdi], 5")
        self.assertIn("__atomic_fetch_or((uint8_t *)RT_PTR(_ea), _mk, __ATOMIC_SEQ_CST)", lbts)
        self.assertIn("(((_bo + 1) / 8) - 1)", lbts)
        self.assertIn("__atomic_fetch_and((uint8_t *)RT_PTR(_ea), (uint8_t)(~_mk), __ATOMIC_SEQ_CST)", lbtr)
        self.assertIn("__atomic_fetch_xor((uint8_t *)RT_PTR(_ea), _mk, __ATOMIC_SEQ_CST)", lbtc_imm)

        # 4. pop [rsp+disp] pops into temp before EA computation
        pop64 = _lift("pop qword ptr [rsp + 8]")
        pop32 = _lift("pop dword ptr [esp + 4]", is_arch32=True)
        self.assertTrue(pop64.startswith("{ uint64_t _pv = pop64(c);"))
        self.assertIn("_pv", pop64.split(";", 1)[1])
        self.assertTrue(pop32.startswith("{ uint32_t _pv = pop32(c);"))

        # 5. SSE packed shift counts stay 64-bit
        self.assertIn("uint64_t _sh =", _lift("psllq xmm0, xmm1"))
        self.assertIn("uint64_t _sh =", _lift("psrad xmm0, xmm1"))

        # Runtime sanity check for shld/shrd CF, signed vpcmpgtd, lock bts negative bit, and pop [rsp+8]
        rt_dir = os.path.join(REPO_ROOT, "runtime")
        c_src = (
            '#include "cpu64.h"\n#include <assert.h>\n#include <stdlib.h>\n'
            'int main(void) {\n'
            '  CPU64 cpu = {0}; CPU64 *c = &cpu;\n'
            '  uint8_t *mem = (uint8_t *)calloc(1, 0x2000);\n'
            '  c->rax = 0x80000000ULL; c->rbx = 0;\n'
            f'  {shld}\n'
            '  assert(c->rax == 0 && c->cf == 1);\n'
            '  c->rax = 1; c->rbx = 0;\n'
            f'  {shrd}\n'
            '  assert(c->rax == 0 && c->cf == 1);\n'
            '  c->xmm[0].sd[0] = -1; c->xmm[1].sd[0] = 1;\n'
            '  c->xmm[0].sd[1] = 2;  c->xmm[1].sd[1] = -3;\n'
            f'  {_lift("vpcmpgtd k1, zmm0, zmm1")}\n'
            '  assert((c->kreg[1] & 3ULL) == 2ULL);\n'
            '  c->rdi = (uint64_t)(uintptr_t)(mem + 0x100); c->rcx = (uint64_t)-1;\n'
            f'  {lbts}\n'
            '  assert(c->cf == 0 && mem[0x0ff] == 0x80);\n'
            '  c->rsp = (uint64_t)(uintptr_t)(mem + 0x200);\n'
            '  W64(c->rsp, 0x12345678ULL); W64(c->rsp + 0x10, 0);\n'
            f'  {pop64}\n'
            '  assert(c->rsp == (uint64_t)(uintptr_t)(mem + 0x208) && R64((uint64_t)(uintptr_t)(mem + 0x210)) == 0x12345678ULL);\n'
            '  free(mem);\n'
            '  return 0;\n'
            '}\n'
        )
        with tempfile.TemporaryDirectory() as d:
            c_path = os.path.join(d, "audit_check.c")
            bin_path = os.path.join(d, "audit_check")
            with open(c_path, "w") as f:
                f.write(c_src)
            r = subprocess.run(["clang", "-O1", f"-I{rt_dir}", c_path, "-lm", "-o", bin_path], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"clang failed:\n{r.stderr}")
            r2 = subprocess.run([bin_path], capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, f"audit_check failed:\n{r2.stderr}")

    def test_pic_jump_table_excluded_from_missing_roots(self):
        if not x86dec.available():
            self.skipTest("libcapstone not installed")
        base = 0x7000001000
        code = bytearray([
            # 0x1000: lea rdx, [rip + 0x19] -> 0x1020 (PIC jump table, swallowed at 0x101e)
            0x48, 0x8D, 0x15, 0x19, 0x00, 0x00, 0x00,
            # 0x1007: movsxd rax, dword ptr [rdx + rcx*4]
            0x48, 0x63, 0x04, 0x8A,
            # 0x100b: add rax, rdx; jmp rax
            0x48, 0x01, 0xD0, 0xFF, 0xE0,
            # 0x1010: lea rdi, [rip + 0x19] -> 0x1030 (plain code pointer, swallowed at 0x102f)
            0x48, 0x8D, 0x3D, 0x19, 0x00, 0x00, 0x00,
            # 0x1017: ret
            0xC3,
        ])
        code += b"\x90" * (0x1E - len(code))
        code += b"\xB8\x00\x00\x00\x00\xC3"  # 0x101e..0x1023 swallows 0x1020
        code += b"\x90" * (0x2F - len(code))
        code += b"\xB8\x00\x00\x00\x00\xC3"  # 0x102f..0x1034 swallows 0x1030
        with tempfile.TemporaryDirectory() as d:
            img = os.path.join(d, "pic.bin")
            with open(img, "wb") as f:
                f.write(code)
            funcs = lift64.disassemble_module(
                img, base, [base], is_pe=True,
                image_path=img, map_addr=base,
                exec_ranges=[[base, base + len(code)]],
            )
            addrs = {fn.addr for fn in funcs}
            self.assertNotIn(base + 0x20, addrs)
            self.assertIn(base + 0x30, addrs)


class TestSetjmpScan(unittest.TestCase):
    def test_setjmp_is_known_to_every_chunk(self):
        """A call to _setjmp from another chunk is emitted as a host sigsetjmp site."""
        import lift64
        base = 0x7000001000
        img = bytearray(b"\xcc" * 0x3000)
        setjmp, thunk, caller = base + 0x2800, base + 0x1000, base + 0x100
        img[0x2800:0x280B] = lift64._MSVC_SETJMP_SIG
        img[0x1000:0x1005] = b"\xe9" + (setjmp - thunk - 5).to_bytes(4, "little", signed=True)
        found = lift64._scan_msvc_setjmps(bytes(img), base, [(base, base + 0x3000)], [caller, thunk, setjmp])
        self.assertEqual(found, {setjmp, thunk})
        self.assertEqual(lift64._scan_msvc_setjmps(bytes(img), base, [(base, base + 0x2000)], [caller, thunk]), set())


class TestGenVulkan64(unittest.TestCase):
    def test_vk_xml_parses_core_commands(self):
        if not os.path.exists(gen_vulkan64.DEFAULT_VK_XML):
            self.skipTest("vk.xml not installed")
        cmds, _ = gen_vulkan64.parse_vk_xml(gen_vulkan64.DEFAULT_VK_XML)
        self.assertGreater(len(cmds), 500)
        self.assertEqual(cmds["vkCreateInstance"], ("u", ["p", "p", "p"]))
        self.assertEqual(cmds["vkCmdSetViewport"], ("v", ["p", "u", "u", "p"]))
        self.assertEqual(cmds["vkCmdSetDepthBias"], ("v", ["p", "f", "f", "f"]))
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "vk.inc")
            ncmds, nsigs = gen_vulkan64.generate(gen_vulkan64.DEFAULT_VK_XML, out)
            self.assertGreater(ncmds, 500)
            self.assertGreater(nsigs, 30)


class TestPePrep64(unittest.TestCase):
    def test_pe64_prepare_and_lift_cross_dll(self):
        lld_link = "/opt/homebrew/bin/lld-link"
        if not os.path.exists(lld_link):
            self.skipTest("lld-link not installed")
        with tempfile.TemporaryDirectory() as d:
            dll_c = os.path.join(d, "helper.c")
            dll_o = os.path.join(d, "helper.obj")
            dll_p = os.path.join(d, "helper.dll")
            dll_lib = os.path.join(d, "helper.lib")
            exe_c = os.path.join(d, "app.c")
            exe_o = os.path.join(d, "app.obj")
            exe_p = os.path.join(d, "app.exe")

            with open(dll_c, "w") as f:
                f.write("__declspec(dllexport) int helper_add(int a, int b) { return a + b + 5; }\n")
            with open(exe_c, "w") as f:
                f.write(
                    "__declspec(dllimport) int helper_add(int a, int b);\n"
                    "int main(void) { return helper_add(10, 20); }\n"
                )
            subprocess.check_call(["clang", "-target", "x86_64-pc-windows-msvc", "-O2", "-c", dll_c, "-o", dll_o])
            subprocess.check_call([lld_link, "/dll", "/noentry", f"/implib:{dll_lib}", dll_o, f"/out:{dll_p}"])
            subprocess.check_call(["clang", "-target", "x86_64-pc-windows-msvc", "-O2", "-c", exe_c, "-o", exe_o])
            subprocess.check_call([lld_link, "/entry:main", "/subsystem:console", exe_o, dll_lib, f"/out:{exe_p}"])

            prep_dir = os.path.join(d, "prep")
            lift_dir = os.path.join(d, "lift")
            layout = peprep64.prepare_pe_modules([exe_p, dll_p], prep_dir)
            self.assertEqual(layout["format"], "pe64")
            self.assertEqual(layout["abi"], "win64")
            self.assertEqual(len(layout["modules"]), 2)
            # helper_add resolved inside guest DLL -> 0 external host imports!
            self.assertEqual(len(layout["imports"]), 0)
            self.assertIn("helper_add", layout["modules"][1]["exports"])

            res = lift64.lift_layout(os.path.join(prep_dir, "layout.json"), lift_dir, shards=2, strict=True)
            self.assertEqual(res["unimpl"], [])
            self.assertGreaterEqual(res["funcs"], 2)

            rep = audit_pe64.audit_target(d, main_exe="app.exe", lift_audit=True)
            self.assertEqual(rep["modules"], 2)
            self.assertEqual(rep["missing_imports"], 0)
            self.assertEqual(rep["unimpl_mnemonics"], [])
            self.assertIn("D3D11CreateDeviceAndSwapChain", audit_pe64.collect_implemented_shims())


class TestGenStatus(unittest.TestCase):
    def test_squarify_and_svg_bounds(self):
        rects = gen_status.squarify_layout([("a", 50.0), ("b", 30.0), ("c", 20.0)], 0, 0, 400, 200)
        self.assertEqual(len(rects), 3)
        total_area = sum(rw * rh for _, _, _, rw, rh in rects)
        self.assertAlmostEqual(total_area, 80000.0, places=2)
        svg = gen_status.render_full_svg({"kernel32": (10, 20)}, {"GPR": (5, 5)})
        self.assertIn("<svg", svg)
        self.assertIn("kernel32", svg)
        self.assertIn("GPR", svg)


class TestPackageMacOSApp(unittest.TestCase):
    def test_clone_tree_deref_and_skip(self):
        import package_macos_app
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "src")
            ext = os.path.join(d, "ext")
            dst = os.path.join(d, "dst")
            os.makedirs(os.path.join(src, "cfg"))
            os.makedirs(ext)
            with open(os.path.join(ext, "real.bin"), "wb") as f:
                f.write(b"DATA")
            os.symlink(os.path.join(ext, "real.bin"), os.path.join(src, "linked.bin"))
            with open(os.path.join(src, "cfg", "video.txt"), "w") as f:
                f.write("skipme")
            n = package_macos_app.clone_tree_deref(src, dst, {"cfg/video.txt"})
            self.assertEqual(n, 1)
            out_f = os.path.join(dst, "linked.bin")
            self.assertTrue(os.path.isfile(out_f) and not os.path.islink(out_f))
            with open(out_f, "rb") as rf:
                self.assertEqual(rf.read(), b"DATA")
            self.assertFalse(os.path.exists(os.path.join(dst, "cfg", "video.txt")))

    def test_clone_tree_deref_cycle_and_escape_guard(self):
        import package_macos_app
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "src")
            ext = os.path.join(d, "ext")
            dst = os.path.join(d, "dst")
            os.makedirs(src)
            os.makedirs(os.path.join(ext, "sub"))
            with open(os.path.join(src, "ok.bin"), "wb") as f:
                f.write(b"OK")
            with open(os.path.join(ext, "secret.bin"), "wb") as f:
                f.write(b"NO")
            with open(os.path.join(ext, "sub", "nested.bin"), "wb") as f:
                f.write(b"NO")
            os.symlink(src, os.path.join(src, "loop"))
            os.symlink(os.path.join(ext, "secret.bin"), os.path.join(src, "esc.bin"))
            os.symlink(os.path.join(ext, "sub"), os.path.join(src, "esc_dir"))
            n = package_macos_app.clone_tree_deref(src, dst, set(), allow_external=False)
            self.assertEqual(n, 1)
            self.assertTrue(os.path.isfile(os.path.join(dst, "ok.bin")))
            self.assertFalse(os.path.exists(os.path.join(dst, "esc.bin")))
            self.assertFalse(os.path.exists(os.path.join(dst, "esc_dir")))


class TestGenOpenGL64(unittest.TestCase):
    def test_generate_opengl_shims(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "gl.inc")
            n = gen_opengl64.generate(out)
            self.assertGreaterEqual(n, 800)
            with open(out) as f:
                txt = f.read()
            self.assertIn("sh_glClearColor(", txt)
            self.assertIn("win64_arg_f(c, 0)", txt)
            self.assertIn("sh_glReadPixels(", txt)
            self.assertIn("g_gl_gen_shims[]", txt)


class TestRecompExe(unittest.TestCase):
    @staticmethod
    def _make_fake_pe64(managed: bool = False, is_dll: bool = False) -> bytes:
        buf = bytearray(512)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, 0x80)
        buf[0x80:0x84] = b"PE\x00\x00"
        chars = 0x2000 if is_dll else 0x0002
        struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 0, 0, 0, 0, 240, chars)
        opt = 0x80 + 24
        struct.pack_into("<H", buf, opt, 0x20B)
        struct.pack_into("<I", buf, opt + 56, 0x4000)
        struct.pack_into("<I", buf, opt + 108, 16)
        if managed:
            struct.pack_into("<II", buf, opt + 112 + 14 * 8, 0x2000, 0x48)
        return bytes(buf)

    def test_embedded_godot_pck_and_staging(self):
        with tempfile.TemporaryDirectory() as d:
            exe = os.path.join(d, "My_Game.x86_64.exe")
            pck_payload = b"GDPC" + b"\x02\x00\x00\x00" + b"GODOT_TEST_PCK_DATA" * 4
            with open(exe, "wb") as f:
                f.write(self._make_fake_pe64())
                f.write(pck_payload)
                f.write(struct.pack("<Q", len(pck_payload)))
                f.write(b"GDPC")
            # Add a host-shimmed DLL (skipped), a managed DLL (skipped), and a native GDExtension DLL (kept).
            with open(os.path.join(d, "steam_api64.dll"), "wb") as f:
                f.write(self._make_fake_pe64(is_dll=True))
            with open(os.path.join(d, "ManagedMod.dll"), "wb") as f:
                f.write(self._make_fake_pe64(managed=True, is_dll=True))
            with open(os.path.join(d, "libmyext.windows.dll"), "wb") as f:
                f.write(self._make_fake_pe64(is_dll=True))

            plan = recomp_exe.analyze_exe(exe)
            self.assertTrue(plan.is_godot)
            self.assertEqual(plan.display_name, "My Game")
            self.assertEqual(plan.embedded_pck_size, len(pck_payload))
            self.assertTrue(plan.needs_steam_dylib)
            self.assertEqual([os.path.basename(p) for p in plan.guest_dlls], ["libmyext.windows.dll"])

            work = os.path.join(d, "work")
            stage = recomp_exe.stage_game_dir(plan, work)
            extracted = os.path.join(stage, "My_Game.x86_64.pck")
            self.assertTrue(os.path.isfile(extracted))
            with open(extracted, "rb") as rf:
                self.assertEqual(rf.read(), pck_payload)
            # Placeholder exe is 0 bytes so .dmg does not ship duplicate Windows binary.
            self.assertEqual(os.path.getsize(os.path.join(stage, "My_Game.x86_64.exe")), 0)

    def test_patch_il_machine_to_arm64(self):
        with tempfile.TemporaryDirectory() as d:
            dll = os.path.join(d, "Steamworks.NET.dll")
            with open(dll, "wb") as f:
                f.write(self._make_fake_pe64(managed=True, is_dll=True))
            self.assertTrue(recomp_exe.patch_il_machine_to_arm64(dll))
            info = recomp_exe.inspect_pe(dll)
            self.assertEqual(info.machine, recomp_exe.IMAGE_FILE_MACHINE_ARM64)

    def test_unity_il2cpp_and_mono_detection(self):
        with tempfile.TemporaryDirectory() as d:
            il2 = os.path.join(d, "il2cpp_game")
            os.makedirs(os.path.join(il2, "SpaceGame_Data", "il2cpp_data"))
            exe1 = os.path.join(il2, "SpaceGame.exe")
            with open(exe1, "wb") as f:
                f.write(self._make_fake_pe64())
            for dll in ("UnityPlayer.dll", "GameAssembly.dll"):
                with open(os.path.join(il2, dll), "wb") as f:
                    f.write(self._make_fake_pe64(is_dll=True))
            p1 = recomp_exe.analyze_exe(exe1)
            self.assertTrue(p1.is_unity)
            self.assertEqual(p1.unity_backend, "IL2CPP")
            self.assertEqual(os.path.basename(p1.unity_data_dir or ""), "SpaceGame_Data")
            self.assertEqual(sorted(os.path.basename(x) for x in p1.guest_dlls), ["GameAssembly.dll", "UnityPlayer.dll"])

            mono = os.path.join(d, "mono_game")
            os.makedirs(os.path.join(mono, "Indie_Data", "Managed"))
            os.makedirs(os.path.join(mono, "MonoBleedingEdge", "EmbedRuntime"))
            exe2 = os.path.join(mono, "Indie.exe")
            with open(exe2, "wb") as f:
                f.write(self._make_fake_pe64())
            with open(os.path.join(mono, "UnityPlayer.dll"), "wb") as f:
                f.write(self._make_fake_pe64(is_dll=True))
            with open(os.path.join(mono, "MonoBleedingEdge", "EmbedRuntime", "mono-2.0-bdwgc.dll"), "wb") as f:
                f.write(self._make_fake_pe64(is_dll=True))
            p2 = recomp_exe.analyze_exe(exe2)
            self.assertTrue(p2.is_unity)
            self.assertEqual(p2.unity_backend, "Mono")
            # mono-2.0-bdwgc.dll is bridged natively via runtime/mono_bridge64.c, not lifted as guest x86_64
            self.assertNotIn("mono-2.0-bdwgc.dll", [os.path.basename(x) for x in p2.guest_dlls])
            self.assertIn("UnityPlayer.dll", [os.path.basename(x) for x in p2.guest_dlls])

    def test_resolve_dropped_input_zip_folder_installer_and_vst2(self):
        import zipfile
        with tempfile.TemporaryDirectory() as d:
            work = os.path.join(d, "work")
            os.makedirs(work)

            # 1) Folder containing a game exe + uninstaller -> picks the game exe
            gdir = os.path.join(d, "game_folder")
            os.makedirs(gdir)
            with open(os.path.join(gdir, "unins000.exe"), "wb") as f:
                f.write(self._make_fake_pe64())
            with open(os.path.join(gdir, "RealGame.exe"), "wb") as f:
                f.write(self._make_fake_pe64())
            mode, target = recomp_exe.resolve_dropped_input(gdir, work)
            self.assertEqual(mode, "app")
            self.assertEqual(os.path.basename(target), "RealGame.exe")

            # 2) ZIP archive containing nested folder + game exe -> extracts and picks it
            zpath = os.path.join(d, "bundle.zip")
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("MyIndie/MyIndie.exe", self._make_fake_pe64())
            mode_z, target_z = recomp_exe.resolve_dropped_input(zpath, work)
            self.assertEqual(mode_z, "app")
            self.assertEqual(os.path.basename(target_z), "MyIndie.exe")

            # 3) VST2 .dll detection
            vst_dll = os.path.join(d, "CoolSynth.dll")
            with open(vst_dll, "wb") as f:
                f.write(self._make_fake_pe64(is_dll=True) + b"\x00VSTPluginMain\x00")
            mode_v, target_v = recomp_exe.resolve_dropped_input(vst_dll, work)
            self.assertEqual(mode_v, "vst2")
            self.assertEqual(target_v, os.path.abspath(vst_dll))

            # 4) Installer signatures
            inno = os.path.join(d, "setup_inno.exe")
            nsis = os.path.join(d, "setup_nsis.exe")
            with open(inno, "wb") as f:
                f.write(self._make_fake_pe64() + b"Inno Setup Setup Data (6.0)")
            with open(nsis, "wb") as f:
                f.write(self._make_fake_pe64() + b"NullsoftInst")
            self.assertEqual(recomp_exe._is_installer_exe(inno), "inno")
            self.assertEqual(recomp_exe._is_installer_exe(nsis), "nsis")

    def test_unreal_and_multi_engine_detection(self):
        with tempfile.TemporaryDirectory() as d:
            # 1) Unreal Engine 4/5 layout: top-level bootstrapper resolves to Binaries/Win64/*-Win64-Shipping.exe
            ue = os.path.join(d, "MyUEGame")
            win64 = os.path.join(ue, "CoolProj", "Binaries", "Win64")
            os.makedirs(os.path.join(ue, "Engine", "Binaries", "Win64"))
            os.makedirs(os.path.join(ue, "CoolProj", "Content", "Paks"))
            os.makedirs(win64)
            stub = os.path.join(ue, "CoolProj.exe")
            ship = os.path.join(win64, "CoolProj-Win64-Shipping.exe")
            with open(stub, "wb") as f:
                f.write(self._make_fake_pe64())
            with open(ship, "wb") as f:
                f.write(self._make_fake_pe64())
            with open(os.path.join(win64, "nvapi64.dll"), "wb") as f:
                f.write(self._make_fake_pe64(is_dll=True))
            with open(os.path.join(win64, "CustomPlugin.dll"), "wb") as f:
                f.write(self._make_fake_pe64(is_dll=True))

            p_ue = recomp_exe.analyze_exe(stub)
            self.assertTrue(p_ue.is_unreal)
            self.assertEqual(p_ue.exe_path, os.path.abspath(ship))
            self.assertEqual(p_ue.game_root, os.path.abspath(ue))
            self.assertEqual(p_ue.launch_subdir, os.path.join("CoolProj", "Binaries", "Win64"))
            self.assertEqual(p_ue.display_name, "CoolProj")
            # nvapi64.dll is host-shimmed; CustomPlugin.dll is lifted as guest
            self.assertEqual([os.path.basename(x) for x in p_ue.guest_dlls], ["CustomPlugin.dll"])

            # 2) GameMaker detection (data.win)
            gm = os.path.join(d, "gm_game")
            os.makedirs(gm)
            gm_exe = os.path.join(gm, "Retro.exe")
            with open(gm_exe, "wb") as f:
                f.write(self._make_fake_pe64())
            with open(os.path.join(gm, "data.win"), "wb") as f:
                f.write(b"FORM\x00\x00\x00\x00")
            p_gm = recomp_exe.analyze_exe(gm_exe)
            self.assertEqual(p_gm.engine_tag, "GameMaker")
            pf_gm = audit_pe64.preflight_scan(gm_exe)
            self.assertIn("GameMaker", pf_gm["engines"])

    def test_write_run_script_quotes_special_chars(self):
        with tempfile.TemporaryDirectory() as d:
            game_dir = os.path.join(d, 'Game "1" $(id)')
            out_bin = os.path.join(d, "bin 'x'")
            os.makedirs(game_dir)
            sh_path = recomp_exe.write_run_script(d, out_bin, game_dir, None, None)
            with open(sh_path, encoding="utf-8") as f:
                txt = f.read()
            self.assertIn(f"export ELF64_WIN_ROOT='{game_dir}'", txt)
            self.assertIn(f"cd '{game_dir}'", txt)
            self.assertIn("exec ", txt)
            self.assertNotIn(f'"{game_dir}"', txt)


class TestCli(unittest.TestCase):
    def test_parse_path_and_discover_filters(self):
        self.assertEqual(
            recomp_cli.parse_user_path(r"/tmp/My\ Game/Level\ Up.exe"),
            "/tmp/My Game/Level Up.exe",
        )
        self.assertEqual(
            recomp_cli.parse_user_path("'/tmp/My Game/app.exe'"),
            "/tmp/My Game/app.exe",
        )
        with tempfile.TemporaryDirectory() as d:
            good = os.path.join(d, "CoolGame.exe")
            bad1 = os.path.join(d, "unins000.exe")
            bad2 = os.path.join(d, "SteamSetup.exe")
            for p in (good, bad1, bad2):
                open(p, "wb").close()
            found = recomp_cli.discover_exes([d], max_depth=2)
            self.assertEqual(found, [good])


class TestPreflightScan(unittest.TestCase):
    @staticmethod
    def _make_pe64_with_section(sec_name: bytes, subsystem: int = 3, entry_rva: int = 0x1000) -> bytes:
        pe_off = 0x80
        buf = bytearray(0x400)
        buf[:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, pe_off)
        buf[pe_off : pe_off + 4] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
        opt = pe_off + 24
        struct.pack_into("<H", buf, opt, 0x20B)
        struct.pack_into("<I", buf, opt + 16, entry_rva)
        struct.pack_into("<H", buf, opt + 68, subsystem)
        sec = opt + 0xF0
        buf[sec : sec + 8] = sec_name[:8].ljust(8, b"\x00")
        struct.pack_into("<IIIIIIHHI", buf, sec + 8, 0x1000, 0x1000, 0x100, 0x200, 0, 0, 0, 0, 0x60000020)
        return bytes(buf)

    def test_preflight_detects_drm_anticheat_driver_packer_and_mono(self):
        def _w(path: str, data: bytes) -> None:
            with open(path, "wb") as f:
                f.write(data)

        with tempfile.TemporaryDirectory() as d:
            # 1) SteamStub .bind blocker
            p_bind = os.path.join(d, "drm_game.exe")
            _w(p_bind, self._make_pe64_with_section(b".bind"))
            r1 = audit_pe64.preflight_scan(p_bind)
            self.assertEqual(r1["status"], "blocked")
            self.assertTrue(any(b["code"] == "DRM_STEAMSTUB" for b in r1["blockers"]))

            # 2) Windows kernel driver (.sys / subsystem=1)
            p_sys = os.path.join(d, "printer_drv.sys")
            _w(p_sys, self._make_pe64_with_section(b".text", subsystem=1))
            r2 = audit_pe64.preflight_scan(p_sys)
            self.assertEqual(r2["status"], "blocked")
            self.assertTrue(any(b["code"] == "KERNEL_DRIVER" for b in r2["blockers"]))

            # 3) UPX packer warning
            p_upx = os.path.join(d, "packed.exe")
            _w(p_upx, self._make_pe64_with_section(b"UPX0"))
            r3 = audit_pe64.preflight_scan(p_upx)
            self.assertEqual(r3["status"], "warning")
            self.assertTrue(any(w["code"] == "PACKER_UPX" for w in r3["warnings"]))

            # 4) Clean game dir with Easy Anti-Cheat blocker
            ac_dir = os.path.join(d, "mp_game")
            os.makedirs(ac_dir)
            _w(os.path.join(ac_dir, "game.exe"), self._make_pe64_with_section(b".text"))
            _w(os.path.join(ac_dir, "EasyAntiCheat_x64.dll"), b"MZ")
            r4 = audit_pe64.preflight_scan(ac_dir)
            self.assertEqual(r4["status"], "blocked")
            self.assertTrue(any(b["code"] == "ANTICHEAT_EAC" for b in r4["blockers"]))

            # 5) Clean Unity Mono game -> READY with Mono bridge engine tag
            mono_dir = os.path.join(d, "mono_game")
            os.makedirs(mono_dir)
            _w(os.path.join(mono_dir, "game.exe"), self._make_pe64_with_section(b".text"))
            _w(os.path.join(mono_dir, "mono-2.0-bdwgc.dll"), b"MZ")
            r5 = audit_pe64.preflight_scan(mono_dir)
            self.assertEqual(r5["status"], "ready")
            self.assertTrue(any("Mono" in e for e in r5["engines"]))

            # 6) EOS + EOS Anti-Cheat game -> WARNING (native macOS EOS bridge, not legacy kernel EAC blocker)
            eos_dir = os.path.join(d, "eos_game")
            os.makedirs(eos_dir)
            _w(os.path.join(eos_dir, "game.exe"), self._make_pe64_with_section(b".text"))
            _w(os.path.join(eos_dir, "EOSSDK-Win64-Shipping.dll"), b"MZ")
            _w(os.path.join(eos_dir, "EasyAntiCheat_EOS_Setup.exe"), b"MZ")
            r6 = audit_pe64.preflight_scan(eos_dir)
            self.assertEqual(r6["status"], "warning")
            self.assertTrue(any(w["code"] == "ANTICHEAT_EOS_MAC" for w in r6["warnings"]))
            self.assertTrue(any("Epic Online Services" in e for e in r6["engines"]))

            # 7) Single clean exe in a dirty parent dir is not blocked by sibling anti-cheat,
            #    and plain "denuvo" text does not false-positive while ".denuvo" does.
            dirty = os.path.join(d, "dirty_parent")
            os.makedirs(os.path.join(dirty, "other"))
            solo = os.path.join(dirty, "solo.exe")
            _w(solo, self._make_pe64_with_section(b".text") + b"no denuvo here")
            _w(os.path.join(dirty, "EasyAntiCheat_x64.dll"), b"MZ")
            _w(os.path.join(dirty, "other", "BEClient_x64.dll"), b"MZ")
            r7 = audit_pe64.preflight_scan(solo)
            self.assertEqual(r7["status"], "ready")
            p_den = os.path.join(d, "den.exe")
            _w(p_den, self._make_pe64_with_section(b".text") + b".denuvo")
            r8 = audit_pe64.preflight_scan(p_den)
            self.assertEqual(r8["status"], "blocked")
            self.assertTrue(any(b["code"] == "DRM_DENUVO" for b in r8["blockers"]))


class TestGameBlockersFixes(unittest.TestCase):
    def test_lifter_avx_atomics_tzcnt_fldcw(self):
        cases = (
            ("vcmpgeps ymm0, ymm1, ymm2", "(_a >= _b)"),
            ("vcmpgtps xmm0, xmm1, xmm2", "(_a > _b)"),
            ("vcmpneq_oqps ymm0, ymm1, ymm2", "!isnan(_a)"),
            ("vcmpfalseps xmm0, xmm1, xmm2", "0 ?"),
            ("vcmptrueps xmm0, xmm1, xmm2", "1 ?"),
            ("vpbroadcastd xmm0, eax", "GET32(c->rax)"),
            ("vpbroadcastd ymm0, eax", "ymm_hi[0]"),
            ("vaesenc ymm0, ymm1, ymm2", "ymm_hi[0] = f_aesenc"),
            ("vpclmulqdq ymm0, ymm1, ymm2, 0x0", "ymm_hi[0] = f_pclmulqdq"),
            ("lock not dword ptr [rax]", "__atomic_fetch_xor"),
            ("lock neg dword ptr [rax]", "__atomic_compare_exchange_n"),
            ("tzcnt eax, ebx", "c->zf = 0; c->cf = 1;"),
            ("fldcw word ptr [rax]", "c->fpu_cw = R16("),
            ("fnop", "/* nop */"),
        )
        for txt, needle in cases:
            pfx, mnem, ops = lift64.parse_insn_text(txt)
            ins = lift64.Insn(0x1000, 4, txt, pfx, mnem, ops)
            unimpl = []
            code = lift64.lift_insn(ins, {0x1000}, False, unimpl)
            self.assertEqual(unimpl, [], f"unexpected unimpl on {txt}")
            self.assertIn(needle, code, f"missing {needle!r} for {txt}: {code}")

    def test_non_godot_pck_not_misdetected(self):
        with tempfile.TemporaryDirectory() as d:
            exe = os.path.join(d, "game.exe")
            with open(exe, "wb") as f:
                f.write(TestPreflightScan._make_pe64_with_section(b".text"))
            with open(os.path.join(d, "audio.pck"), "wb") as f:
                f.write(b"AKPK\x01\x00\x00\x00") # Wwise bank, not GDPC
            plan = recomp_exe.analyze_exe(exe)
            self.assertFalse(plan.is_godot)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""SSSE3 pmulhrsw / psign{b,w,d} on MMX registers.

c->mm[] is uint64_t, not Xmm128, so these forms need their own 64-bit emission
(as pmaddubsw already has). Each test lifts the instruction, compiles it into a
small C program against runtime/cpu64.h and checks the result against the
Intel SDM definition.
"""

import os
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RT_DIR = os.path.join(REPO_ROOT, "runtime")
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

import lift64  # noqa: E402


def _q(fmt: str, *vals: int) -> int:
    return struct.unpack("<Q", struct.pack(fmt, *vals))[0]


def _lift(text: str) -> str:
    pfx, mnem, ops = lift64.parse_insn_text(text)
    stmt = lift64.lift_sse(lift64.Insn(0x1000, 4, text, pfx, mnem, ops))
    assert stmt is not None, f"lift_sse returned None for {text!r}"
    return stmt


class TestMmxSsse3(unittest.TestCase):
    def _run(self, body: str) -> None:
        src = (
            '#include "cpu64.h"\n#include <assert.h>\n#include <stdint.h>\n#include <string.h>\n'
            "#define R64(a) (*(const uint64_t *)RT_ADDR(a))\n"
            "#define R128(a) (*(const Xmm128 *)RT_ADDR(a))\n"
            "int main(void) {\n  CPU64 cpu; memset(&cpu, 0, sizeof(cpu)); CPU64 *c = &cpu;\n"
            f"{body}\n  return 0;\n}}\n"
        )
        with tempfile.TemporaryDirectory() as d:
            c_path = os.path.join(d, "mmx_check.c")
            bin_path = os.path.join(d, "mmx_check")
            with open(c_path, "w") as f:
                f.write(src)
            r = subprocess.run(["clang", "-std=gnu11", "-Wall", "-Wextra", "-Werror", f"-I{RT_DIR}",
                                c_path, "-o", bin_path], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"clang failed:\n{r.stderr}")
            r2 = subprocess.run([bin_path], capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, f"mmx_check failed:\n{r2.stderr}")

    def test_pmulhrsw_mmx_reg_and_mem(self):
        # (a*b + 0x4000) >> 15 per signed 16-bit lane; -32768*-32768 wraps to -32768.
        a = _q("<4h", 16384, -16384, -32768, 1)
        b = _q("<4h", 16384, 16384, -32768, 1)
        exp = _q("<4h", 8192, -8192, -32768, 0)
        self._run(f"""
  uint64_t mem_b = {b}ULL; c->rax = (uint64_t)(uintptr_t)&mem_b;
  c->mm[0] = {a}ULL;
  {_lift("pmulhrsw mm0, qword ptr [rax]")}
  assert(c->mm[0] == {exp}ULL);
  c->mm[1] = {a}ULL; c->mm[2] = {b}ULL;
  {_lift("pmulhrsw mm1, mm2")}
  assert(c->mm[1] == {exp}ULL);
""")

    def test_psign_mmx_variants(self):
        sb_a = _q("<8b", 10, -10, 5, -128, 0, -5, 127, -1)
        sb_s = _q("<8b", 1, -1, 0, -1, -1, 2, -2, 0)
        sb_e = _q("<8b", 10, 10, 0, -128, 0, -5, -127, 0)
        sw_a = _q("<4h", 1234, -1234, -32768, 7)
        sw_s = _q("<4h", 3, -5, -1, 0)
        sw_e = _q("<4h", 1234, 1234, -32768, 0)
        sd_a = _q("<2i", -2147483648, 42)
        sd_s = _q("<2i", -1, -1)
        sd_e = _q("<2i", -2147483648, -42)
        self._run(f"""
  uint64_t mem_s = {sb_s}ULL; c->rax = (uint64_t)(uintptr_t)&mem_s;
  c->mm[0] = {sb_a}ULL;
  {_lift("psignb mm0, qword ptr [rax]")}
  assert(c->mm[0] == {sb_e}ULL);
  c->mm[1] = {sw_a}ULL; c->mm[2] = {sw_s}ULL;
  {_lift("psignw mm1, mm2")}
  assert(c->mm[1] == {sw_e}ULL);
  c->mm[3] = {sd_a}ULL; c->mm[4] = {sd_s}ULL;
  {_lift("psignd mm3, mm4")}
  assert(c->mm[3] == {sd_e}ULL);
""")

    def test_pmulhrsw_xmm_unchanged(self):
        self._run(f"""
  int16_t av[8] = {{16384, -16384, -32768, 1, 20000, -20000, 0, 32767}};
  int16_t bv[8] = {{16384, 16384, -32768, 1, 16384, 16384, 12345, 32767}};
  memcpy(&c->xmm[0], av, 16); memcpy(&c->xmm[1], bv, 16);
  {_lift("pmulhrsw xmm0, xmm1")}
  int16_t ev[8] = {{8192, -8192, -32768, 0, 10000, -10000, 0, 32766}};
  assert(memcmp(&c->xmm[0], ev, 16) == 0);
""")


if __name__ == "__main__":
    unittest.main()

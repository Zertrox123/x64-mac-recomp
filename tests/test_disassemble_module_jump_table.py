#!/usr/bin/env python3
"""disassemble_module must not lift another function's inline jump table as a stub's code.

MSVC can place a switch's 32-bit RVA table after a short stub that follows an int3. The stub is
its own function root, so the function whose `mov r, [base + idx*4 + RVA]` names the table does
not contain it and build_funcs' own cutoff never fires. The table bytes then decode as
instructions of the stub.
"""

import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

import lift64  # noqa: E402
import x86dec  # noqa: E402

BASE = 0x180000000
STUB = 0x20
TABLE = 0x28

# 0x00 mov ecx, [rdx + rax*4 + 0x28]   switch on the RVA table at BASE + 0x28
# 0x07 add rcx, rdx
# 0x0a jmp rcx
# 0x0c ret
# 0x0d int3 x 19                       padding; the stub below becomes its own root
# 0x20 call 0x00 ; int3 ; nop ; nop    the stub, ending at the table
# 0x28 four RVAs of 0x12               bytes that decode as add/adc, never as int3
FUNC = bytes.fromhex("8b8c8228000000" "4803ca" "ffe1" "c3") + b"\xcc" * 19
STUB_CODE = bytes.fromhex("e8dbffffff") + b"\xcc\x90\x90"
RVAS = (0x12).to_bytes(4, "little") * 4


def _disassemble(image: bytes):
    with tempfile.TemporaryDirectory() as d:
        img = os.path.join(d, "mod.img")
        with open(img, "wb") as f:
            f.write(image)
        return lift64.disassemble_module(
            img, BASE, [BASE], is_pe=True, image_path=img, map_addr=BASE,
            exec_ranges=[[BASE, BASE + len(image)]],
        )


def _by_addr(funcs):
    return {f.addr: f for f in funcs}


@unittest.skipUnless(x86dec.available(), "needs Capstone (brew install capstone)")
class TestDisassembleModuleJumpTable(unittest.TestCase):
    def test_stub_stops_before_other_functions_inline_table(self):
        funcs = _by_addr(_disassemble(FUNC + STUB_CODE + RVAS))
        self.assertIn(BASE + STUB, funcs, "post-int3 stub was not split into its own function")
        end = funcs[BASE + STUB].insns[-1].next_addr
        self.assertLessEqual(end, BASE + TABLE, "stub runs into the table that the first function names")

    def test_table_lookalike_without_indirect_jump_is_not_cut(self):
        # Same mov, but no indirect jmp follows it, so +0x28 is ordinary code.
        func = bytes.fromhex("8b8c8228000000" "c3") + b"\xcc" * (STUB - 8)
        funcs = _by_addr(_disassemble(func + STUB_CODE + bytes.fromhex("31c0c3")))
        self.assertGreater(funcs[BASE + STUB].insns[-1].next_addr, BASE + TABLE)


if __name__ == "__main__":
    unittest.main()

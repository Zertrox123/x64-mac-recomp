#!/usr/bin/env python3
"""Leaf functions lifted by the chunked PE path must stop at an inline jump table.

MSVC places a switch's 32-bit RVA table inline in .text, after the function's last
`ret`/`jmp` and its nop padding. disassemble_module cuts a function at that table
(jt_cutoff); _lift_missed_ext_shard, which lifts the call targets the bounded chunks
missed, decoded straight through it and emitted the table bytes as instructions.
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
TABLE_RVA = 0x20

# 0x00 mov ecx, [rdx + rax*4 + 0x20]   switch on the RVA table at BASE + 0x20
# 0x07 add rcx, rdx
# 0x0a jmp rcx
# 0x0c ret
# 0x0d nop x 19                         padding up to the table
# 0x20 four RVAs (0x12, 0x12, 0x12, 0x12) = bytes that decode as add/adc, never as int3
CODE = bytes.fromhex("8b8c8220000000" "4803ca" "ffe1" "c3") + b"\x90" * 19
TABLE = (0x12).to_bytes(4, "little") * 4


def _lift_leaf(image: bytes) -> str:
    with tempfile.TemporaryDirectory() as d:
        img = os.path.join(d, "mod.img")
        with open(img, "wb") as f:
            f.write(image)
        mod = {
            "base": BASE,
            "map_addr": BASE,
            "image_path": img,
            "exec_ranges": [[BASE, BASE + len(image)]],
            "code_roots": [],
            "eh_funcs": [],
        }
        out = os.path.join(d, "ext.c")
        res = lift64._lift_missed_ext_shard(
            mod, out, "", [BASE], is_arch32=False, is_pe=True,
            u_sites=set(), u_ov={}, import_addrs=set(), seen_addrs=set(),
        )
        assert res[0], "ext shard emitted nothing"
        with open(out) as f:
            return f.read()


@unittest.skipUnless(x86dec.available(), "needs Capstone (brew install capstone)")
class TestMissedShardJumpTable(unittest.TestCase):
    def test_function_stops_before_inline_jump_table(self):
        code = _lift_leaf(CODE + TABLE)
        self.assertIn(f"L_{BASE + 0x0c:x}:", code)  # the ret is lifted
        for off in range(TABLE_RVA, TABLE_RVA + len(TABLE)):
            self.assertNotIn(f"L_{BASE + off:x}:", code, f"table byte at +0x{off:x} decoded as code")

    def test_table_lookalike_without_indirect_jump_is_not_cut(self):
        # Same mov, but no indirect jmp follows it, so +0x20 is ordinary code: the
        # `xor eax, eax; ret` there stays.
        body = bytes.fromhex("8b8c8220000000" "c3") + b"\x90" * (TABLE_RVA - 8) + bytes.fromhex("31c0c3")
        code = _lift_leaf(body)
        self.assertIn("c->zf=1", code)  # the xor at +0x20 (sets zf) is still lifted


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""x86_64 (System V AMD64) -> portable C static lifter.

Disassembles prepared ELF64 binaries via Apple/LLVM objdump (-M intel), splits
code into per-function C units (sharded across N C files for parallel clang
builds), and lifts x86_64 GPR, memory/RIP-relative/FS-TLS, control flow,
switch tables, atomics, string ops, and SSE/SSE2/SSE4.1 instructions to C.
"""

from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import json
import os
import re
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

# Register tables: name -> (field_name, width_bits, kind)
# kind: '64', '32', '16', '8l', '8h', 'xmm'
GPR64 = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
]
GPR32 = [
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
]
GPR16 = [
    "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
    "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
]
GPR8L = [
    "al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl",
    "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
]
GPR8H = {"ah": "rax", "bh": "rbx", "ch": "rcx", "dh": "rdx"}

REG_INFO: Dict[str, Tuple[str, int, str]] = {}
for i, r64 in enumerate(GPR64):
    REG_INFO[r64] = (r64, 64, "64")
    REG_INFO[GPR32[i]] = (r64, 32, "32")
    REG_INFO[GPR16[i]] = (r64, 16, "16")
    REG_INFO[GPR8L[i]] = (r64, 8, "8l")
for r8h, r64 in GPR8H.items():
    REG_INFO[r8h] = (r64, 8, "8h")
for i in range(32):
    REG_INFO[f"xmm{i}"] = (f"xmm[{i}]", 128, "xmm")
    REG_INFO[f"ymm{i}"] = (f"ymm[{i}]", 256, "ymm")
    REG_INFO[f"zmm{i}"] = (f"zmm[{i}]", 512, "zmm")
for i in range(8):
    REG_INFO[f"mm{i}"] = (f"mm[{i}]", 64, "mm")
    REG_INFO[f"k{i}"] = (f"kreg[{i}]", 64, "kreg")

SIZE_KW = {
    "byte ptr": 8,
    "word ptr": 16,
    "dword ptr": 32,
    "qword ptr": 64,
    "xmmword ptr": 128,
    "oword ptr": 128,
    "ymmword ptr": 256,
    "zmmword ptr": 512,
    "tbyte ptr": 80,
    "xword ptr": 80,
    "fword ptr": 48,
}

CC_EXPR = {
    "e": "c->zf", "z": "c->zf",
    "ne": "!c->zf", "nz": "!c->zf",
    "b": "c->cf", "c": "c->cf", "nae": "c->cf",
    "ae": "!c->cf", "nb": "!c->cf", "nc": "!c->cf",
    "be": "(c->cf || c->zf)", "na": "(c->cf || c->zf)",
    "a": "(!c->cf && !c->zf)", "nbe": "(!c->cf && !c->zf)",
    "l": "(c->sf != c->of)", "nge": "(c->sf != c->of)",
    "ge": "(c->sf == c->of)", "nl": "(c->sf == c->of)",
    "le": "(c->zf || (c->sf != c->of))", "ng": "(c->zf || (c->sf != c->of))",
    "g": "(!c->zf && (c->sf == c->of))", "nle": "(!c->zf && (c->sf == c->of))",
    "s": "c->sf", "ns": "!c->sf",
    "o": "c->of", "no": "!c->of",
    "p": "c->pf", "pe": "c->pf",
    "np": "!c->pf", "po": "!c->pf",
}

SYM_HDR_RE = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:$")
INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*(.*)$")


@dataclass
class Insn:
    __slots__ = ("addr", "size", "text", "prefix", "mnemonic", "ops")
    addr: int
    size: int
    text: str
    prefix: str
    mnemonic: str
    ops: List[str]

    @property
    def next_addr(self) -> int:
        return self.addr + self.size


@dataclass
class LiftedFunc:
    addr: int
    name: str
    insns: List[Insn] = field(default_factory=list)


def split_operands(op_str: str) -> List[str]:
    op_str = op_str.strip()
    if not op_str:
        return []
    out, cur, depth = [], [], 0
    for ch in op_str:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return out


def parse_insn_text(raw_text: str) -> Tuple[str, str, List[str]]:
    # Strip objdump trailing comments (# ... or <sym+0x...>)
    text = raw_text.split("#", 1)[0].strip()
    # Strip trailing <symbol> target annotation on call/jmp
    text = re.sub(r"\s+<[^>]+>$", "", text).strip()
    if not text:
        return "", "nop", []

    parts = text.split(None, 1)
    prefix = ""
    while parts[0] in ("lock", "rep", "repe", "repz", "repne", "repnz", "data16", "rex64", "bnd", "notrack"):
        p = parts[0]
        if p in ("lock", "rep", "repe", "repz", "repne", "repnz"):
            prefix = p
        if len(parts) == 1:
            return prefix, "nop", []
        parts = parts[1].split(None, 1)

    mnem = parts[0].lower()
    ops = split_operands(parts[1]) if len(parts) > 1 else []
    return prefix, mnem, ops


def find_objdump() -> str:
    for cand in ("/usr/bin/objdump", "/opt/homebrew/opt/llvm/bin/llvm-objdump"):
        if os.path.exists(cand):
            return cand
    return "objdump"


_PFX_WORDS = frozenset(("lock", "rep", "repe", "repz", "repne", "repnz", "data16", "rex64", "bnd", "notrack"))
_KEEP_PFX = frozenset(("lock", "rep", "repe", "repz", "repne", "repnz"))


def _parse_capstone_line(line: str) -> Optional[Insn]:
    parts = line.split("\t")
    if len(parts) != 4:
        return None
    addr = int(parts[0], 16)
    size = int(parts[1])
    raw_mnem = parts[2]
    op_str = parts[3]
    prefix = ""
    if " " in raw_mnem:
        mparts = raw_mnem.split()
        i = 0
        last = len(mparts) - 1
        while i < last and mparts[i] in _PFX_WORDS:
            if mparts[i] in _KEEP_PFX:
                prefix = mparts[i]
            i += 1
        mnem = mparts[i]
    else:
        mnem = raw_mnem
    if not op_str:
        ops: List[str] = []
        text = raw_mnem
    else:
        ops = op_str.split(", ") if ", " in op_str else [op_str]
        text = f"{raw_mnem} {op_str}"
    return Insn(addr, size, text, prefix, mnem, ops)


_MEM_TOK_RE = re.compile(r"[+-]?[^+-]+")
_JT_BRACKET_RE = re.compile(r"\[([^\]]+)\]")
_JT_SCALED_RE = re.compile(r"\b(?:[248]\s*\*\s*[a-z][a-z0-9]*|[a-z][a-z0-9]*\s*\*\s*[248])\b", re.IGNORECASE)
_JT_TERMINATORS = frozenset(("int3", "ud2", "ret", "retf", "jmp"))


def _jt_disp_from_op(op: str) -> Optional[int]:
    """Extract additive hex displacement from a scaled-index jump-table memory operand."""
    if "rip" in op:
        return None
    m = _JT_BRACKET_RE.search(op)
    if not m or not _JT_SCALED_RE.search(m.group(1)):
        return None
    for tok in _MEM_TOK_RE.findall(m.group(1).replace(" ", "")):
        sign, body = (tok[0], tok[1:]) if tok[0] in "+-" else ("+", tok)
        if sign == "+" and body.lower().startswith("0x"):
            return int(body, 16)
    return None


def _prune_inline_jump_tables(funcs: List[LiftedFunc], base: int, fmt: str) -> List[LiftedFunc]:
    """Cut functions at inline PE jump tables referenced by any function in the batch.

    For pe64, MSVC emits 32-bit RVA displacements (table VA = base + disp); for pe32,
    displacements are raw VAs; Mach-O is skipped. Collects every table address referenced
    by a mov/movsxd/movzx with an indirect `jmp` within 5 instructions, then truncates
    the covering function provided a terminator (ignoring nops) precedes the table."""
    if fmt not in ("pe64", "pe32") or not funcs:
        return funcs
    jt_vas: Set[int] = set()
    for fn in funcs:
        insns = fn.insns
        for i, ins in enumerate(insns):
            if ins.mnemonic not in ("mov", "movsxd", "movzx") or len(ins.ops) != 2:
                continue
            disp = _jt_disp_from_op(ins.ops[1])
            if disp is not None and any(
                n.mnemonic == "jmp" and len(n.ops) == 1 and parse_imm(n.ops[0]) is None
                for n in insns[i + 1 : i + 6]
            ):
                jt_vas.add((base + disp) if fmt == "pe64" else disp)
    if not jt_vas:
        return funcs
    sorted_jts = sorted(jt_vas)
    for fn in funcs:
        insns = fn.insns
        if len(insns) < 2:
            continue
        pos = bisect.bisect_right(sorted_jts, insns[0].addr)
        last_end = insns[-1].next_addr
        while pos < len(sorted_jts) and sorted_jts[pos] < last_end:
            jt_va = sorted_jts[pos]
            pos += 1
            cut = next((k for k, n in enumerate(insns) if n.next_addr > jt_va), None)
            if not cut:
                continue
            prev = cut - 1
            while prev >= 0 and insns[prev].mnemonic == "nop":
                prev -= 1
            if prev >= 0 and insns[prev].mnemonic in _JT_TERMINATORS:
                fn.insns = insns[:cut]
                break
    return funcs


def disassemble_module(
    elf_path: str,
    base: int,
    code_roots: List[int],
    is_pe: bool = False,
    vma_delta: int = 0,
    image_path: Optional[str] = None,
    map_addr: int = 0,
    exec_ranges: Optional[List[List[int]]] = None,
    is_arch32: bool = False,
    fmt: str = "",
) -> List[LiftedFunc]:
    eff_fmt = fmt or ("pe64" if (is_pe and not is_arch32) else ("pe32" if (is_pe and is_arch32) else ""))
    # Try native Capstone binary decoder first (direct in-memory decode, zero objdump text parsing).
    try:
        import x86dec as _x86dec
    except ImportError:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        try:
            import x86dec as _x86dec
        except ImportError:
            _x86dec = None  # type: ignore

    use_capstone = bool(
        _x86dec is not None
        and image_path
        and exec_ranges
        and os.path.isfile(image_path)
        and _x86dec.available()
    )

    sym_starts: Dict[int, str] = {}
    all_insns: List[Insn] = []
    addr_to_idx: Dict[int, int] = {}
    img_bytes: Optional[bytes] = None

    if use_capstone:
        with open(image_path, "rb") as f:
            img_bytes = f.read()
        img_len = len(img_bytes)
        ranges_sorted = sorted((int(lo), int(hi)) for lo, hi in exec_ranges if hi > lo)
        for lo, hi in ranges_sorted:
            off = lo - map_addr
            end_off = min(hi - map_addr, img_len)
            if off < 0 or off >= end_off:
                continue
            raw_tsv = _x86dec.decode_raw(img_bytes[off:end_off], lo, is_arch32)
            if not raw_tsv:
                continue
            for line in raw_tsv.splitlines():
                ins = _parse_capstone_line(line)
                if ins is not None and ins.addr not in addr_to_idx:
                    addr_to_idx[ins.addr] = len(all_insns)
                    all_insns.append(ins)
        shift = 0
        objdump = ""
    else:
        objdump = find_objdump()
        if is_pe:
            # Apple llvm-objdump ignores --adjust-vma on COFF/PE64; apply vma_delta in Python.
            cmd = [objdump, "-d", "-M", "intel", elf_path]
            shift = vma_delta
        else:
            cmd = [objdump, "-d", "-M", "intel", f"--adjust-vma=0x{base:x}", elf_path]
            shift = 0
        out = subprocess.check_output(cmd, text=True)

        # Parse all instructions in address order + symbol header starts.
        pending_prefix = ""

        for line in out.splitlines():
            m = SYM_HDR_RE.match(line)
            if m:
                addr = int(m.group(1), 16) + shift
                sym_starts[addr] = m.group(2)
                pending_prefix = ""
                continue
            m = INSN_RE.match(line)
            if m:
                addr = int(m.group(1), 16) + shift
                raw_hex = m.group(2).strip().split()
                text = m.group(3).strip()
                if not text:
                    # Continuation line of long instruction raw bytes in objdump
                    if all_insns:
                        all_insns[-1].size += len(raw_hex)
                    continue
                prefix, mnem, ops = parse_insn_text(text)
                # Shift direct PC-relative branch/call immediates when rebasing PE64.
                if shift and ops and (
                    mnem in ("call", "jmp", "jecxz", "jrcxz", "loop", "loope", "loopz", "loopne", "loopnz")
                    or (mnem.startswith("j") and mnem[1:] in CC_EXPR)
                ):
                    t = parse_imm(ops[0])
                    if t is not None:
                        ops[0] = f"0x{t + shift:x}"
                # llvm-objdump emits standalone 'f0: lock' / 'f3: rep' prefix lines before the insn.
                if prefix and mnem == "nop" and not ops:
                    pending_prefix = prefix
                    prefix = ""
                elif pending_prefix:
                    prefix = pending_prefix
                    pending_prefix = ""
                if addr not in addr_to_idx:
                    addr_to_idx[addr] = len(all_insns)
                    all_insns.append(Insn(addr, len(raw_hex), text, prefix, mnem, ops))

    if not all_insns:
        return []

    # Resync disassembly for any known code_root or direct call target whose entry byte
    # was swallowed by inline jump-table data in .text.
    lo_code = all_insns[0].addr
    hi_code = all_insns[-1].next_addr
    exec_intervals = (
        sorted((int(lo), int(hi)) for lo, hi in exec_ranges if hi > lo)
        if (use_capstone and exec_ranges)
        else [(lo_code, hi_code)]
    )

    def _in_exec(a: int) -> bool:
        return any(lo <= a < hi for lo, hi in exec_intervals)

    def _exec_end(a: int) -> int:
        for lo, hi in exec_intervals:
            if lo <= a < hi:
                return hi
        return hi_code

    pic_jt_by_lea: Dict[int, int] = {}
    for _i, insn in enumerate(all_insns):
        if insn.mnemonic == "lea" and len(insn.ops) == 2 and "[rip" in insn.ops[1]:
            m_rip = re.search(r"\[rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", insn.ops[1])
            if not m_rip:
                continue
            disp = int(m_rip.group(2), 0)
            if m_rip.group(1) == "-":
                disp = -disp
            t = insn.next_addr + disp
            if not _in_exec(t):
                continue
            reg = insn.ops[0].strip().lower()
            for nxt in all_insns[_i + 1 : _i + 5]:
                if (
                    nxt.mnemonic in ("movsxd", "mov", "movzx")
                    and len(nxt.ops) == 2
                    and "[" in nxt.ops[1]
                    and "*" in nxt.ops[1]
                    and re.search(rf"\b{re.escape(reg)}\b", nxt.ops[1].lower())
                ):
                    pic_jt_by_lea[insn.addr] = t
                    break
    pic_jt_vals = set(pic_jt_by_lea.values())

    want_roots = {r for r in code_roots if _in_exec(r)}
    for insn in all_insns:
        if insn.mnemonic == "call" and len(insn.ops) == 1:
            t = parse_imm(insn.ops[0])
            if t is not None and _in_exec(t):
                want_roots.add(t)
        elif insn.mnemonic == "jmp" and insn.size == 5 and len(insn.ops) == 1:
            t = parse_imm(insn.ops[0])
            if t is not None and _in_exec(t) and (t & 0xF) == 0:
                want_roots.add(t)
        elif insn.mnemonic == "lea" and len(insn.ops) == 2 and "[rip" in insn.ops[1]:
            m_rip = re.search(r"\[rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", insn.ops[1])
            if m_rip:
                disp = int(m_rip.group(2), 0)
                if m_rip.group(1) == "-":
                    disp = -disp
                t = insn.next_addr + disp
                if _in_exec(t) and (t & 0xF) == 0 and t not in pic_jt_vals:
                    want_roots.add(t)
    # Exclude jump-table base addresses referenced inside `[...]` ONLY when they fall
    # inside an existing valid `jmp`/`call` instruction (e.g. MSVC memmove's negative-index
    # table base overlapping the previous `jmp [table]` immediate). A table base placed at
    # the first instruction *after* a table (e.g. MSVC memcpy's TrailUp0) is real code!
    mem_data_addrs: Set[int] = set()
    for insn in all_insns:
        for op in insn.ops:
            if "[" in op:
                for hm in re.finditer(r"0x([0-9a-fA-F]{5,16})", op):
                    v = int(hm.group(1), 16)
                    if lo_code <= v < hi_code:
                        mem_data_addrs.add(v)
    ctrl_interior: Set[int] = set()
    for insn in all_insns:
        if insn.mnemonic in ("jmp", "call") and insn.size > 1:
            for b in range(insn.addr + 1, insn.next_addr):
                if b in mem_data_addrs:
                    ctrl_interior.add(b)
    missing_roots = sorted(r for r in want_roots if r not in addr_to_idx and r not in ctrl_interior)
    if missing_roots:
        orig_addr_to_idx = dict(addr_to_idx)
        resynced_ranges: List[Tuple[int, int]] = []
        resynced_insns: List[Insn] = []
        for mi, mr in enumerate(missing_roots):
            if mr in orig_addr_to_idx:
                continue
            next_mr = missing_roots[mi + 1] if mi + 1 < len(missing_roots) else 0
            stop_addr = min(mr + 0x2000, _exec_end(mr))
            if next_mr and next_mr < stop_addr:
                stop_addr = next_mr
            span_insns: List[Insn] = []
            if use_capstone and img_bytes is not None:
                off = mr - map_addr
                end_off = min(stop_addr - map_addr, len(img_bytes))
                if 0 <= off < end_off:
                    r_tsv = _x86dec.decode_raw(img_bytes[off:end_off], mr, is_arch32)
                    if r_tsv:
                        for line in r_tsv.splitlines():
                            ins = _parse_capstone_line(line)
                            if ins is None:
                                continue
                            if span_insns and (ins.addr in orig_addr_to_idx or (next_mr and ins.addr >= next_mr)):
                                break
                            if ins.addr not in orig_addr_to_idx:
                                span_insns.append(ins)
            else:
                raw_start = mr - shift
                raw_stop = stop_addr - shift
                rcmd = [
                    objdump, "-d", "-M", "intel",
                    f"--start-address=0x{raw_start:x}",
                    f"--stop-address=0x{raw_stop:x}",
                ]
                if not is_pe:
                    rcmd.append(f"--adjust-vma=0x{base:x}")
                rcmd.append(elf_path)
                rout = subprocess.check_output(rcmd, text=True)
                r_pending = ""
                for line in rout.splitlines():
                    m = INSN_RE.match(line)
                    if not m:
                        continue
                    addr = int(m.group(1), 16) + shift
                    raw_hex = m.group(2).strip().split()
                    text = m.group(3).strip()
                    if not text:
                        if span_insns:
                            span_insns[-1].size += len(raw_hex)
                        continue
                    # Stop once we resynchronize with the primary disassembly stream or hit next root.
                    if span_insns and (addr in orig_addr_to_idx or (next_mr and addr >= next_mr)):
                        break
                    prefix, mnem, ops = parse_insn_text(text)
                    if shift and ops and (
                        mnem in ("call", "jmp", "jecxz", "jrcxz", "loop", "loope", "loopz", "loopne", "loopnz")
                        or (mnem.startswith("j") and mnem[1:] in CC_EXPR)
                    ):
                        t = parse_imm(ops[0])
                        if t is not None:
                            ops[0] = f"0x{t + shift:x}"
                    if prefix and mnem == "nop" and not ops:
                        r_pending = prefix
                        prefix = ""
                    elif r_pending:
                        prefix = r_pending
                        r_pending = ""
                    if addr not in orig_addr_to_idx:
                        span_insns.append(Insn(addr, len(raw_hex), text, prefix, mnem, ops))
            if span_insns:
                span_lo, span_hi = mr, span_insns[-1].next_addr
                # Drop any earlier resynced instructions overlapped by this fresher root span
                # (including an instruction starting before `span_lo` that swallowed `span_lo`).
                if resynced_insns:
                    resynced_insns = [
                        ins for ins in resynced_insns
                        if not (ins.addr < span_hi and ins.next_addr > span_lo)
                    ]
                resynced_insns.extend(span_insns)
                resynced_ranges.append((span_lo, span_hi))
        if resynced_insns:
            # Merge resynced intervals and drop overlapped stale instructions in O(N log M).
            import bisect as _bisect
            merged_ranges: List[Tuple[int, int]] = []
            for lo, hi in sorted(resynced_ranges):
                if merged_ranges and lo <= merged_ranges[-1][1]:
                    if hi > merged_ranges[-1][1]:
                        merged_ranges[-1] = (merged_ranges[-1][0], hi)
                else:
                    merged_ranges.append((lo, hi))
            r_los = [r[0] for r in merged_ranges]
            def _overlaps_resync(a: int, b: int) -> bool:
                idx = _bisect.bisect_left(r_los, b) - 1
                return idx >= 0 and merged_ranges[idx][1] > a
            all_insns = [
                ins for ins in all_insns
                if not _overlaps_resync(ins.addr, ins.next_addr)
            ] + resynced_insns
            all_insns.sort(key=lambda ins: ins.addr)
            # Enforce strict non-overlapping instruction stream.
            dedup: List[Insn] = []
            for ins in all_insns:
                if not dedup or ins.addr >= dedup[-1].next_addr:
                    dedup.append(ins)
            all_insns = dedup
            addr_to_idx = {ins.addr: i for i, ins in enumerate(all_insns)}

    # Function starts = objdump symbol headers U layout code_roots (that exist in disassembly).
    root_set: Set[int] = set(sym_starts.keys())
    for r in code_roots:
        if r in addr_to_idx:
            root_set.add(r)

    def build_funcs(roots: Set[int], base_roots: Optional[Set[int]] = None) -> List[LiftedFunc]:
        sorted_roots = sorted(r for r in roots if r in addr_to_idx)
        sorted_base = sorted(r for r in (base_roots if base_roots is not None else roots) if r in addr_to_idx)
        import bisect
        out_funcs: List[LiftedFunc] = []
        for i, start_addr in enumerate(sorted_roots):
            start_idx = addr_to_idx[start_addr]
            if base_roots is not None and start_addr in base_roots:
                bi = bisect.bisect_right(sorted_base, start_addr)
                end_idx = addr_to_idx[sorted_base[bi]] if bi < len(sorted_base) else len(all_insns)
            else:
                end_idx = addr_to_idx[sorted_roots[i + 1]] if i + 1 < len(sorted_roots) else len(all_insns)
            jt_cutoff = all_insns[end_idx].addr if end_idx < len(all_insns) else hi_code
            insns = []
            for idx in range(start_idx, end_idx):
                ins = all_insns[idx]
                if ins.addr >= jt_cutoff:
                    break
                if insns and ins.addr > insns[-1].next_addr + 0x100:
                    break
                if ins.addr in pic_jt_by_lea:
                    jt_va = pic_jt_by_lea[ins.addr]
                    if ins.next_addr <= jt_va < jt_cutoff:
                        jt_cutoff = jt_va
                if eff_fmt in ("pe64", "pe32") and ins.mnemonic in ("mov", "movsxd", "movzx") and len(ins.ops) == 2:
                    disp = _jt_disp_from_op(ins.ops[1])
                    if disp is not None:
                        jt_va = (base + disp) if eff_fmt == "pe64" else disp
                        if ins.next_addr <= jt_va < jt_cutoff:
                            jt_cutoff = jt_va
                insns.append(ins)
            if insns:
                name = sym_starts.get(start_addr, f"sub_{start_addr:x}")
                out_funcs.append(LiftedFunc(start_addr, name, insns))
        return out_funcs

    # Also add direct `call <imm>` and RIP-relative `lea reg, [rip + disp]` code targets
    # (discovers static leaf callbacks such as qsort comparators that lack .pdata entries).
    for insn in all_insns:
        if insn.mnemonic == "call" and len(insn.ops) == 1:
            t = parse_imm(insn.ops[0])
            if t is not None and t in addr_to_idx:
                root_set.add(t)
        elif insn.mnemonic == "lea" and len(insn.ops) == 2 and "[rip" in insn.ops[1]:
            m_rip = re.search(r"\[rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]", insn.ops[1])
            if m_rip:
                disp = int(m_rip.group(2), 0)
                if m_rip.group(1) == "-":
                    disp = -disp
                t = insn.next_addr + disp
                if t in addr_to_idx and t not in pic_jt_vals:
                    prev_idx = addr_to_idx[t] - 1
                    if (
                        prev_idx < 0
                        or all_insns[prev_idx].mnemonic in ("ret", "jmp", "int3", "nop", "ud2")
                        or ((t & 0xF) == 0 and all_insns[prev_idx].mnemonic in ("add", "or", "adc", "sbb"))
                    ):
                        root_set.add(t)

    # Close over cross-chunk direct jmp/jcc targets (e.g. GCC/MinGW cold blocks jumping
    # back into an epilogue) and post-int3 assembly sub-entries (e.g. LuaJIT lj_vm_asm)
    # without splitting primary functions' switch tables.
    base_roots = set(root_set)
    for idx in range(1, len(all_insns)):
        if (
            all_insns[idx - 1].mnemonic == "int3"
            and all_insns[idx].mnemonic not in ("int3", "nop", "<unknown>")
            and all_insns[idx].addr not in root_set
        ):
            root_set.add(all_insns[idx].addr)
    funcs = build_funcs(root_set, base_roots)
    while True:
        added = False
        for fn in funcs:
            local = {ins.addr for ins in fn.insns}
            for ins in fn.insns:
                if ins.ops and (
                    ins.mnemonic in ("jmp", "jecxz", "jrcxz", "loop", "loope", "loopz", "loopne", "loopnz")
                    or (ins.mnemonic.startswith("j") and ins.mnemonic[1:] in CC_EXPR)
                ):
                    t = parse_imm(ins.ops[0])
                    if t is not None and t in addr_to_idx and t not in local and t not in root_set:
                        root_set.add(t)
                        added = True
        if not added:
            break
        funcs = build_funcs(root_set, base_roots)
    return _prune_inline_jump_tables(funcs, base, eff_fmt)


def parse_imm(s: str) -> Optional[int]:
    s = s.strip()
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


_PROMOTE_GPRS = (
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
)
_GPR_ACCESS_RE = re.compile(r"\bc->(r(?:[abcd]x|[sd]i|[bs]p|[89]|1[0-5]))\b")
_LEAF_FORBID_RE = re.compile(r"\b(?:rt_call|rt_tailcall|fn_[0-9a-f]+|f_pcmp\w*|rt_setjmp|rt_longjmp|rt_cpuid|rt_syscall)\b")


def parse_mem(op: str, next_rip: int) -> Optional[Tuple[Optional[int], str]]:
    """Parse '[size ptr] [seg:][expr]' into (width_bits_or_None, C_addr_expr)."""
    s = op.strip()
    width = None
    for kw, bits in SIZE_KW.items():
        if s.startswith(kw + " "):
            width = bits
            s = s[len(kw) :].strip()
            break

    seg_prefix = ""
    if s.startswith("fs:"):
        seg_prefix = "c->fs_base + "
        s = s[3:].strip()
    elif s.startswith("gs:"):
        seg_prefix = "c->gs_base + "
        s = s[3:].strip()
    elif len(s) > 3 and s[2] == ":" and s[:2] in ("cs", "ds", "es", "ss"):
        s = s[3:].strip()

    if not (s.startswith("[") and s.endswith("]")):
        return None
    inner = s[1:-1].strip()
    if not inner:
        return width, "0ULL"

    # Tokenize by + and - keeping sign
    tokens = _MEM_TOK_RE.findall(inner.replace(" ", ""))
    terms = []
    for tok in tokens:
        sign = ""
        if tok[0] in "+-":
            sign = tok[0]
            tok = tok[1:]
        if not tok:
            continue
        if "*" in tok:
            lhs, rhs = tok.split("*", 1)
            if lhs in ("riz", "eiz") or rhs in ("riz", "eiz"):
                term = "0ULL"
            elif lhs in REG_INFO:
                r = reg_read_expr(lhs)
                scale = int(rhs, 0)
                term = f"((uint64_t)({r}) * {scale}ULL)"
            else:
                r = reg_read_expr(rhs)
                scale = int(lhs, 0)
                term = f"((uint64_t)({r}) * {scale}ULL)"
        elif tok in ("riz", "eiz"):
            term = "0ULL"
        elif tok == "rip":
            term = f"0x{next_rip:x}ULL"
        elif tok == "eip":
            term = f"0x{next_rip & 0xFFFFFFFF:x}ULL"
        elif tok in REG_INFO:
            term = f"(uint64_t)({reg_read_expr(tok)})"
        else:
            val = int(tok, 0)
            term = f"0x{val:x}ULL"

        if not terms:
            terms.append(f"(-{term})" if sign == "-" else term)
        else:
            terms.append(f" {'-' if sign == '-' else '+'} {term}")

    expr = "".join(terms) if terms else "0ULL"
    return width, f"({seg_prefix}({expr}))"


def reg_read_expr(reg: str) -> str:
    field_name, _bits, kind = REG_INFO[reg]
    if kind == "64":
        return f"c->{field_name}"
    if kind == "32":
        return f"GET32(c->{field_name})"
    if kind == "16":
        return f"GET16(c->{field_name})"
    if kind == "8l":
        return f"GET8L(c->{field_name})"
    if kind == "8h":
        return f"GET8H(c->{field_name})"
    return f"c->{field_name}"


def reg_write_stmt(reg: str, val_expr: str) -> str:
    field_name, _bits, kind = REG_INFO[reg]
    if kind == "64":
        return f"SET64(c->{field_name}, {val_expr})"
    if kind == "32":
        return f"SET32(c->{field_name}, {val_expr})"
    if kind == "16":
        return f"SET16(c->{field_name}, {val_expr})"
    if kind == "8l":
        return f"SET8L(c->{field_name}, {val_expr})"
    if kind == "8h":
        return f"SET8H(c->{field_name}, {val_expr})"
    return f"c->{field_name} = ({val_expr})"


def op_width(op: str, next_rip: int) -> Optional[int]:
    if op in REG_INFO:
        return REG_INFO[op][1]
    m = parse_mem(op, next_rip)
    if m is not None:
        return m[0]
    return None


def infer_width(ops: List[str], next_rip: int, default: int = 64) -> int:
    for op in ops:
        w = op_width(op, next_rip)
        if w is not None and w != 128:
            return w
    return default


SEG_REGS = {"cs": "0x33ULL", "ds": "0x2bULL", "es": "0x2bULL", "ss": "0x2bULL", "fs": "0x53ULL", "gs": "0x2bULL"}


_RSP_LOCAL_RE = re.compile(r"^(?:[a-z0-9]+\s+ptr\s+)?\[rsp(?:\s*[+-]\s*(?:0x[0-9a-fA-F]+|\d+))?\]$")


def _is_rsp_local_mem(op: str) -> bool:
    return bool(_RSP_LOCAL_RE.match(op.strip()))


def read_op(op: str, width: int, next_rip: int) -> str:
    if op in REG_INFO:
        return reg_read_expr(op)
    if op in SEG_REGS:
        return SEG_REGS[op]
    m = parse_mem(op, next_rip)
    if m is not None:
        w = m[0] or width
        fn = "RS" if (w in (8, 16, 32, 64) and _is_rsp_local_mem(op)) else "R"
        return f"{fn}{w}({m[1]})"
    imm = parse_imm(op)
    if imm is not None:
        if imm < 0:
            # Sign-extend negative immediate to width
            mask = (1 << width) - 1
            return f"0x{imm & mask:x}ULL"
        return f"0x{imm & 0xFFFFFFFFFFFFFFFF:x}ULL"
    raise ValueError(f"cannot read operand: {op!r}")


def write_op(op: str, width: int, val_expr: str, next_rip: int) -> str:
    if op in REG_INFO:
        return reg_write_stmt(op, val_expr)
    if op in SEG_REGS:
        return f"(void)({val_expr})"
    m = parse_mem(op, next_rip)
    if m is not None:
        w = m[0] or width
        fn = "WS" if (w in (8, 16, 32, 64) and _is_rsp_local_mem(op)) else "W"
        return f"{fn}{w}({m[1]}, {val_expr})"
    raise ValueError(f"cannot write operand: {op!r}")


def sign_ext_expr(expr: str, from_bits: int) -> str:
    if from_bits == 8:
        return f"(uint64_t)(int64_t)(int8_t)({expr})"
    if from_bits == 16:
        return f"(uint64_t)(int64_t)(int16_t)({expr})"
    if from_bits == 32:
        return f"(uint64_t)(int64_t)(int32_t)({expr})"
    return f"(uint64_t)({expr})"


def read_xmm_float(op: str, next_rip: int) -> str:
    if op in REG_INFO and REG_INFO[op][2] == "xmm":
        return f"c->{REG_INFO[op][0]}.f[0]"
    m = parse_mem(op, next_rip)
    if m is not None:
        return f"({{ uint32_t _u = R32({m[1]}); float _f; memcpy(&_f, &_u, 4); _f; }})"
    raise ValueError(f"bad xmm float op: {op}")


def read_xmm_double(op: str, next_rip: int) -> str:
    if op in REG_INFO and REG_INFO[op][2] == "xmm":
        return f"c->{REG_INFO[op][0]}.df[0]"
    m = parse_mem(op, next_rip)
    if m is not None:
        return f"({{ uint64_t _u = R64({m[1]}); double _d; memcpy(&_d, &_u, 8); _d; }})"
    raise ValueError(f"bad xmm double op: {op}")


def read_xmm128(op: str, next_rip: int) -> str:
    if op in REG_INFO and REG_INFO[op][2] == "xmm":
        return f"c->{REG_INFO[op][0]}"
    m = parse_mem(op, next_rip)
    if m is not None:
        return f"R128({m[1]})"
    raise ValueError(f"bad xmm128 op: {op}")


def lift_sse(insn: Insn) -> Optional[str]:
    m, ops, nr = insn.mnemonic, insn.ops, insn.next_addr
    if m in ("movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "lddqu", "movntdq", "movntdqa", "movntps", "movntpd"):
        dst, src = ops
        if dst in REG_INFO and REG_INFO[dst][2] == "xmm":
            return f"c->{REG_INFO[dst][0]} = {read_xmm128(src, nr)};"
        mm = parse_mem(dst, nr)
        return f"W128({mm[1]}, {read_xmm128(src, nr)});"

    if m == "movss":
        dst, src = ops
        if dst in REG_INFO and REG_INFO[dst][2] == "xmm":
            dr = f"c->{REG_INFO[dst][0]}"
            if src in REG_INFO and REG_INFO[src][2] == "xmm":
                return f"{dr}.f[0] = c->{REG_INFO[src][0]}.f[0];"
            mm = parse_mem(src, nr)
            return f"memset(&{dr}, 0, 16); {dr}.d[0] = R32({mm[1]});"
        mm = parse_mem(dst, nr)
        return f"W32({mm[1]}, c->{REG_INFO[src][0]}.d[0]);"

    if m == "movsd" and len(ops) == 2:
        dst, src = ops
        if dst in REG_INFO and REG_INFO[dst][2] == "xmm":
            dr = f"c->{REG_INFO[dst][0]}"
            if src in REG_INFO and REG_INFO[src][2] == "xmm":
                return f"{dr}.df[0] = c->{REG_INFO[src][0]}.df[0];"
            mm = parse_mem(src, nr)
            return f"memset(&{dr}, 0, 16); {dr}.q[0] = R64({mm[1]});"
        mm = parse_mem(dst, nr)
        return f"W64({mm[1]}, c->{REG_INFO[src][0]}.q[0]);"

    if m == "movd":
        dst, src = ops
        if dst in REG_INFO and REG_INFO[dst][2] == "xmm":
            dr = f"c->{REG_INFO[dst][0]}"
            if src.startswith("mm") and src[2:].isdigit():
                return f"memset(&{dr}, 0, 16);"
            return f"memset(&{dr}, 0, 16); {dr}.d[0] = (uint32_t)({read_op(src, 32, nr)});"
        if src.startswith("mm") and src[2:].isdigit():
            return f"{write_op(dst, 32, '0U', nr)};"
        if dst.startswith("mm") and dst[2:].isdigit():
            return "/* movd mm, src nop */"
        return f"{write_op(dst, 32, f'c->{REG_INFO[src][0]}.d[0]', nr)};"

    if m == "movq":
        dst, src = ops
        if dst in REG_INFO and REG_INFO[dst][2] == "xmm":
            dr = f"c->{REG_INFO[dst][0]}"
            if src in REG_INFO and REG_INFO[src][2] == "xmm":
                return f"{{ uint64_t _v = c->{REG_INFO[src][0]}.q[0]; memset(&{dr}, 0, 16); {dr}.q[0] = _v; }}"
            return f"memset(&{dr}, 0, 16); {dr}.q[0] = {read_op(src, 64, nr)};"
        return f"{write_op(dst, 64, f'c->{REG_INFO[src][0]}.q[0]', nr)};"

    if m in ("movlps", "movlpd"):
        dst, src = ops
        if dst in REG_INFO and REG_INFO[dst][2] == "xmm":
            mm = parse_mem(src, nr)
            return f"c->{REG_INFO[dst][0]}.q[0] = R64({mm[1]});"
        mm = parse_mem(dst, nr)
        return f"W64({mm[1]}, c->{REG_INFO[src][0]}.q[0]);"

    if m in ("movhps", "movhpd"):
        dst, src = ops
        if dst in REG_INFO and REG_INFO[dst][2] == "xmm":
            mm = parse_mem(src, nr)
            return f"c->{REG_INFO[dst][0]}.q[1] = R64({mm[1]});"
        mm = parse_mem(dst, nr)
        return f"W64({mm[1]}, c->{REG_INFO[src][0]}.q[1]);"

    if m == "movlhps":
        d, s = REG_INFO[ops[0]][0], REG_INFO[ops[1]][0]
        return f"c->{d}.q[1] = c->{s}.q[0];"
    if m == "movhlps":
        d, s = REG_INFO[ops[0]][0], REG_INFO[ops[1]][0]
        return f"c->{d}.q[0] = c->{s}.q[1];"
    if m == "movddup":
        d = f"c->{REG_INFO[ops[0]][0]}"
        if ops[1] in REG_INFO:
            return f"{{ uint64_t _v = c->{REG_INFO[ops[1]][0]}.q[0]; {d}.q[0] = _v; {d}.q[1] = _v; }}"
        mm = parse_mem(ops[1], nr)
        return f"{{ uint64_t _v = R64({mm[1]}); {d}.q[0] = _v; {d}.q[1] = _v; }}"

    # Scalar FP arithmetic
    scalar_f = {"addss": "+", "subss": "-", "mulss": "*", "divss": "/"}
    if m in scalar_f:
        d = f"c->{REG_INFO[ops[0]][0]}.f[0]"
        return f"{d} = {d} {scalar_f[m]} ({read_xmm_float(ops[1], nr)});"
    scalar_d = {"addsd": "+", "subsd": "-", "mulsd": "*", "divsd": "/"}
    if m in scalar_d:
        d = f"c->{REG_INFO[ops[0]][0]}.df[0]"
        return f"{d} = {d} {scalar_d[m]} ({read_xmm_double(ops[1], nr)});"

    if m == "sqrtss":
        return f"c->{REG_INFO[ops[0]][0]}.f[0] = sqrtf({read_xmm_float(ops[1], nr)});"
    if m == "sqrtsd":
        return f"c->{REG_INFO[ops[0]][0]}.df[0] = sqrt({read_xmm_double(ops[1], nr)});"
    if m == "rcpss":
        return f"c->{REG_INFO[ops[0]][0]}.f[0] = 1.0f / ({read_xmm_float(ops[1], nr)});"
    if m == "rsqrtss":
        return f"c->{REG_INFO[ops[0]][0]}.f[0] = 1.0f / sqrtf({read_xmm_float(ops[1], nr)});"
    if m == "minss":
        d = f"c->{REG_INFO[ops[0]][0]}.f[0]"
        return f"{{ float _b = {read_xmm_float(ops[1], nr)}; {d} = ({d} < _b) ? {d} : _b; }}"
    if m == "maxss":
        d = f"c->{REG_INFO[ops[0]][0]}.f[0]"
        return f"{{ float _b = {read_xmm_float(ops[1], nr)}; {d} = ({d} > _b) ? {d} : _b; }}"
    if m == "minsd":
        d = f"c->{REG_INFO[ops[0]][0]}.df[0]"
        return f"{{ double _b = {read_xmm_double(ops[1], nr)}; {d} = ({d} < _b) ? {d} : _b; }}"
    if m == "maxsd":
        d = f"c->{REG_INFO[ops[0]][0]}.df[0]"
        return f"{{ double _b = {read_xmm_double(ops[1], nr)}; {d} = ({d} > _b) ? {d} : _b; }}"
    if m in ("ucomiss", "comiss"):
        return f"f_ucomi_f(c, c->{REG_INFO[ops[0]][0]}.f[0], {read_xmm_float(ops[1], nr)});"
    if m in ("ucomisd", "comisd"):
        return f"f_ucomi_d(c, c->{REG_INFO[ops[0]][0]}.df[0], {read_xmm_double(ops[1], nr)});"

    # Packed FP arithmetic
    packed_f = {"addps": "+", "subps": "-", "mulps": "*", "divps": "/"}
    if m in packed_f:
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<4; _i++) {d}.f[_i] {packed_f[m]}= _s.f[_i]; }}"
    packed_d = {"addpd": "+", "subpd": "-", "mulpd": "*", "divpd": "/"}
    if m in packed_d:
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<2; _i++) {d}.df[_i] {packed_d[m]}= _s.df[_i]; }}"
    if m == "sqrtps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<4; _i++) {d}.f[_i] = sqrtf(_s.f[_i]); }}"
    if m == "sqrtpd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<2; _i++) {d}.df[_i] = sqrt(_s.df[_i]); }}"
    if m == "rcpps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<4; _i++) {d}.f[_i] = 1.0f / _s.f[_i]; }}"
    if m == "rsqrtps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<4; _i++) {d}.f[_i] = 1.0f / sqrtf(_s.f[_i]); }}"
    if m in ("minps", "maxps"):
        cmp = "<" if m == "minps" else ">"
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<4; _i++) {d}.f[_i] = ({d}.f[_i] {cmp} _s.f[_i]) ? {d}.f[_i] : _s.f[_i]; }}"
    if m in ("minpd", "maxpd"):
        cmp = "<" if m == "minpd" else ">"
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<2; _i++) {d}.df[_i] = ({d}.df[_i] {cmp} _s.df[_i]) ? {d}.df[_i] : _s.df[_i]; }}"

    # Bitwise 128-bit
    if m in ("xorps", "xorpd", "pxor"):
        d = f"c->{REG_INFO[ops[0]][0]}"
        if ops[0] == ops[1]:
            return f"{d}.q[0] = 0; {d}.q[1] = 0;"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; {d}.q[0] ^= _s.q[0]; {d}.q[1] ^= _s.q[1]; }}"
    if m in ("orps", "orpd", "por"):
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; {d}.q[0] |= _s.q[0]; {d}.q[1] |= _s.q[1]; }}"
    if m in ("andps", "andpd", "pand"):
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; {d}.q[0] &= _s.q[0]; {d}.q[1] &= _s.q[1]; }}"
    if m in ("andnps", "andnpd", "pandn"):
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; {d}.q[0] = (~{d}.q[0]) & _s.q[0]; {d}.q[1] = (~{d}.q[1]) & _s.q[1]; }}"

    # Conversions
    if m == "cvtsi2ss":
        w = op_width(ops[1], nr) or 32
        sv = f"(int{w}_t)({read_op(ops[1], w, nr)})"
        return f"c->{REG_INFO[ops[0]][0]}.f[0] = (float)({sv});"
    if m == "cvtsi2sd":
        w = op_width(ops[1], nr) or 32
        sv = f"(int{w}_t)({read_op(ops[1], w, nr)})"
        return f"c->{REG_INFO[ops[0]][0]}.df[0] = (double)({sv});"
    if m in ("cvttss2si", "cvtss2si"):
        w = op_width(ops[0], nr) or 32
        fn = ("f_cvtt_i64" if w == 64 else "f_cvtt_i32") if m == "cvttss2si" else ("f_cvt_i64" if w == 64 else "f_cvt_i32")
        return f"{write_op(ops[0], w, f'(uint64_t){fn}((double)({read_xmm_float(ops[1], nr)}))', nr)};"
    if m in ("cvttsd2si", "cvtsd2si"):
        w = op_width(ops[0], nr) or 32
        fn = ("f_cvtt_i64" if w == 64 else "f_cvtt_i32") if m == "cvttsd2si" else ("f_cvt_i64" if w == 64 else "f_cvt_i32")
        return f"{write_op(ops[0], w, f'(uint64_t){fn}({read_xmm_double(ops[1], nr)})', nr)};"
    if m == "cvtss2sd":
        return f"c->{REG_INFO[ops[0]][0]}.df[0] = (double)({read_xmm_float(ops[1], nr)});"
    if m == "cvtsd2ss":
        return f"c->{REG_INFO[ops[0]][0]}.f[0] = (float)({read_xmm_double(ops[1], nr)});"
    if m == "cvtdq2ps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<4; _i++) {d}.f[_i] = (float)_s.sd[_i]; }}"
    if m in ("cvttps2dq", "cvtps2dq"):
        d = f"c->{REG_INFO[ops[0]][0]}"
        fn = "f_cvtt_i32" if m == "cvttps2dq" else "f_cvt_i32"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<4; _i++) {d}.sd[_i] = {fn}((double)_s.f[_i]); }}"
    if m == "cvtps2pd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        mm = parse_mem(ops[1], nr)
        src = f"{{ .q = {{ R64({mm[1]}), 0 }} }}" if mm else read_xmm128(ops[1], nr)
        return f"{{ Xmm128 _s = {src}; {d}.df[0] = (double)_s.f[0]; {d}.df[1] = (double)_s.f[1]; }}"
    if m == "cvtdq2pd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        mm = parse_mem(ops[1], nr)
        src = f"{{ .q = {{ R64({mm[1]}), 0 }} }}" if mm else read_xmm128(ops[1], nr)
        return f"{{ Xmm128 _s = {src}; {d}.df[0] = (double)_s.sd[0]; {d}.df[1] = (double)_s.sd[1]; }}"
    if m == "cvtpd2ps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; {d}.f[0] = (float)_s.df[0]; {d}.f[1] = (float)_s.df[1]; {d}.q[1] = 0; }}"
    if m in ("cvttpd2dq", "cvtpd2dq"):
        d = f"c->{REG_INFO[ops[0]][0]}"
        fn = "f_cvtt_i32" if m == "cvttpd2dq" else "f_cvt_i32"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; {d}.sd[0] = {fn}(_s.df[0]); {d}.sd[1] = {fn}(_s.df[1]); {d}.q[1] = 0; }}"

    # Packed integer ALU + shuffles + masks
    padd_map = {"paddb": ("b", 16, "+"), "paddw": ("w", 8, "+"), "paddd": ("d", 4, "+"), "paddq": ("q", 2, "+"),
                "psubb": ("b", 16, "-"), "psubw": ("w", 8, "-"), "psubd": ("d", 4, "-"), "psubq": ("q", 2, "-"),
                "pmullw": ("w", 8, "*"), "pmulld": ("d", 4, "*")}
    if m in padd_map:
        fld, cnt, op_c = padd_map[m]
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<{cnt}; _i++) {d}.{fld}[_i] {op_c}= _s.{fld}[_i]; }}"

    pcmpeq_map = {"pcmpeqb": ("b", 16, "0xFF"), "pcmpeqw": ("w", 8, "0xFFFF"),
                  "pcmpeqd": ("d", 4, "0xFFFFFFFFU"), "pcmpeqq": ("q", 2, "~0ULL")}
    if m in pcmpeq_map:
        fld, cnt, ones = pcmpeq_map[m]
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<{cnt}; _i++) {d}.{fld}[_i] = ({d}.{fld}[_i] == _s.{fld}[_i]) ? {ones} : 0; }}"

    pcmpgt_map = {"pcmpgtb": ("sb", "b", 16, "0xFF"), "pcmpgtw": ("sw", "w", 8, "0xFFFF"),
                  "pcmpgtd": ("sd", "d", 4, "0xFFFFFFFFU"), "pcmpgtq": ("sq", "q", 2, "~0ULL")}
    if m in pcmpgt_map:
        sfld, ufld, cnt, ones = pcmpgt_map[m]
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<{cnt}; _i++) {d}.{ufld}[_i] = ({d}.{sfld}[_i] > _s.{sfld}[_i]) ? {ones} : 0; }}"

    if m == "pmovmskb":
        s = f"c->{REG_INFO[ops[1]][0]}"
        w = op_width(ops[0], nr) or 32
        return (
            f"{{ uint32_t _m = 0; for (int _i=0; _i<16; _i++) _m |= (uint32_t)(({s}.b[_i] >> 7) & 1) << _i; "
            f"{write_op(ops[0], w, '_m', nr)}; }}"
        )
    if m == "movmskps":
        s = f"c->{REG_INFO[ops[1]][0]}"
        w = op_width(ops[0], nr) or 32
        return (
            f"{{ uint32_t _m = 0; for (int _i=0; _i<4; _i++) _m |= (uint32_t)(({s}.d[_i] >> 31) & 1) << _i; "
            f"{write_op(ops[0], w, '_m', nr)}; }}"
        )
    if m == "movmskpd":
        s = f"c->{REG_INFO[ops[1]][0]}"
        w = op_width(ops[0], nr) or 32
        return (
            f"{{ uint32_t _m = (uint32_t)((({s}.q[0] >> 63) & 1) | ((({s}.q[1] >> 63) & 1) << 1)); "
            f"{write_op(ops[0], w, '_m', nr)}; }}"
        )

    if m == "pshufd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        return (
            f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; Xmm128 _r; "
            f"_r.d[0]=_s.d[{(imm>>0)&3}]; _r.d[1]=_s.d[{(imm>>2)&3}]; "
            f"_r.d[2]=_s.d[{(imm>>4)&3}]; _r.d[3]=_s.d[{(imm>>6)&3}]; {d}=_r; }}"
        )
    if m == "pshuflw":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        return (
            f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; Xmm128 _r = _s; "
            f"_r.w[0]=_s.w[{(imm>>0)&3}]; _r.w[1]=_s.w[{(imm>>2)&3}]; "
            f"_r.w[2]=_s.w[{(imm>>4)&3}]; _r.w[3]=_s.w[{(imm>>6)&3}]; {d}=_r; }}"
        )
    if m == "pshufhw":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        return (
            f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; Xmm128 _r = _s; "
            f"_r.w[4]=_s.w[{4+((imm>>0)&3)}]; _r.w[5]=_s.w[{4+((imm>>2)&3)}]; "
            f"_r.w[6]=_s.w[{4+((imm>>4)&3)}]; _r.w[7]=_s.w[{4+((imm>>6)&3)}]; {d}=_r; }}"
        )
    if m == "shufps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        return (
            f"{{ Xmm128 _a = {d}; Xmm128 _b = {read_xmm128(ops[1], nr)}; Xmm128 _r; "
            f"_r.d[0]=_a.d[{(imm>>0)&3}]; _r.d[1]=_a.d[{(imm>>2)&3}]; "
            f"_r.d[2]=_b.d[{(imm>>4)&3}]; _r.d[3]=_b.d[{(imm>>6)&3}]; {d}=_r; }}"
        )
    if m == "shufpd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        return (
            f"{{ Xmm128 _a = {d}; Xmm128 _b = {read_xmm128(ops[1], nr)}; Xmm128 _r; "
            f"_r.q[0]=_a.q[{(imm>>0)&1}]; _r.q[1]=_b.q[{(imm>>1)&1}]; {d}=_r; }}"
        )
    if m == "unpcklps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return (
            f"{{ Xmm128 _a = {d}; Xmm128 _b = {read_xmm128(ops[1], nr)}; "
            f"{d}.d[0]=_a.d[0]; {d}.d[1]=_b.d[0]; {d}.d[2]=_a.d[1]; {d}.d[3]=_b.d[1]; }}"
        )
    if m == "unpckhps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return (
            f"{{ Xmm128 _a = {d}; Xmm128 _b = {read_xmm128(ops[1], nr)}; "
            f"{d}.d[0]=_a.d[2]; {d}.d[1]=_b.d[2]; {d}.d[2]=_a.d[3]; {d}.d[3]=_b.d[3]; }}"
        )
    if m in ("unpcklpd", "punpcklqdq"):
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _b = {read_xmm128(ops[1], nr)}; {d}.q[1] = _b.q[0]; }}"
    if m in ("unpckhpd", "punpckhqdq"):
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a = {d}; Xmm128 _b = {read_xmm128(ops[1], nr)}; {d}.q[0] = _a.q[1]; {d}.q[1] = _b.q[1]; }}"
    if m == "punpcklbw":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; for (int _i=0;_i<8;_i++){{ {d}.b[_i*2]=_a.b[_i]; {d}.b[_i*2+1]=_b.b[_i]; }} }}"
    if m == "punpckhbw":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; for (int _i=0;_i<8;_i++){{ {d}.b[_i*2]=_a.b[8+_i]; {d}.b[_i*2+1]=_b.b[8+_i]; }} }}"
    if m == "punpcklwd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; for (int _i=0;_i<4;_i++){{ {d}.w[_i*2]=_a.w[_i]; {d}.w[_i*2+1]=_b.w[_i]; }} }}"
    if m == "punpckhwd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; for (int _i=0;_i<4;_i++){{ {d}.w[_i*2]=_a.w[4+_i]; {d}.w[_i*2+1]=_b.w[4+_i]; }} }}"
    if m == "punpckldq":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; {d}.d[0]=_a.d[0]; {d}.d[1]=_b.d[0]; {d}.d[2]=_a.d[1]; {d}.d[3]=_b.d[1]; }}"
    if m == "punpckhdq":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; {d}.d[0]=_a.d[2]; {d}.d[1]=_b.d[2]; {d}.d[2]=_a.d[3]; {d}.d[3]=_b.d[3]; }}"
    if m == "packuswb":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return (f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}, _r; "
                f"for (int _i=0;_i<8;_i++){{ int _v=_a.sw[_i]; _r.b[_i]=(uint8_t)(_v<0?0:(_v>255?255:_v)); "
                f"_v=_b.sw[_i]; _r.b[8+_i]=(uint8_t)(_v<0?0:(_v>255?255:_v)); }} {d}=_r; }}")
    if m == "packsswb":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return (f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}, _r; "
                f"for (int _i=0;_i<8;_i++){{ int _v=_a.sw[_i]; _r.sb[_i]=(int8_t)(_v<-128?-128:(_v>127?127:_v)); "
                f"_v=_b.sw[_i]; _r.sb[8+_i]=(int8_t)(_v<-128?-128:(_v>127?127:_v)); }} {d}=_r; }}")
    if m == "packssdw":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return (f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}, _r; "
                f"for (int _i=0;_i<4;_i++){{ int32_t _v=_a.sd[_i]; _r.sw[_i]=(int16_t)(_v<-32768?-32768:(_v>32767?32767:_v)); "
                f"_v=_b.sd[_i]; _r.sw[4+_i]=(int16_t)(_v<-32768?-32768:(_v>32767?32767:_v)); }} {d}=_r; }}")
    if m == "packusdw":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return (f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}, _r; "
                f"for (int _i=0;_i<4;_i++){{ int32_t _v=_a.sd[_i]; _r.w[_i]=(uint16_t)(_v<0?0:(_v>65535?65535:_v)); "
                f"_v=_b.sd[_i]; _r.w[4+_i]=(uint16_t)(_v<0?0:(_v>65535?65535:_v)); }} {d}=_r; }}")
    if m == "pmaddwd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return (f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}, _r; "
                f"for (int _i=0;_i<4;_i++) _r.sd[_i]=(int32_t)_a.sw[_i*2]*_b.sw[_i*2]+(int32_t)_a.sw[_i*2+1]*_b.sw[_i*2+1]; {d}=_r; }}")
    if m == "pmuludq":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; {d}.q[0]=(uint64_t)_a.d[0]*_b.d[0]; {d}.q[1]=(uint64_t)_a.d[2]*_b.d[2]; }}"
    if m == "pmuldq":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; {d}.q[0]=(uint64_t)((int64_t)_a.sd[0]*(int64_t)_b.sd[0]); {d}.q[1]=(uint64_t)((int64_t)_a.sd[2]*(int64_t)_b.sd[2]); }}"
    if m == "movsldup":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s={read_xmm128(ops[1], nr)}; {d}.f[0]=_s.f[0]; {d}.f[1]=_s.f[0]; {d}.f[2]=_s.f[2]; {d}.f[3]=_s.f[2]; }}"
    if m == "movshdup":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s={read_xmm128(ops[1], nr)}; {d}.f[0]=_s.f[1]; {d}.f[1]=_s.f[1]; {d}.f[2]=_s.f[3]; {d}.f[3]=_s.f[3]; }}"
    if m == "blendps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2]) or 0
        return f"{{ Xmm128 _s={read_xmm128(ops[1], nr)}; for (int _i=0;_i<4;_i++) if (({imm}U>>_i)&1U) {d}.f[_i]=_s.f[_i]; }}"
    if m == "addsubps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; {d}.f[0]=_a.f[0]-_b.f[0]; {d}.f[1]=_a.f[1]+_b.f[1]; {d}.f[2]=_a.f[2]-_b.f[2]; {d}.f[3]=_a.f[3]+_b.f[3]; }}"
    if m == "addsubpd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; {d}.df[0]=_a.df[0]-_b.df[0]; {d}.df[1]=_a.df[1]+_b.df[1]; }}"
    if m == "haddps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; {d}.f[0]=_a.f[0]+_a.f[1]; {d}.f[1]=_a.f[2]+_a.f[3]; {d}.f[2]=_b.f[0]+_b.f[1]; {d}.f[3]=_b.f[2]+_b.f[3]; }}"
    if m == "phaddd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; {d}.d[0]=_a.d[0]+_a.d[1]; {d}.d[1]=_a.d[2]+_a.d[3]; {d}.d[2]=_b.d[0]+_b.d[1]; {d}.d[3]=_b.d[2]+_b.d[3]; }}"
    if m == "phminposuw":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s={read_xmm128(ops[1], nr)}; uint16_t _mv=_s.w[0], _mi=0; for (uint16_t _i=1;_i<8;_i++) if (_s.w[_i]<_mv) {{ _mv=_s.w[_i]; _mi=_i; }} memset(&{d},0,16); {d}.w[0]=_mv; {d}.w[1]=_mi; }}"
    if m == "maskmovdqu":
        s0 = f"c->{REG_INFO[ops[0]][0]}"
        s1 = f"c->{REG_INFO[ops[1]][0]}"
        return f"{{ for (int _i=0;_i<16;_i++) if ({s1}.b[_i]&0x80) W8(c->rdi+_i, {s0}.b[_i]); }}"
    if m == "pmulhw":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; for (int _i=0;_i<8;_i++) {d}.sw[_i]=(int16_t)(((int32_t)_a.sw[_i]*_b.sw[_i])>>16); }}"
    if m == "pmulhuw":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a={d}, _b={read_xmm128(ops[1], nr)}; for (int _i=0;_i<8;_i++) {d}.w[_i]=(uint16_t)(((uint32_t)_a.w[_i]*_b.w[_i])>>16); }}"
    pminmax = {
        "pminub": ("b", 16, "<"), "pmaxub": ("b", 16, ">"),
        "pminsb": ("sb", 16, "<"), "pmaxsb": ("sb", 16, ">"),
        "pminuw": ("w", 8, "<"), "pmaxuw": ("w", 8, ">"),
        "pminsw": ("sw", 8, "<"), "pmaxsw": ("sw", 8, ">"),
        "pminud": ("d", 4, "<"), "pmaxud": ("d", 4, ">"),
        "pminsd": ("sd", 4, "<"), "pmaxsd": ("sd", 4, ">"),
    }
    if m in pminmax:
        fld, cnt, cmp = pminmax[m]
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s={read_xmm128(ops[1], nr)}; for (int _i=0;_i<{cnt};_i++) {d}.{fld}[_i]=({d}.{fld}[_i] {cmp} _s.{fld}[_i])?{d}.{fld}[_i]:_s.{fld}[_i]; }}"
    if m in ("pabsb", "pabsw", "pabsd"):
        sf, uf, cnt = {"pabsb": ("sb", "b", 16), "pabsw": ("sw", "w", 8), "pabsd": ("sd", "d", 4)}[m]
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s={read_xmm128(ops[1], nr)}; for (int _i=0;_i<{cnt};_i++){{ int64_t _v=_s.{sf}[_i]; {d}.{uf}[_i]=(_v<0)?-_v:_v; }} }}"
    psat = {
        "paddusb": ("b", 16, 1, 0, 255), "psubusb": ("b", 16, -1, 0, 255),
        "paddusw": ("w", 8, 1, 0, 65535), "psubusw": ("w", 8, -1, 0, 65535),
        "paddsb": ("sb", 16, 1, -128, 127), "psubsb": ("sb", 16, -1, -128, 127),
        "paddsw": ("sw", 8, 1, -32768, 32767), "psubsw": ("sw", 8, -1, -32768, 32767),
    }
    if m in psat:
        fld, cnt, sgn, lo, hi = psat[m]
        d = f"c->{REG_INFO[ops[0]][0]}"
        op_c = "+" if sgn > 0 else "-"
        return f"{{ Xmm128 _s={read_xmm128(ops[1], nr)}; for (int _i=0;_i<{cnt};_i++){{ int32_t _v=(int32_t){d}.{fld}[_i] {op_c} (int32_t)_s.{fld}[_i]; {d}.{fld}[_i]=_v<{lo}?{lo}:(_v>{hi}?{hi}:_v); }} }}"
    if m in ("pslldq", "psrldq"):
        d = f"c->{REG_INFO[ops[0]][0]}"
        cnt = parse_imm(ops[1])
        if m == "pslldq":
            return f"{{ Xmm128 _a={d}; memset(&{d},0,16); for (int _i={cnt};_i<16;_i++) {d}.b[_i]=_a.b[_i-{cnt}]; }}"
        return f"{{ Xmm128 _a={d}; memset(&{d},0,16); for (int _i=0;_i<16-{cnt};_i++) {d}.b[_i]=_a.b[_i+{cnt}]; }}"
    if m in ("psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq"):
        is_l = m.startswith("psll")
        sz = m[-1]
        cnt_map = {"w": (8, 16), "d": (4, 32), "q": (2, 64)}
        lanes, bits = cnt_map[sz]
        d = f"c->{REG_INFO[ops[0]][0]}"
        sh = f"{parse_imm(ops[1])}ULL" if parse_imm(ops[1]) is not None else f"({read_xmm128(ops[1], nr)}.q[0])"
        op_s = "<<" if is_l else ">>"
        return f"{{ uint64_t _sh = {sh}; for (int _i=0; _i<{lanes}; _i++) {d}.{sz}[_i] = (_sh >= {bits}ULL) ? 0 : ({d}.{sz}[_i] {op_s} _sh); }}"
    if m in ("psraw", "psrad"):
        sz = m[-1]
        lanes, bits, sf = (8, 16, "sw") if sz == "w" else (4, 32, "sd")
        d = f"c->{REG_INFO[ops[0]][0]}"
        sh = f"{parse_imm(ops[1])}ULL" if parse_imm(ops[1]) is not None else f"({read_xmm128(ops[1], nr)}.q[0])"
        return f"{{ uint64_t _sh = {sh}; if (_sh >= {bits}ULL) _sh = {bits - 1}ULL; for (int _i=0; _i<{lanes}; _i++) {d}.{sf}[_i] >>= _sh; }}"
    if m == "pshufb":
        d = f"c->{REG_INFO[ops[0]][0]}"
        if ops[0].startswith("mm"):
            s = read_op(ops[1], 64, nr)
            return (
                f"{{ uint8_t _ab[8], _mb[8], _rb[8]; uint64_t _av={d}, _mv={s}, _rv=0; "
                f"memcpy(_ab,&_av,8); memcpy(_mb,&_mv,8); "
                f"for (int _i=0; _i<8; _i++) _rb[_i] = (_mb[_i] & 0x80) ? 0 : _ab[_mb[_i] & 7]; "
                f"memcpy(&_rv,_rb,8); {d} = _rv; }}"
            )
        return (
            f"{{ Xmm128 _a = {d}, _m = {read_xmm128(ops[1], nr)}, _r; "
            f"for (int _i=0; _i<16; _i++) _r.b[_i] = (_m.b[_i] & 0x80) ? 0 : _a.b[_m.b[_i] & 0xF]; {d} = _r; }}"
        )
    if m == "palignr":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        if ops[0].startswith("mm"):
            s = read_op(ops[1], 64, nr)
            return (
                f"{{ uint64_t _av={d}, _bv={s}, _rv=0; uint8_t _cat[16], _rb[8]; "
                f"memcpy(_cat,&_bv,8); memcpy(_cat+8,&_av,8); "
                f"for (int _i=0; _i<8; _i++) _rb[_i] = (_i + {imm} < 16) ? _cat[_i + {imm}] : 0; "
                f"memcpy(&_rv,_rb,8); {d} = _rv; }}"
            )
        return (
            f"{{ Xmm128 _a = {d}, _b = {read_xmm128(ops[1], nr)}, _r; uint8_t _cat[32]; "
            f"memcpy(_cat, _b.b, 16); memcpy(_cat + 16, _a.b, 16); "
            f"for (int _i=0; _i<16; _i++) _r.b[_i] = (_i + {imm} < 32) ? _cat[_i + {imm}] : 0; {d} = _r; }}"
        )
    if m == "ptest":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return (
            f"{{ Xmm128 _a = {d}, _b = {read_xmm128(ops[1], nr)}; "
            f"c->zf = (((_a.q[0] & _b.q[0]) | (_a.q[1] & _b.q[1])) == 0); "
            f"c->cf = ((((~_a.q[0]) & _b.q[0]) | ((~_a.q[1]) & _b.q[1])) == 0); c->of = c->sf = c->pf = c->af = 0; }}"
        )
    if m in ("roundss", "roundsd"):
        is_d = (m == "roundsd")
        imm = parse_imm(ops[2]) & 3
        fn = {0: "rint", 1: "floor", 2: "ceil", 3: "trunc"}[imm]
        if is_d:
            return f"c->{REG_INFO[ops[0]][0]}.df[0] = {fn}({read_xmm_double(ops[1], nr)});"
        return f"c->{REG_INFO[ops[0]][0]}.f[0] = {fn}f({read_xmm_float(ops[1], nr)});"
    if m == "blendvps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        msk = f"c->{REG_INFO[ops[2]][0]}" if len(ops) > 2 else "c->xmm[0]"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<4; _i++) if ({msk}.d[_i] >> 31) {d}.d[_i] = _s.d[_i]; }}"
    if m == "pblendw":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<8; _i++) if (({imm} >> _i) & 1) {d}.w[_i] = _s.w[_i]; }}"
    if m in ("pextrb", "pextrw", "pextrd", "pextrq"):
        fld, bits, mask = {"pextrb": ("b", 8, 15), "pextrw": ("w", 16, 7), "pextrd": ("d", 32, 3), "pextrq": ("q", 64, 1)}[m]
        s = f"c->{REG_INFO[ops[1]][0]}"
        idx = parse_imm(ops[2]) & mask
        dw = op_width(ops[0], nr) or (64 if bits == 64 else 32)
        return f"{write_op(ops[0], dw, f'{s}.{fld}[{idx}]', nr)};"
    if m in ("pinsrb", "pinsrw", "pinsrd", "pinsrq"):
        fld, bits, mask = {"pinsrb": ("b", 8, 15), "pinsrw": ("w", 16, 7), "pinsrd": ("d", 32, 3), "pinsrq": ("q", 64, 1)}[m]
        d = f"c->{REG_INFO[ops[0]][0]}"
        idx = parse_imm(ops[2]) & mask
        return f"{d}.{fld}[{idx}] = (uint{bits}_t)({read_op(ops[1], bits, nr)});"
    if m in ("pmovzxbw", "pmovzxbd", "pmovzxwd", "pmovzxbq", "pmovzxwq", "pmovzxdq",
             "pmovsxbw", "pmovsxbd", "pmovsxwd", "pmovsxbq", "pmovsxwq", "pmovsxdq"):
        is_sx = m.startswith("pmovsx")
        kind = m[6:]
        spec = {
            "bw": ("sb" if is_sx else "b", "w", "int16_t" if is_sx else "uint16_t", 8, 8),
            "bd": ("sb" if is_sx else "b", "d", "int32_t" if is_sx else "uint32_t", 4, 4),
            "wd": ("sw" if is_sx else "w", "d", "int32_t" if is_sx else "uint32_t", 4, 8),
            "bq": ("sb" if is_sx else "b", "q", "int64_t" if is_sx else "uint64_t", 2, 2),
            "wq": ("sw" if is_sx else "w", "q", "int64_t" if is_sx else "uint64_t", 2, 4),
            "dq": ("sd" if is_sx else "d", "q", "int64_t" if is_sx else "uint64_t", 2, 8),
        }[kind]
        sf, df, cast_t, cnt, nbytes = spec
        d = f"c->{REG_INFO[ops[0]][0]}"
        mm = parse_mem(ops[1], nr)
        if mm is not None:
            return f"{{ Xmm128 _s; memset(&_s, 0, 16); memcpy(&_s, (const void *)RT_PTR({mm[1]}), {nbytes}); Xmm128 _r; memset(&_r, 0, 16); for (int _i=0; _i<{cnt}; _i++) _r.{df}[_i] = (uint64_t)({cast_t})_s.{sf}[_i]; {d} = _r; }}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; Xmm128 _r; memset(&_r, 0, 16); for (int _i=0; _i<{cnt}; _i++) _r.{df}[_i] = (uint64_t)({cast_t})_s.{sf}[_i]; {d} = _r; }}"
    cmp_preds = {
        "eq": "(_a == _b)", "eq_oq": "(_a == _b)",
        "lt": "(_a < _b)", "lt_os": "(_a < _b)", "lt_oq": "(_a < _b)",
        "le": "(_a <= _b)", "le_os": "(_a <= _b)", "le_oq": "(_a <= _b)",
        "unord": "(isnan(_a) || isnan(_b))", "unord_q": "(isnan(_a) || isnan(_b))", "unord_s": "(isnan(_a) || isnan(_b))",
        "neq": "!(_a == _b)", "neq_uq": "!(_a == _b)", "neq_us": "!(_a == _b)",
        "nlt": "!(_a < _b)", "nlt_us": "!(_a < _b)", "nlt_uq": "!(_a < _b)",
        "nle": "!(_a <= _b)", "nle_us": "!(_a <= _b)", "nle_uq": "!(_a <= _b)",
        "ord": "(!isnan(_a) && !isnan(_b))", "ord_q": "(!isnan(_a) && !isnan(_b))", "ord_s": "(!isnan(_a) && !isnan(_b))",
        "eq_uq": "(isnan(_a) || isnan(_b) || _a == _b)", "eq_us": "(isnan(_a) || isnan(_b) || _a == _b)", "eq_os": "(_a == _b)",
        "nge": "!(_a >= _b)", "nge_us": "!(_a >= _b)", "nge_uq": "!(_a >= _b)",
        "ngt": "!(_a > _b)", "ngt_us": "!(_a > _b)", "ngt_uq": "!(_a > _b)",
        "false": "0", "false_oq": "0", "false_os": "0",
        "neq_oq": "(!isnan(_a) && !isnan(_b) && _a != _b)", "neq_os": "(!isnan(_a) && !isnan(_b) && _a != _b)",
        "ge": "(_a >= _b)", "ge_os": "(_a >= _b)", "ge_oq": "(_a >= _b)",
        "gt": "(_a > _b)", "gt_os": "(_a > _b)", "gt_oq": "(_a > _b)",
        "true": "1", "true_uq": "1", "true_us": "1",
    }
    if m.startswith("cmp") and len(m) >= 7 and m[-2:] in ("ps", "pd", "ss", "sd") and m[3:-2] in cmp_preds:
        pred = cmp_preds[m[3:-2]]
        suf = m[-2:]
        d = f"c->{REG_INFO[ops[0]][0]}"
        if suf == "ps":
            return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<4; _i++) {{ float _a = {d}.f[_i], _b = _s.f[_i]; {d}.d[_i] = {pred} ? 0xFFFFFFFFU : 0U; }} }}"
        if suf == "pd":
            return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<2; _i++) {{ double _a = {d}.df[_i], _b = _s.df[_i]; {d}.q[_i] = {pred} ? ~0ULL : 0ULL; }} }}"
        if suf == "ss":
            return f"{{ float _a = {d}.f[0], _b = {read_xmm_float(ops[1], nr)}; {d}.d[0] = {pred} ? 0xFFFFFFFFU : 0U; }}"
        return f"{{ double _a = {d}.df[0], _b = {read_xmm_double(ops[1], nr)}; {d}.q[0] = {pred} ? ~0ULL : 0ULL; }}"
    if m == "pblendvb":
        d = f"c->{REG_INFO[ops[0]][0]}"
        msk = f"c->{REG_INFO[ops[2]][0]}" if len(ops) > 2 else "c->xmm[0]"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<16; _i++) if ({msk}.b[_i] & 0x80) {d}.b[_i] = _s.b[_i]; }}"
    if m == "blendvpd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        msk = f"c->{REG_INFO[ops[2]][0]}" if len(ops) > 2 else "c->xmm[0]"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<2; _i++) if ({msk}.q[_i] >> 63) {d}.q[_i] = _s.q[_i]; }}"
    if m in ("roundps", "roundpd"):
        imm = parse_imm(ops[2]) & 3
        fn = {0: "rint", 1: "floor", 2: "ceil", 3: "trunc"}[imm]
        d = f"c->{REG_INFO[ops[0]][0]}"
        if m == "roundps":
            return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<4; _i++) {d}.f[_i] = {fn}f(_s.f[_i]); }}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<2; _i++) {d}.df[_i] = {fn}(_s.df[_i]); }}"
    if m == "dpps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; float _sum = 0.0f; for (int _i=0; _i<4; _i++) if (({imm} >> (4 + _i)) & 1) _sum += {d}.f[_i] * _s.f[_i]; for (int _i=0; _i<4; _i++) {d}.f[_i] = (({imm} >> _i) & 1) ? _sum : 0.0f; }}"
    if m == "insertps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        src_lane = (imm >> 6) & 3
        dst_lane = (imm >> 4) & 3
        zmask = imm & 0xF
        mm = parse_mem(ops[1], nr)
        src_e = f"({read_xmm_float(ops[1], nr)})" if mm is not None else f"c->{REG_INFO[ops[1]][0]}.f[{src_lane}]"
        return f"{{ float _v = {src_e}; {d}.f[{dst_lane}] = _v; for (int _i=0; _i<4; _i++) if (({zmask} >> _i) & 1) {d}.f[_i] = 0.0f; }}"
    if m == "extractps":
        s = f"c->{REG_INFO[ops[1]][0]}"
        idx = parse_imm(ops[2]) & 3
        return f"{write_op(ops[0], 32, f'{s}.d[{idx}]', nr)};"
    if m in ("pavgb", "pavgw"):
        fld, cnt, ct = ("b", 16, "uint8_t") if m == "pavgb" else ("w", 8, "uint16_t")
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<{cnt}; _i++) {d}.{fld}[_i] = ({ct})(((uint32_t){d}.{fld}[_i] + (uint32_t)_s.{fld}[_i] + 1U) >> 1); }}"
    if m == "psadbw":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return (
            f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; uint16_t _s0 = 0, _s1 = 0; "
            f"for (int _i=0; _i<8; _i++) {{ int _d0 = (int){d}.b[_i] - (int)_s.b[_i]; _s0 += (uint16_t)(_d0 < 0 ? -_d0 : _d0); "
            f"int _d1 = (int){d}.b[_i+8] - (int)_s.b[_i+8]; _s1 += (uint16_t)(_d1 < 0 ? -_d1 : _d1); }} "
            f"{d}.q[0] = _s0; {d}.q[1] = _s1; }}"
        )
    if m in ("pcmpistri", "pcmpistrm", "pcmpestri", "pcmpestrm"):
        imm = parse_imm(ops[2])
        return f"f_{m}(c, c->{REG_INFO[ops[0]][0]}, {read_xmm128(ops[1], nr)}, 0x{imm & 0xFF:x}U);"
    if m == "pclmulqdq":
        imm = parse_imm(ops[2])
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{d} = f_pclmulqdq({d}, {read_xmm128(ops[1], nr)}, 0x{imm & 0xFF:x}U);"
    if m in ("aesenc", "aesenclast", "aesdec", "aesdeclast"):
        d = f"c->{REG_INFO[ops[0]][0]}"
        fn = "f_aesenc" if m.startswith("aesenc") else "f_aesdec"
        last = 1 if m.endswith("last") else 0
        return f"{d} = {fn}({d}, {read_xmm128(ops[1], nr)}, {last});"
    if m == "aesimc":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{d} = f_aesimc({read_xmm128(ops[1], nr)});"
    if m == "aeskeygenassist":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        return f"{d} = f_aeskeygenassist({read_xmm128(ops[1], nr)}, 0x{imm & 0xFF:x}U);"
    if m == "sha1rnds4":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        return f"{d} = f_sha1rnds4({d}, {read_xmm128(ops[1], nr)}, 0x{imm & 0xFF:x}U);"
    if m in ("sha1nexte", "sha1msg1", "sha1msg2", "sha256msg1", "sha256msg2"):
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{d} = f_{m}({d}, {read_xmm128(ops[1], nr)});"
    if m == "sha256rnds2":
        d = f"c->{REG_INFO[ops[0]][0]}"
        wk = f"c->{REG_INFO[ops[2]][0]}" if len(ops) > 2 else "c->xmm[0]"
        return f"{d} = f_sha256rnds2({d}, {read_xmm128(ops[1], nr)}, {wk});"
    if m == "haddpd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a = {d}, _b = {read_xmm128(ops[1], nr)}; {d}.df[0] = _a.df[0] + _a.df[1]; {d}.df[1] = _b.df[0] + _b.df[1]; }}"
    if m == "hsubps":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a = {d}, _b = {read_xmm128(ops[1], nr)}; {d}.f[0] = _a.f[0] - _a.f[1]; {d}.f[1] = _a.f[2] - _a.f[3]; {d}.f[2] = _b.f[0] - _b.f[1]; {d}.f[3] = _b.f[2] - _b.f[3]; }}"
    if m == "hsubpd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return f"{{ Xmm128 _a = {d}, _b = {read_xmm128(ops[1], nr)}; {d}.df[0] = _a.df[0] - _a.df[1]; {d}.df[1] = _b.df[0] - _b.df[1]; }}"
    if m == "blendpd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; for (int _i=0; _i<2; _i++) if (({imm} >> _i) & 1) {d}.q[_i] = _s.q[_i]; }}"
    if m == "dppd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; double _sum = 0.0; for (int _i=0; _i<2; _i++) if (({imm} >> (4 + _i)) & 1) _sum += {d}.df[_i] * _s.df[_i]; for (int _i=0; _i<2; _i++) {d}.df[_i] = (({imm} >> _i) & 1) ? _sum : 0.0; }}"
    if m == "mpsadbw":
        d = f"c->{REG_INFO[ops[0]][0]}"
        imm = parse_imm(ops[2])
        soff = (imm & 3) * 4
        doff = ((imm >> 2) & 1) * 4
        return (
            f"{{ Xmm128 _a = {d}, _b = {read_xmm128(ops[1], nr)}, _r; "
            f"for (int _i=0; _i<8; _i++) {{ uint16_t _acc = 0; for (int _k=0; _k<4; _k++) {{ "
            f"int _df = (int)_a.b[{doff} + _i + _k] - (int)_b.b[{soff} + _k]; _acc += (uint16_t)(_df < 0 ? -_df : _df); }} _r.w[_i] = _acc; }} {d} = _r; }}"
        )
    if m in ("phaddw", "phsubw", "phaddsw", "phsubsw"):
        d = f"c->{REG_INFO[ops[0]][0]}"
        op = "+" if "add" in m else "-"
        sat = m.endswith("sw")
        clamp = "(_v > 32767 ? 32767 : (_v < -32768 ? -32768 : _v))" if sat else "_v"
        return (
            f"{{ Xmm128 _a = {d}, _b = {read_xmm128(ops[1], nr)}, _r; "
            f"for (int _i=0; _i<4; _i++) {{ int32_t _v = (int32_t)_a.sw[2*_i] {op} (int32_t)_a.sw[2*_i+1]; _r.sw[_i] = (int16_t){clamp}; }} "
            f"for (int _i=0; _i<4; _i++) {{ int32_t _v = (int32_t)_b.sw[2*_i] {op} (int32_t)_b.sw[2*_i+1]; _r.sw[4+_i] = (int16_t){clamp}; }} {d} = _r; }}"
        )
    if m == "phsubd":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return (
            f"{{ Xmm128 _a = {d}, _b = {read_xmm128(ops[1], nr)}, _r; "
            f"_r.sd[0] = _a.sd[0] - _a.sd[1]; _r.sd[1] = _a.sd[2] - _a.sd[3]; "
            f"_r.sd[2] = _b.sd[0] - _b.sd[1]; _r.sd[3] = _b.sd[2] - _b.sd[3]; {d} = _r; }}"
        )
    if m == "pmaddubsw":
        if ops[0] in REG_INFO and REG_INFO[ops[0]][2] == "mm":
            dn = REG_INFO[ops[0]][0]
            sv = f"c->{REG_INFO[ops[1]][0]}" if ops[1] in REG_INFO else f"R64({parse_mem(ops[1], nr)[1]})"
            return (
                f"{{ Xmm128 _a = {{0}}, _b = {{0}}, _r = {{0}}; _a.q[0] = c->{dn}; _b.q[0] = {sv}; "
                f"for (int _i=0; _i<4; _i++) {{ int32_t _v = (int32_t)_a.b[2*_i]*(int32_t)_b.sb[2*_i] + (int32_t)_a.b[2*_i+1]*(int32_t)_b.sb[2*_i+1]; "
                f"_r.sw[_i] = (int16_t)(_v > 32767 ? 32767 : (_v < -32768 ? -32768 : _v)); }} c->{dn} = _r.q[0]; }}"
            )
        d = f"c->{REG_INFO[ops[0]][0]}"
        return (
            f"{{ Xmm128 _a = {d}, _b = {read_xmm128(ops[1], nr)}, _r; "
            f"for (int _i=0; _i<8; _i++) {{ int32_t _v = (int32_t)_a.b[2*_i]*(int32_t)_b.sb[2*_i] + (int32_t)_a.b[2*_i+1]*(int32_t)_b.sb[2*_i+1]; "
            f"_r.sw[_i] = (int16_t)(_v > 32767 ? 32767 : (_v < -32768 ? -32768 : _v)); }} {d} = _r; }}"
        )
    if m in ("pmulhrsw", "psignb", "psignw", "psignd") and ops[0] in REG_INFO and REG_INFO[ops[0]][2] == "mm":
        # MMX forms: c->mm[] is uint64_t, so work on the low quadword of an Xmm128 (as pmaddubsw does).
        dn = REG_INFO[ops[0]][0]
        sv = f"c->{REG_INFO[ops[1]][0]}" if ops[1] in REG_INFO else f"R64({parse_mem(ops[1], nr)[1]})"
        if m == "pmulhrsw":
            return (
                f"{{ Xmm128 _a = {{0}}, _b = {{0}}, _r = {{0}}; _a.q[0] = c->{dn}; _b.q[0] = {sv}; "
                f"for (int _i=0; _i<4; _i++) _r.sw[_i] = (int16_t)((((int32_t)_a.sw[_i] * (int32_t)_b.sw[_i]) + 0x4000) >> 15); "
                f"c->{dn} = _r.q[0]; }}"
            )
        sfld, ufld, utype, cnt = {"psignb": ("sb", "b", "uint8_t", 8), "psignw": ("sw", "w", "uint16_t", 4),
                                  "psignd": ("sd", "d", "uint32_t", 2)}[m]
        return (
            f"{{ Xmm128 _a = {{0}}, _s = {{0}}, _r = {{0}}; _a.q[0] = c->{dn}; _s.q[0] = {sv}; "
            f"for (int _i=0; _i<{cnt}; _i++) {{ if (_s.{sfld}[_i] < 0) _r.{ufld}[_i] = ({utype})(0U - (uint32_t)_a.{ufld}[_i]); "
            f"else if (_s.{sfld}[_i] != 0) _r.{ufld}[_i] = _a.{ufld}[_i]; }} c->{dn} = _r.q[0]; }}"
        )
    if m == "pmulhrsw":
        d = f"c->{REG_INFO[ops[0]][0]}"
        return (
            f"{{ Xmm128 _a = {d}, _b = {read_xmm128(ops[1], nr)}, _r; "
            f"for (int _i=0; _i<8; _i++) _r.sw[_i] = (int16_t)((((int32_t)_a.sw[_i] * (int32_t)_b.sw[_i]) + 0x4000) >> 15); {d} = _r; }}"
        )
    if m in ("psignb", "psignw", "psignd"):
        fld, ufld, uty, cnt = {
            "psignb": ("sb", "b", "uint8_t", 16),
            "psignw": ("sw", "w", "uint16_t", 8),
            "psignd": ("sd", "d", "uint32_t", 4),
        }[m]
        d = f"c->{REG_INFO[ops[0]][0]}"
        return (
            f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; "
            f"for (int _i=0; _i<{cnt}; _i++) {{ if (_s.{fld}[_i] < 0) {d}.{ufld}[_i] = ({uty})(0U - {d}.{ufld}[_i]); else if (_s.{fld}[_i] == 0) {d}.{ufld}[_i] = 0; }} }}"
        )
    if m == "stmxcsr":
        mm = parse_mem(ops[0], nr)
        return f"W32({mm[1]}, c->mxcsr);"
    if m == "ldmxcsr":
        mm = parse_mem(ops[0], nr)
        return f"c->mxcsr = R32({mm[1]});"
    return None


def _vec_idx(op: str) -> Tuple[int, bool]:
    """Return (reg_index 0..15, is_ymm) for xmmN/ymmN."""
    if op in REG_INFO and REG_INFO[op][2] in ("xmm", "ymm"):
        return int(op[3:]), REG_INFO[op][2] == "ymm"
    raise ValueError(f"not a vector reg: {op}")


def _read_ymm_pair(op: str, next_rip: int) -> Tuple[str, str]:
    """Return (lo128_expr, hi128_expr) for a 256-bit ymm reg or memory operand."""
    if op in REG_INFO and REG_INFO[op][2] == "ymm":
        idx = int(op[3:])
        return f"c->xmm[{idx}]", f"c->ymm_hi[{idx}]"
    mm = parse_mem(op, next_rip)
    if mm is not None:
        return f"R128({mm[1]})", f"R128(({mm[1]}) + 16ULL)"
    raise ValueError(f"bad ymm256 op: {op}")


_AV512_CHUNKS = ("xmm", "ymm_hi", "zmm_hi2", "zmm_hi3")


def _parse_evex_dst(op: str) -> Tuple[str, Optional[int], bool]:
    s = op.strip()
    mask_k: Optional[int] = None
    zeroing = False
    mk = re.search(r"\{k([0-7])\}", s)
    if mk:
        mask_k = int(mk.group(1))
    if "{z}" in s:
        zeroing = True
    base = re.sub(r"\{[^}]*\}", "", s).strip()
    return base, mask_k, zeroing


def _evex_nchunks(reg: str) -> Tuple[int, int]:
    if reg.startswith("zmm"):
        return int(reg[3:]), 4
    if reg.startswith("ymm"):
        return int(reg[3:]), 2
    if reg.startswith("xmm"):
        return int(reg[3:]), 1
    raise ValueError(f"not vec reg: {reg}")


def _evex_read_chunks(op: str, nchunks: int, nr: int, elem_bits: int = 32) -> List[str]:
    bcast = "{1to" in op
    clean = re.sub(r"\{[^}]*\}", "", op).strip()
    if clean in REG_INFO and REG_INFO[clean][2] in ("xmm", "ymm", "zmm"):
        si = int(clean[3:])
        return [f"c->{_AV512_CHUNKS[k]}[{si}]" for k in range(nchunks)]
    mm = parse_mem(clean, nr)
    if mm is None:
        raise ValueError(f"bad evex src: {op}")
    addr = mm[1]
    if bcast:
        if elem_bits == 64:
            e = f"({{ uint64_t _bc = R64({addr}); Xmm128 _v = {{0}}; _v.q[0] = _bc; _v.q[1] = _bc; _v; }})"
        else:
            e = f"({{ uint32_t _bc = R32({addr}); Xmm128 _v = {{0}}; _v.d[0]=_v.d[1]=_v.d[2]=_v.d[3]=_bc; _v; }})"
        return [e] * nchunks
    return [f"R128(({addr}) + {k * 16}ULL)" for k in range(nchunks)]


def _evex_clear_upper(di: int, nchunks: int) -> str:
    return " ".join(f"memset(&c->{_AV512_CHUNKS[k]}[{di}], 0, 16);" for k in range(nchunks, 4))


def lift_avx512(insn: Insn) -> Optional[str]:
    """Lift AVX-512 opmask (k0..k7) and ZMM / masked EVEX vector instructions."""
    m, ops, nr = insn.mnemonic, insn.ops, insn.next_addr

    # Opmask register instructions (k0..k7)
    if m.startswith("k") and len(ops) >= 2:
        wbits = {"b": 8, "w": 16, "d": 32, "q": 64}.get(m[-1], 0)
        if wbits:
            kmask = (1 << wbits) - 1
            base_k = m[:-1]
            def _rk(o: str) -> str:
                if o in REG_INFO and REG_INFO[o][2] == "kreg":
                    return f"(c->{REG_INFO[o][0]} & 0x{kmask:x}ULL)"
                return f"({read_op(o, wbits, nr)} & 0x{kmask:x}ULL)"
            def _wk(o: str, expr: str) -> str:
                if o in REG_INFO and REG_INFO[o][2] == "kreg":
                    return f"c->{REG_INFO[o][0]} = ({expr}) & 0x{kmask:x}ULL;"
                return f"{write_op(o, wbits, f'(({expr}) & 0x{kmask:x}ULL)', nr)};"
            if base_k == "kmov":
                return _wk(ops[0], _rk(ops[1]))
            if base_k == "knot":
                return _wk(ops[0], f"~({_rk(ops[1])})")
            if base_k in ("kand", "kor", "kxor", "kandn") and len(ops) == 3:
                a, b = _rk(ops[1]), _rk(ops[2])
                if base_k == "kandn":
                    return _wk(ops[0], f"(~({a})) & ({b})")
                op_c = {"kand": "&", "kor": "|", "kxor": "^"}[base_k]
                return _wk(ops[0], f"({a}) {op_c} ({b})")
            if base_k in ("kshiftl", "kshiftr") and len(ops) == 3:
                imm = parse_imm(ops[2]) or 0
                sh = "<<" if base_k == "kshiftl" else ">>"
                return _wk(ops[0], f"({imm} >= {wbits}) ? 0ULL : (({_rk(ops[1])}) {sh} {imm})")
            if base_k in ("kortest", "ktest"):
                a, b = _rk(ops[0]), _rk(ops[1])
                if base_k == "kortest":
                    return f"{{ uint64_t _v = ({a}) | ({b}); c->zf = (_v == 0); c->cf = (_v == 0x{kmask:x}ULL); c->of = c->sf = c->af = c->pf = 0; }}"
                return f"{{ uint64_t _a = {a}, _b = {b}; c->zf = ((_a & _b) == 0); c->cf = (((~_a) & _b) == 0); c->of = c->sf = c->af = c->pf = 0; }}"

    if not m.startswith("v") or not ops:
        return None
    # Strip rounding/sae decorators like {rn-sae}, {sae}
    cops = [o for o in ops if not re.match(r"^\{(?:r[nduz]-)?sae\}$", o.strip())]
    if not cops:
        return None
    dst_raw, mask_k, zeroing = _parse_evex_dst(cops[0])

    # 128/256/512-bit EVEX moves (masked or ZMM)
    if m in ("vmovdqu8", "vmovdqu16", "vmovdqu32", "vmovdqu64", "vmovdqa32", "vmovdqa64",
             "vmovdqu", "vmovdqa", "vmovaps", "vmovups", "vmovapd", "vmovupd", "vmovntdq", "vmovntps", "vmovntpd"):
        eb = 8 if m.endswith("8") else (16 if m.endswith("16") else (64 if (m.endswith("64") or m.endswith("pd")) else 32))
        fld, per = {8: ("b", 16), 16: ("w", 8), 32: ("d", 4), 64: ("q", 2)}[eb]
        if dst_raw in REG_INFO and REG_INFO[dst_raw][2] in ("xmm", "ymm", "zmm"):
            di, nc = _evex_nchunks(dst_raw)
            srcs = _evex_read_chunks(cops[1], nc, nr, eb)
            lines = ["{"]
            for k in range(nc):
                lines.append(f"Xmm128 _s{k} = {srcs[k]};")
            if mask_k is None:
                for k in range(nc):
                    lines.append(f"c->{_AV512_CHUNKS[k]}[{di}] = _s{k};")
            else:
                lines.append(f"uint64_t _km = c->kreg[{mask_k}];")
                for k in range(nc):
                    lines.append(f"Xmm128 _d{k} = {'((Xmm128){0})' if zeroing else f'c->{_AV512_CHUNKS[k]}[{di}]'};")
                    lines.append(f"for (int _i=0; _i<{per}; _i++) if ((_km >> ({k * per} + _i)) & 1ULL) _d{k}.{fld}[_i] = _s{k}.{fld}[_i];")
                    lines.append(f"c->{_AV512_CHUNKS[k]}[{di}] = _d{k};")
            lines.append(_evex_clear_upper(di, nc) + " }")
            return " ".join(lines)
        mm = parse_mem(dst_raw, nr)
        src_c = re.sub(r"\{[^}]*\}", "", cops[1]).strip()
        if mm is not None and src_c in REG_INFO and REG_INFO[src_c][2] in ("xmm", "ymm", "zmm"):
            si, nc = _evex_nchunks(src_c)
            if mask_k is None:
                stores = " ".join(f"W128(_a + {k * 16}ULL, c->{_AV512_CHUNKS[k]}[{si}]);" for k in range(nc))
                return f"{{ uint64_t _a = {mm[1]}; {stores} }}"
            lines = [f"{{ uint64_t _a = {mm[1]}; uint64_t _km = c->kreg[{mask_k}];"]
            for k in range(nc):
                lines.append(f"for (int _i=0; _i<{per}; _i++) if ((_km >> ({k * per} + _i)) & 1ULL) W{eb}(_a + (uint64_t)({k * per} + _i) * {eb // 8}ULL, c->{_AV512_CHUNKS[k]}[{si}].{fld}[_i]);")
            lines.append("}")
            return " ".join(lines)

    # Bitwise logical 128/256/512 (vpxord/q, vpord/q, vpandd/q, vpandnd/q, vxorps/pd, vorps/pd, vandps/pd, vandnps/pd)
    bit_map = {
        "vpxord": ("^", 32), "vpxorq": ("^", 64), "vpxor": ("^", 64),
        "vpord": ("|", 32), "vporq": ("|", 64), "vpor": ("|", 64),
        "vpandd": ("&", 32), "vpandq": ("&", 64), "vpand": ("&", 64),
        "vpandnd": ("&~", 32), "vpandnq": ("&~", 64), "vpandn": ("&~", 64),
        "vxorps": ("^", 32), "vxorpd": ("^", 64), "vorps": ("|", 32), "vorpd": ("|", 64),
        "vandps": ("&", 32), "vandpd": ("&", 64), "vandnps": ("&~", 32), "vandnpd": ("&~", 64),
    }
    if m in bit_map and len(cops) == 3 and dst_raw in REG_INFO and REG_INFO[dst_raw][2] in ("xmm", "ymm", "zmm"):
        bop, eb = bit_map[m]
        di, nc = _evex_nchunks(dst_raw)
        fld, per = ("d", 4) if eb == 32 else ("q", 2)
        asrc = _evex_read_chunks(cops[1], nc, nr, eb)
        bsrc = _evex_read_chunks(cops[2], nc, nr, eb)
        lines = ["{"]
        if mask_k is not None:
            lines.append(f"uint64_t _km = c->kreg[{mask_k}];")
        for k in range(nc):
            lines.append(f"Xmm128 _a{k} = {asrc[k]}, _b{k} = {bsrc[k]}, _r{k} = {'((Xmm128){0})' if (mask_k is not None and zeroing) else f'c->{_AV512_CHUNKS[k]}[{di}]'};")
            expr = f"(~_a{k}.{fld}[_i]) & _b{k}.{fld}[_i]" if bop == "&~" else f"_a{k}.{fld}[_i] {bop} _b{k}.{fld}[_i]"
            cond = f"if ((_km >> ({k * per} + _i)) & 1ULL) " if mask_k is not None else ""
            lines.append(f"for (int _i=0; _i<{per}; _i++) {cond}_r{k}.{fld}[_i] = {expr};")
            lines.append(f"c->{_AV512_CHUNKS[k]}[{di}] = _r{k};")
        lines.append(_evex_clear_upper(di, nc) + " }")
        return " ".join(lines)

    # Packed integer/float binary arithmetic (vpadd*, vpsub*, vpmulld/q, vadd/sub/mul/div ps/pd, vmin/max ps/pd)
    arith_map = {
        "vpaddb": ("b", 16, 8, "+"), "vpaddw": ("w", 8, 16, "+"), "vpaddd": ("d", 4, 32, "+"), "vpaddq": ("q", 2, 64, "+"),
        "vpsubb": ("b", 16, 8, "-"), "vpsubw": ("w", 8, 16, "-"), "vpsubd": ("d", 4, 32, "-"), "vpsubq": ("q", 2, 64, "-"),
        "vpmulld": ("d", 4, 32, "*"), "vpmullq": ("q", 2, 64, "*"), "vpmullw": ("w", 8, 16, "*"),
        "vaddps": ("f", 4, 32, "+"), "vsubps": ("f", 4, 32, "-"), "vmulps": ("f", 4, 32, "*"), "vdivps": ("f", 4, 32, "/"),
        "vaddpd": ("df", 2, 64, "+"), "vsubpd": ("df", 2, 64, "-"), "vmulpd": ("df", 2, 64, "*"), "vdivpd": ("df", 2, 64, "/"),
        "vminps": ("f", 4, 32, "min"), "vmaxps": ("f", 4, 32, "max"), "vminpd": ("df", 2, 64, "min"), "vmaxpd": ("df", 2, 64, "max"),
    }
    if m in arith_map and len(cops) == 3 and dst_raw in REG_INFO and REG_INFO[dst_raw][2] in ("xmm", "ymm", "zmm"):
        fld, per, eb, op_c = arith_map[m]
        di, nc = _evex_nchunks(dst_raw)
        asrc = _evex_read_chunks(cops[1], nc, nr, eb)
        bsrc = _evex_read_chunks(cops[2], nc, nr, eb)
        lines = ["{"]
        if mask_k is not None:
            lines.append(f"uint64_t _km = c->kreg[{mask_k}];")
        for k in range(nc):
            lines.append(f"Xmm128 _a{k} = {asrc[k]}, _b{k} = {bsrc[k]}, _r{k} = {'((Xmm128){0})' if (mask_k is not None and zeroing) else f'c->{_AV512_CHUNKS[k]}[{di}]'};")
            if op_c in ("min", "max"):
                cmp = "<" if op_c == "min" else ">"
                val_e = f"(_a{k}.{fld}[_i] {cmp} _b{k}.{fld}[_i]) ? _a{k}.{fld}[_i] : _b{k}.{fld}[_i]"
            else:
                val_e = f"_a{k}.{fld}[_i] {op_c} _b{k}.{fld}[_i]"
            cond = f"if ((_km >> ({k * per} + _i)) & 1ULL) " if mask_k is not None else ""
            lines.append(f"for (int _i=0; _i<{per}; _i++) {cond}_r{k}.{fld}[_i] = {val_e};")
            lines.append(f"c->{_AV512_CHUNKS[k]}[{di}] = _r{k};")
        lines.append(_evex_clear_upper(di, nc) + " }")
        return " ".join(lines)

    # FMA3 on ZMM or masked
    if re.match(r"^vfn?m(?:add|sub)(?:132|213|231)p[sd]$", m) and len(cops) == 3 and dst_raw in REG_INFO:
        di, nc = _evex_nchunks(dst_raw)
        is_pd = m.endswith("pd")
        fld, per, eb = ("df", 2, 64) if is_pd else ("f", 4, 32)
        neg = m.startswith("vfnm")
        sub = "sub" in m
        ord_s = "132" if "132" in m else ("213" if "213" in m else "231")
        asrc = _evex_read_chunks(dst_raw, nc, nr, eb)
        bsrc = _evex_read_chunks(cops[1], nc, nr, eb)
        csrc = _evex_read_chunks(cops[2], nc, nr, eb)
        lines = ["{"]
        if mask_k is not None:
            lines.append(f"uint64_t _km = c->kreg[{mask_k}];")
        for k in range(nc):
            lines.append(f"Xmm128 _x{k} = {asrc[k]}, _y{k} = {bsrc[k]}, _z{k} = {csrc[k]}, _r{k} = {'((Xmm128){0})' if (mask_k is not None and zeroing) else f'c->{_AV512_CHUNKS[k]}[{di}]'};")
            if ord_s == "132":
                p1, p2, addend = f"_x{k}.{fld}[_i]", f"_z{k}.{fld}[_i]", f"_y{k}.{fld}[_i]"
            elif ord_s == "213":
                p1, p2, addend = f"_y{k}.{fld}[_i]", f"_x{k}.{fld}[_i]", f"_z{k}.{fld}[_i]"
            else:
                p1, p2, addend = f"_y{k}.{fld}[_i]", f"_z{k}.{fld}[_i]", f"_x{k}.{fld}[_i]"
            prod = f"(-({p1} * {p2}))" if neg else f"({p1} * {p2})"
            val_e = f"{prod} {'-' if sub else '+'} {addend}"
            cond = f"if ((_km >> ({k * per} + _i)) & 1ULL) " if mask_k is not None else ""
            lines.append(f"for (int _i=0; _i<{per}; _i++) {cond}_r{k}.{fld}[_i] = {val_e};")
            lines.append(f"c->{_AV512_CHUNKS[k]}[{di}] = _r{k};")
        lines.append(_evex_clear_upper(di, nc) + " }")
        return " ".join(lines)

    # Broadcasts into XMM/YMM/ZMM (vpbroadcastb/w/d/q, vbroadcastss/sd)
    bcast_map = {
        "vpbroadcastb": (8, "b", 16), "vpbroadcastw": (16, "w", 8),
        "vpbroadcastd": (32, "d", 4), "vpbroadcastq": (64, "q", 2),
        "vbroadcastss": (32, "d", 4), "vbroadcastsd": (64, "q", 2),
    }
    if m in bcast_map and len(cops) == 2 and dst_raw in REG_INFO and REG_INFO[dst_raw][2] in ("xmm", "ymm", "zmm"):
        eb, fld, per = bcast_map[m]
        di, nc = _evex_nchunks(dst_raw)
        src_c = re.sub(r"\{[^}]*\}", "", cops[1]).strip()
        if src_c in REG_INFO and REG_INFO[src_c][2] in ("xmm", "ymm", "zmm"):
            si = int(src_c[3:])
            val_e = f"c->xmm[{si}].{fld}[0]"
        elif src_c in REG_INFO:
            val_e = f"(uint{eb}_t)({read_op(src_c, eb, nr)})"
        else:
            mm = parse_mem(src_c, nr)
            if mm is None:
                return None
            val_e = f"R{eb}({mm[1]})"
        lines = [f"{{ uint{eb}_t _v = {val_e};"]
        if mask_k is not None:
            lines.append(f"uint64_t _km = c->kreg[{mask_k}];")
        for k in range(nc):
            lines.append(f"Xmm128 _r{k} = {'((Xmm128){0})' if (mask_k is not None and zeroing) else f'c->{_AV512_CHUNKS[k]}[{di}]'};")
            cond = f"if ((_km >> ({k * per} + _i)) & 1ULL) " if mask_k is not None else ""
            lines.append(f"for (int _i=0; _i<{per}; _i++) {cond}_r{k}.{fld}[_i] = _v;")
            lines.append(f"c->{_AV512_CHUNKS[k]}[{di}] = _r{k};")
        lines.append(_evex_clear_upper(di, nc) + " }")
        return " ".join(lines)

    # Compare / Test to opmask register k0..k7 (vpcmpeq*, vpcmpgt*, vpcmp*, vptestm*, vptestnm*)
    if dst_raw in REG_INFO and REG_INFO[dst_raw][2] == "kreg" and len(cops) >= 3:
        ki = int(dst_raw[1:])
        s1_c = re.sub(r"\{[^}]*\}", "", cops[1]).strip()
        if s1_c in REG_INFO and REG_INFO[s1_c][2] in ("xmm", "ymm", "zmm"):
            _, nc = _evex_nchunks(s1_c)
            eb = 8 if m.endswith("b") or m.endswith("ub") else (16 if m.endswith("w") or m.endswith("uw") else (64 if m.endswith("q") or m.endswith("uq") or m.endswith("pd") else 32))
            is_uns = m.endswith("ub") or m.endswith("uw") or m.endswith("ud") or m.endswith("uq")
            fld, per = {8: ("b" if is_uns else "sb", 16), 16: ("w" if is_uns else "sw", 8),
                        32: ("d" if is_uns else "sd", 4), 64: ("q" if is_uns else "sq", 2)}[eb]
            asrc = _evex_read_chunks(cops[1], nc, nr, eb)
            bsrc = _evex_read_chunks(cops[2], nc, nr, eb)
            cond_expr = None
            if m.startswith("vpcmpeq"):
                cond_expr = "_a == _b"
            elif m.startswith("vpcmpgt"):
                cond_expr = "_a > _b"
            elif m.startswith("vptestnm"):
                cond_expr = "((_a & _b) == 0)"
            elif m.startswith("vptestm"):
                cond_expr = "((_a & _b) != 0)"
            elif m.startswith("vpcmp") and len(cops) >= 4:
                imm = (parse_imm(cops[3]) or 0) & 7
                cond_expr = ["_a == _b", "_a < _b", "_a <= _b", "0", "_a != _b", "_a >= _b", "_a > _b", "1"][imm]
            if cond_expr is not None:
                lines = ["{ uint64_t _out = 0;"]
                if mask_k is not None:
                    lines.append(f"uint64_t _km = c->kreg[{mask_k}];")
                ct = "uint64_t" if is_uns else "int64_t"
                for k in range(nc):
                    lines.append(f"Xmm128 _a{k} = {asrc[k]}, _b{k} = {bsrc[k]};")
                    km_chk = f"((_km >> ({k * per} + _i)) & 1ULL) && " if mask_k is not None else ""
                    lines.append(
                        f"for (int _i=0; _i<{per}; _i++) {{ {ct} _a = ({ct})_a{k}.{fld}[_i], _b = ({ct})_b{k}.{fld}[_i]; "
                        f"if ({km_chk}({cond_expr})) _out |= (1ULL << ({k * per} + _i)); }}"
                    )
                lines.append(f"c->kreg[{ki}] = _out; }}")
                return " ".join(lines)

    # vpmovm2b/w/d/q and vpmovb2m/w2m/d2m/q2m
    if m in ("vpmovm2b", "vpmovm2w", "vpmovm2d", "vpmovm2q") and len(cops) == 2 and dst_raw in REG_INFO:
        di, nc = _evex_nchunks(dst_raw)
        ki = int(cops[1][1:])
        fld, per, ones = {"b": ("b", 16, "0xFFU"), "w": ("w", 8, "0xFFFFU"), "d": ("d", 4, "0xFFFFFFFFU"), "q": ("q", 2, "0xFFFFFFFFFFFFFFFFULL")}[m[-1]]
        lines = [f"{{ uint64_t _km = c->kreg[{ki}];"]
        for k in range(nc):
            lines.append(f"for (int _i=0; _i<{per}; _i++) c->{_AV512_CHUNKS[k]}[{di}].{fld}[_i] = ((_km >> ({k * per} + _i)) & 1ULL) ? {ones} : 0;")
        lines.append(_evex_clear_upper(di, nc) + " }")
        return " ".join(lines)
    if m in ("vpmovb2m", "vpmovw2m", "vpmovd2m", "vpmovq2m") and len(cops) == 2 and dst_raw in REG_INFO:
        ki = int(dst_raw[1:])
        si, nc = _evex_nchunks(cops[1])
        fld, per, sbit = {"b": ("b", 16, 7), "w": ("w", 8, 15), "d": ("d", 4, 31), "q": ("q", 2, 63)}[m[5]]
        lines = ["{ uint64_t _out = 0;"]
        for k in range(nc):
            lines.append(f"for (int _i=0; _i<{per}; _i++) if ((c->{_AV512_CHUNKS[k]}[{si}].{fld}[_i] >> {sbit}) & 1) _out |= (1ULL << ({k * per} + _i));")
        lines.append(f"c->kreg[{ki}] = _out; }}")
        return " ".join(lines)

    # vextracti32x4 / vextractf32x4 / vextracti64x4 / vextractf64x4
    if m in ("vextracti32x4", "vextractf32x4", "vextracti64x2", "vextractf64x2") and len(cops) == 3:
        si, _ = _evex_nchunks(cops[1])
        imm = (parse_imm(cops[2]) or 0) & 3
        src_c = f"c->{_AV512_CHUNKS[imm]}[{si}]"
        if dst_raw in REG_INFO:
            di = int(dst_raw[3:])
            return f"{{ c->xmm[{di}] = {src_c}; {_evex_clear_upper(di, 1)} }}"
        mm = parse_mem(dst_raw, nr)
        if mm is not None:
            return f"W128({mm[1]}, {src_c});"
    if m in ("vextracti64x4", "vextractf64x4", "vextracti32x8", "vextractf32x8") and len(cops) == 3:
        si, _ = _evex_nchunks(cops[1])
        hi = (parse_imm(cops[2]) or 0) & 1
        c0 = f"c->{_AV512_CHUNKS[hi * 2]}[{si}]"
        c1 = f"c->{_AV512_CHUNKS[hi * 2 + 1]}[{si}]"
        if dst_raw in REG_INFO:
            di = int(dst_raw[3:])
            return f"{{ Xmm128 _l = {c0}, _h = {c1}; c->xmm[{di}] = _l; c->ymm_hi[{di}] = _h; {_evex_clear_upper(di, 2)} }}"
        mm = parse_mem(dst_raw, nr)
        if mm is not None:
            return f"{{ uint64_t _a = {mm[1]}; W128(_a, {c0}); W128(_a + 16ULL, {c1}); }}"

    # vinserti32x4 / vinsertf32x4 / vinserti64x4 / vinsertf64x4
    if m in ("vinserti32x4", "vinsertf32x4", "vinserti64x2", "vinsertf64x2") and len(cops) == 4 and dst_raw in REG_INFO:
        di, nc = _evex_nchunks(dst_raw)
        asrc = _evex_read_chunks(cops[1], nc, nr, 32)
        ins_e = _evex_read_chunks(cops[2], 1, nr, 32)[0]
        imm = (parse_imm(cops[3]) or 0) & (nc - 1)
        lines = ["{"] + [f"Xmm128 _r{k} = {asrc[k]};" for k in range(nc)] + [f"_r{imm} = {ins_e};"]
        lines += [f"c->{_AV512_CHUNKS[k]}[{di}] = _r{k};" for k in range(nc)] + [_evex_clear_upper(di, nc), "}"]
        return " ".join(lines)
    if m in ("vinserti64x4", "vinsertf64x4", "vinserti32x8", "vinsertf32x8") and len(cops) == 4 and dst_raw in REG_INFO:
        di, nc = _evex_nchunks(dst_raw)
        asrc = _evex_read_chunks(cops[1], nc, nr, 64)
        ins_e = _evex_read_chunks(cops[2], 2, nr, 64)
        hi = (parse_imm(cops[3]) or 0) & 1
        lines = ["{"] + [f"Xmm128 _r{k} = {asrc[k]};" for k in range(nc)]
        lines += [f"_r{hi * 2} = {ins_e[0]}; _r{hi * 2 + 1} = {ins_e[1]};"]
        lines += [f"c->{_AV512_CHUNKS[k]}[{di}] = _r{k};" for k in range(nc)] + [_evex_clear_upper(di, nc), "}"]
        return " ".join(lines)

    # vpermq / vpermpd / vpermd / vpermps on ZMM
    if m in ("vpermq", "vpermpd") and len(cops) == 3 and dst_raw in REG_INFO and dst_raw.startswith("zmm"):
        di = int(dst_raw[3:])
        srcs = _evex_read_chunks(cops[1], 4, nr, 64)
        imm = parse_imm(cops[2])
        if imm is not None:
            lines = ["{"] + [f"Xmm128 _s{k} = {srcs[k]};" for k in range(4)]
            for half in (0, 2):
                lines.append(f"uint64_t _q{half}[4] = {{ _s{half}.q[0], _s{half}.q[1], _s{half+1}.q[0], _s{half+1}.q[1] }};")
                lines.append(f"c->{_AV512_CHUNKS[half]}[{di}].q[0] = _q{half}[{imm & 3}]; c->{_AV512_CHUNKS[half]}[{di}].q[1] = _q{half}[{(imm >> 2) & 3}];")
                lines.append(f"c->{_AV512_CHUNKS[half+1]}[{di}].q[0] = _q{half}[{(imm >> 4) & 3}]; c->{_AV512_CHUNKS[half+1]}[{di}].q[1] = _q{half}[{(imm >> 6) & 3}];")
            lines.append("}")
            return " ".join(lines)
    return None


def lift_mmx(insn: Insn) -> Optional[str]:
    """Lift legacy 64-bit MMX instructions operating on mm0..mm7 (stored in c->mm[0..7])."""
    m, ops, nr = insn.mnemonic, insn.ops, insn.next_addr
    if not any(o in REG_INFO and REG_INFO[o][2] == "mm" for o in ops):
        return None

    def _rmm(op: str) -> str:
        if op in REG_INFO and REG_INFO[op][2] == "mm":
            return f"c->{REG_INFO[op][0]}"
        mm = parse_mem(op, nr)
        if mm is not None:
            return f"R64({mm[1]})"
        return read_op(op, 64, nr)

    def _mm_vec(op: str) -> str:
        return f"({{ Xmm128 _mv = {{0}}; _mv.q[0] = {_rmm(op)}; _mv; }})"

    if m in ("movq", "movntq"):
        dst, src = ops
        if dst in REG_INFO and REG_INFO[dst][2] == "mm":
            return f"c->{REG_INFO[dst][0]} = {_rmm(src)};"
        mm = parse_mem(dst, nr)
        if mm is not None:
            return f"W64({mm[1]}, {_rmm(src)});"
        return f"{write_op(dst, 64, _rmm(src), nr)};"
    if m == "movd":
        dst, src = ops
        if dst in REG_INFO and REG_INFO[dst][2] == "mm":
            return f"c->{REG_INFO[dst][0]} = (uint64_t)(uint32_t)({read_op(src, 32, nr)});"
        return f"{write_op(dst, 32, f'(uint32_t)c->{REG_INFO[src][0]}', nr)};"
    if m == "movdq2q":
        di, si = int(ops[0][2:]), int(ops[1][3:])
        return f"c->mm[{di}] = c->xmm[{si}].q[0];"
    if m == "movq2dq":
        di, si = int(ops[0][3:]), int(ops[1][2:])
        return f"c->xmm[{di}].q[0] = c->mm[{si}]; c->xmm[{di}].q[1] = 0;"
    if m == "pmovmskb":
        si = int(ops[1][2:])
        return f"{{ Xmm128 _s = {{0}}; _s.q[0] = c->mm[{si}]; uint32_t _m = 0; for (int _i=0;_i<8;_i++) if (_s.b[_i] & 0x80) _m |= (1U << _i); {write_op(ops[0], 32, '_m', nr)}; }}"
    if m == "pextrw" and len(ops) == 3:
        si = int(ops[1][2:])
        imm = (parse_imm(ops[2]) or 0) & 3
        return f"{{ Xmm128 _s = {{0}}; _s.q[0] = c->mm[{si}]; {write_op(ops[0], 32, f'(uint32_t)_s.w[{imm}]', nr)}; }}"
    if m == "pinsrw" and len(ops) == 3:
        di = int(ops[0][2:])
        imm = (parse_imm(ops[2]) or 0) & 3
        return f"{{ Xmm128 _d = {{0}}; _d.q[0] = c->mm[{di}]; _d.w[{imm}] = (uint16_t)({read_op(ops[1], 16, nr)}); c->mm[{di}] = _d.q[0]; }}"
    if m == "cvtpi2ps":
        di = int(ops[0][3:])
        return f"{{ Xmm128 _s = {_mm_vec(ops[1])}; c->xmm[{di}].f[0] = (float)_s.sd[0]; c->xmm[{di}].f[1] = (float)_s.sd[1]; }}"
    if m in ("cvtps2pi", "cvttps2pi"):
        di = int(ops[0][2:])
        fn = "(int32_t)truncf" if m == "cvttps2pi" else "(int32_t)lrintf"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}, _r = {{0}}; _r.sd[0] = {fn}(_s.f[0]); _r.sd[1] = {fn}(_s.f[1]); c->mm[{di}] = _r.q[0]; }}"
    if m == "cvtpi2pd":
        di = int(ops[0][3:])
        return f"{{ Xmm128 _s = {_mm_vec(ops[1])}; c->xmm[{di}].df[0] = (double)_s.sd[0]; c->xmm[{di}].df[1] = (double)_s.sd[1]; }}"
    if m in ("cvtpd2pi", "cvttpd2pi"):
        di = int(ops[0][2:])
        fn = "(int32_t)trunc" if m == "cvttpd2pi" else "(int32_t)lrint"
        return f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}, _r = {{0}}; _r.sd[0] = {fn}(_s.df[0]); _r.sd[1] = {fn}(_s.df[1]); c->mm[{di}] = _r.q[0]; }}"

    if ops[0] not in REG_INFO or REG_INFO[ops[0]][2] != "mm":
        return None
    di = int(ops[0][2:])
    if m == "pxor":
        return f"c->mm[{di}] ^= {_rmm(ops[1])};"
    if m == "por":
        return f"c->mm[{di}] |= {_rmm(ops[1])};"
    if m == "pand":
        return f"c->mm[{di}] &= {_rmm(ops[1])};"
    if m == "pandn":
        return f"c->mm[{di}] = (~c->mm[{di}]) & ({_rmm(ops[1])});"

    # Packed add/sub wraparound
    wrap_ops = {
        "paddb": ("b", 8, "+"), "paddw": ("w", 4, "+"), "paddd": ("d", 2, "+"), "paddq": ("q", 1, "+"),
        "psubb": ("b", 8, "-"), "psubw": ("w", 4, "-"), "psubd": ("d", 2, "-"), "psubq": ("q", 1, "-"),
        "pmullw": ("w", 4, "*"),
    }
    if m in wrap_ops:
        fld, cnt, op_c = wrap_ops[m]
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}; for (int _i=0;_i<{cnt};_i++) _a.{fld}[_i] {op_c}= _b.{fld}[_i]; c->mm[{di}] = _a.q[0]; }}"

    # Packed saturating add/sub
    sat_ops = {
        "paddsb": ("sb", 8, "+", -128, 127), "paddsw": ("sw", 4, "+", -32768, 32767),
        "paddusb": ("b", 8, "+", 0, 255), "paddusw": ("w", 4, "+", 0, 65535),
        "psubsb": ("sb", 8, "-", -128, 127), "psubsw": ("sw", 4, "-", -32768, 32767),
        "psubusb": ("b", 8, "-", 0, 255), "psubusw": ("w", 4, "-", 0, 65535),
    }
    if m in sat_ops:
        fld, cnt, op_c, lo, hi = sat_ops[m]
        return (
            f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}; "
            f"for (int _i=0;_i<{cnt};_i++) {{ int32_t _t = (int32_t)_a.{fld}[_i] {op_c} (int32_t)_b.{fld}[_i]; "
            f"_a.{fld}[_i] = (_t < {lo}) ? {lo} : ((_t > {hi}) ? {hi} : _t); }} c->mm[{di}] = _a.q[0]; }}"
        )

    if m in ("pmulhw", "pmulhuw"):
        sf = "sw" if m == "pmulhw" else "w"
        ct = "int32_t" if m == "pmulhw" else "uint32_t"
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}; for (int _i=0;_i<4;_i++) _a.w[_i] = (uint16_t)((({ct})_a.{sf}[_i] * ({ct})_b.{sf}[_i]) >> 16); c->mm[{di}] = _a.q[0]; }}"
    if m == "pmaddwd":
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}, _r = {{0}}; for (int _i=0;_i<2;_i++) _r.sd[_i] = (int32_t)_a.sw[2*_i]*(int32_t)_b.sw[2*_i] + (int32_t)_a.sw[2*_i+1]*(int32_t)_b.sw[2*_i+1]; c->mm[{di}] = _r.q[0]; }}"
    if m == "pmuludq":
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}; c->mm[{di}] = (uint64_t)_a.d[0] * (uint64_t)_b.d[0]; }}"
    if m in ("pavgb", "pavgw"):
        fld, cnt = ("b", 8) if m == "pavgb" else ("w", 4)
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}; for (int _i=0;_i<{cnt};_i++) _a.{fld}[_i] = ((uint32_t)_a.{fld}[_i] + (uint32_t)_b.{fld}[_i] + 1U) >> 1; c->mm[{di}] = _a.q[0]; }}"
    if m in ("pminub", "pmaxub", "pminsw", "pmaxsw"):
        fld, cnt = ("b", 8) if m.endswith("ub") else ("sw", 4)
        cmp = "<" if "min" in m else ">"
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}; for (int _i=0;_i<{cnt};_i++) if (_b.{fld}[_i] {cmp} _a.{fld}[_i]) _a.{fld}[_i] = _b.{fld}[_i]; c->mm[{di}] = _a.q[0]; }}"
    if m == "psadbw":
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}; uint32_t _sum = 0; for (int _i=0;_i<8;_i++) {{ int _d = (int)_a.b[_i] - (int)_b.b[_i]; _sum += (uint32_t)(_d < 0 ? -_d : _d); }} c->mm[{di}] = _sum; }}"
    if m in ("pcmpeqb", "pcmpeqw", "pcmpeqd"):
        fld, cnt, ones = {"b": ("b", 8, "0xFFU"), "w": ("w", 4, "0xFFFFU"), "d": ("d", 2, "0xFFFFFFFFU")}[m[-1]]
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}; for (int _i=0;_i<{cnt};_i++) _a.{fld}[_i] = (_a.{fld}[_i] == _b.{fld}[_i]) ? {ones} : 0; c->mm[{di}] = _a.q[0]; }}"
    if m in ("pcmpgtb", "pcmpgtw", "pcmpgtd"):
        sf, uf, cnt, ones = {"b": ("sb", "b", 8, "0xFFU"), "w": ("sw", "w", 4, "0xFFFFU"), "d": ("sd", "d", 2, "0xFFFFFFFFU")}[m[-1]]
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}; for (int _i=0;_i<{cnt};_i++) _a.{uf}[_i] = (_a.{sf}[_i] > _b.{sf}[_i]) ? {ones} : 0; c->mm[{di}] = _a.q[0]; }}"

    # Shifts (psllw/d/q, psrlw/d/q, psraw/d)
    if m in ("psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw", "psrad"):
        eb = {"w": 16, "d": 32, "q": 64}[m[-1]]
        cnt = 64 // eb
        imm = parse_imm(ops[1])
        cnt_e = f"{imm}ULL" if imm is not None else _rmm(ops[1])
        if m.startswith("psra"):
            sf = "sw" if eb == 16 else "sd"
            return f"{{ Xmm128 _a = {_mm_vec(ops[0])}; uint64_t _sh = {cnt_e}; if (_sh >= {eb}) _sh = {eb - 1}; for (int _i=0;_i<{cnt};_i++) _a.{sf}[_i] = (int{eb}_t)(_a.{sf}[_i] >> _sh); c->mm[{di}] = _a.q[0]; }}"
        fld = {"w": "w", "d": "d", "q": "q"}[m[-1]]
        sh = "<<" if m.startswith("psll") else ">>"
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}; uint64_t _sh = {cnt_e}; for (int _i=0;_i<{cnt};_i++) _a.{fld}[_i] = (_sh >= {eb}) ? 0 : (uint{eb}_t)(_a.{fld}[_i] {sh} _sh); c->mm[{di}] = _a.q[0]; }}"

    # Unpacks, packs, pshufw
    if m == "punpcklbw":
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}, _r = {{0}}; for (int _i=0;_i<4;_i++) {{ _r.b[2*_i]=_a.b[_i]; _r.b[2*_i+1]=_b.b[_i]; }} c->mm[{di}] = _r.q[0]; }}"
    if m == "punpckhbw":
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}, _r = {{0}}; for (int _i=0;_i<4;_i++) {{ _r.b[2*_i]=_a.b[4+_i]; _r.b[2*_i+1]=_b.b[4+_i]; }} c->mm[{di}] = _r.q[0]; }}"
    if m == "punpcklwd":
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}, _r = {{0}}; for (int _i=0;_i<2;_i++) {{ _r.w[2*_i]=_a.w[_i]; _r.w[2*_i+1]=_b.w[_i]; }} c->mm[{di}] = _r.q[0]; }}"
    if m == "punpckhwd":
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}, _r = {{0}}; for (int _i=0;_i<2;_i++) {{ _r.w[2*_i]=_a.w[2+_i]; _r.w[2*_i+1]=_b.w[2+_i]; }} c->mm[{di}] = _r.q[0]; }}"
    if m == "punpckldq":
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}, _r = {{0}}; _r.d[0]=_a.d[0]; _r.d[1]=_b.d[0]; c->mm[{di}] = _r.q[0]; }}"
    if m == "punpckhdq":
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}, _r = {{0}}; _r.d[0]=_a.d[1]; _r.d[1]=_b.d[1]; c->mm[{di}] = _r.q[0]; }}"
    if m == "packuswb":
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}, _r = {{0}}; for (int _i=0;_i<4;_i++) {{ int _v=_a.sw[_i]; _r.b[_i]=(uint8_t)(_v<0?0:(_v>255?255:_v)); _v=_b.sw[_i]; _r.b[4+_i]=(uint8_t)(_v<0?0:(_v>255?255:_v)); }} c->mm[{di}] = _r.q[0]; }}"
    if m == "packsswb":
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}, _r = {{0}}; for (int _i=0;_i<4;_i++) {{ int _v=_a.sw[_i]; _r.sb[_i]=(int8_t)(_v<-128?-128:(_v>127?127:_v)); _v=_b.sw[_i]; _r.sb[4+_i]=(int8_t)(_v<-128?-128:(_v>127?127:_v)); }} c->mm[{di}] = _r.q[0]; }}"
    if m == "packssdw":
        return f"{{ Xmm128 _a = {_mm_vec(ops[0])}, _b = {_mm_vec(ops[1])}, _r = {{0}}; for (int _i=0;_i<2;_i++) {{ int32_t _v=_a.sd[_i]; _r.sw[_i]=(int16_t)(_v<-32768?-32768:(_v>32767?32767:_v)); _v=_b.sd[_i]; _r.sw[2+_i]=(int16_t)(_v<-32768?-32768:(_v>32767?32767:_v)); }} c->mm[{di}] = _r.q[0]; }}"
    if m == "pshufw" and len(ops) == 3:
        imm = parse_imm(ops[2]) or 0
        return f"{{ Xmm128 _s = {_mm_vec(ops[1])}, _r = {{0}}; _r.w[0]=_s.w[{imm&3}]; _r.w[1]=_s.w[{(imm>>2)&3}]; _r.w[2]=_s.w[{(imm>>4)&3}]; _r.w[3]=_s.w[{(imm>>6)&3}]; c->mm[{di}] = _r.q[0]; }}"
    return None


def lift_avx(insn: Insn) -> Optional[str]:
    """Lift VEX-encoded AVX / AVX2 / FMA instructions (128-bit XMM with zero-extend + 256-bit YMM)."""
    m, ops, nr = insn.mnemonic, insn.ops, insn.next_addr
    if m.startswith("k"):
        return lift_avx512(insn)
    if not m.startswith("v"):
        return None
    if m == "vzeroupper":
        return "memset(c->ymm_hi, 0, sizeof(c->ymm_hi)); memset(c->zmm_hi2, 0, sizeof(c->zmm_hi2)); memset(c->zmm_hi3, 0, sizeof(c->zmm_hi3));"
    if m == "vzeroall":
        return "memset(c->xmm, 0, sizeof(c->xmm)); memset(c->ymm_hi, 0, sizeof(c->ymm_hi)); memset(c->zmm_hi2, 0, sizeof(c->zmm_hi2)); memset(c->zmm_hi3, 0, sizeof(c->zmm_hi3));"
    if any("{" in o or "zmm" in o.lower() or (o in REG_INFO and REG_INFO[o][2] == "kreg") for o in ops) or m in (
        "vmovdqu8", "vmovdqu16", "vmovdqu32", "vmovdqu64", "vmovdqa32", "vmovdqa64",
        "vpxord", "vpxorq", "vpord", "vporq", "vpandd", "vpandq", "vpandnd", "vpandnq",
        "vpmullq", "vextracti32x4", "vextractf32x4", "vextracti64x4", "vextractf64x4",
        "vinserti32x4", "vinsertf32x4", "vinserti64x4", "vinsertf64x4",
        "vpmovm2b", "vpmovm2w", "vpmovm2d", "vpmovm2q", "vpmovb2m", "vpmovw2m", "vpmovd2m", "vpmovq2m",
    ):
        return lift_avx512(insn)

    # 128/256-bit vector moves
    if m in ("vmovdqu", "vmovdqa", "vmovntdq", "vmovntdqa", "vlddqu", "vmovaps", "vmovups", "vmovapd", "vmovupd", "vmovntps", "vmovntpd"):
        dst, src = ops
        if dst in REG_INFO and REG_INFO[dst][2] == "ymm":
            di = int(dst[3:])
            lo, hi = _read_ymm_pair(src, nr)
            return f"{{ Xmm128 _lo = {lo}, _hi = {hi}; c->xmm[{di}] = _lo; c->ymm_hi[{di}] = _hi; }}"
        if src in REG_INFO and REG_INFO[src][2] == "ymm":
            si = int(src[3:])
            mm = parse_mem(dst, nr)
            return f"{{ uint64_t _a = {mm[1]}; W128(_a, c->xmm[{si}]); W128(_a + 16ULL, c->ymm_hi[{si}]); }}"
        if dst in REG_INFO and REG_INFO[dst][2] == "xmm":
            di = int(dst[3:])
            return f"c->xmm[{di}] = {read_xmm128(src, nr)}; memset(&c->ymm_hi[{di}], 0, 16);"
        mm = parse_mem(dst, nr)
        return f"W128({mm[1]}, {read_xmm128(src, nr)});"

    # Scalar float/double moves (2-op mem<->reg or 3-op reg-reg merge)
    if m == "vmovss":
        if len(ops) == 2:
            dst, src = ops
            if dst in REG_INFO and REG_INFO[dst][2] == "xmm":
                di = int(dst[3:])
                mm = parse_mem(src, nr)
                return f"memset(&c->xmm[{di}], 0, 16); memset(&c->ymm_hi[{di}], 0, 16); c->xmm[{di}].d[0] = R32({mm[1]});"
            mm = parse_mem(dst, nr)
            return f"W32({mm[1]}, c->{REG_INFO[src][0]}.d[0]);"
        di = int(ops[0][3:])
        return f"{{ Xmm128 _t = c->{REG_INFO[ops[1]][0]}; _t.d[0] = c->{REG_INFO[ops[2]][0]}.d[0]; c->xmm[{di}] = _t; memset(&c->ymm_hi[{di}], 0, 16); }}"

    if m == "vmovsd":
        if len(ops) == 2:
            dst, src = ops
            if dst in REG_INFO and REG_INFO[dst][2] == "xmm":
                di = int(dst[3:])
                mm = parse_mem(src, nr)
                return f"memset(&c->xmm[{di}], 0, 16); memset(&c->ymm_hi[{di}], 0, 16); c->xmm[{di}].q[0] = R64({mm[1]});"
            mm = parse_mem(dst, nr)
            return f"W64({mm[1]}, c->{REG_INFO[src][0]}.q[0]);"
        di = int(ops[0][3:])
        return f"{{ Xmm128 _t = c->{REG_INFO[ops[1]][0]}; _t.q[0] = c->{REG_INFO[ops[2]][0]}.q[0]; c->xmm[{di}] = _t; memset(&c->ymm_hi[{di}], 0, 16); }}"

    if m == "vmovd":
        dst, src = ops
        if dst in REG_INFO and REG_INFO[dst][2] == "xmm":
            di = int(dst[3:])
            return f"{{ uint32_t _v = (uint32_t)({read_op(src, 32, nr)}); memset(&c->xmm[{di}], 0, 16); memset(&c->ymm_hi[{di}], 0, 16); c->xmm[{di}].d[0] = _v; }}"
        return f"{write_op(dst, 32, f'c->{REG_INFO[src][0]}.d[0]', nr)};"

    if m == "vmovq":
        dst, src = ops
        if dst in REG_INFO and REG_INFO[dst][2] == "xmm":
            di = int(dst[3:])
            sv = f"c->{REG_INFO[src][0]}.q[0]" if (src in REG_INFO and REG_INFO[src][2] == "xmm") else read_op(src, 64, nr)
            return f"{{ uint64_t _v = ({sv}); memset(&c->xmm[{di}], 0, 16); memset(&c->ymm_hi[{di}], 0, 16); c->xmm[{di}].q[0] = _v; }}"
        return f"{write_op(dst, 64, f'c->{REG_INFO[src][0]}.q[0]', nr)};"

    # 3-operand scalar float/double arithmetic
    if m in ("vaddss", "vsubss", "vmulss", "vdivss"):
        di = int(ops[0][3:])
        op_c = {"vaddss": "+", "vsubss": "-", "vmulss": "*", "vdivss": "/"}[m]
        a = f"c->{REG_INFO[ops[1]][0]}.f[0]"
        b = read_xmm_float(ops[2], nr)
        return f"{{ Xmm128 _t = c->{REG_INFO[ops[1]][0]}; _t.f[0] = ({a}) {op_c} ({b}); c->xmm[{di}] = _t; memset(&c->ymm_hi[{di}], 0, 16); }}"

    if m in ("vaddsd", "vsubsd", "vmulsd", "vdivsd"):
        di = int(ops[0][3:])
        op_c = {"vaddsd": "+", "vsubsd": "-", "vmulsd": "*", "vdivsd": "/"}[m]
        a = f"c->{REG_INFO[ops[1]][0]}.df[0]"
        b = read_xmm_double(ops[2], nr)
        return f"{{ Xmm128 _t = c->{REG_INFO[ops[1]][0]}; _t.df[0] = ({a}) {op_c} ({b}); c->xmm[{di}] = _t; memset(&c->ymm_hi[{di}], 0, 16); }}"

    # 3-operand packed float/double arithmetic (128-bit and 256-bit)
    if m in ("vaddps", "vsubps", "vmulps", "vdivps", "vaddpd", "vsubpd", "vmulpd", "vdivpd"):
        di, is_ymm = _vec_idx(ops[0])
        is_pd = m.endswith("pd")
        op_c = {"add": "+", "sub": "-", "mul": "*", "div": "/"}[m[1:4]]
        fld, cnt = ("df", 2) if is_pd else ("f", 4)
        if is_ymm:
            a_lo, a_hi = _read_ymm_pair(ops[1], nr)
            b_lo, b_hi = _read_ymm_pair(ops[2], nr)
            return (
                f"{{ Xmm128 _al = {a_lo}, _ah = {a_hi}, _bl = {b_lo}, _bh = {b_hi}, _rl, _rh; "
                f"for (int _i = 0; _i < {cnt}; _i++) {{ _rl.{fld}[_i] = _al.{fld}[_i] {op_c} _bl.{fld}[_i]; "
                f"_rh.{fld}[_i] = _ah.{fld}[_i] {op_c} _bh.{fld}[_i]; }} c->xmm[{di}] = _rl; c->ymm_hi[{di}] = _rh; }}"
            )
        return (
            f"{{ Xmm128 _a = {read_xmm128(ops[1], nr)}, _b = {read_xmm128(ops[2], nr)}, _r; "
            f"for (int _i = 0; _i < {cnt}; _i++) _r.{fld}[_i] = _a.{fld}[_i] {op_c} _b.{fld}[_i]; "
            f"c->xmm[{di}] = _r; memset(&c->ymm_hi[{di}], 0, 16); }}"
        )

    # 3-operand bitwise ops (128-bit and 256-bit)
    if m in ("vpxor", "vpand", "vpor", "vpandn", "vxorps", "vxorpd", "vandps", "vandpd", "vorps", "vorpd"):
        di, is_ymm = _vec_idx(ops[0])
        if m == "vpandn":
            expr = lambda a, b: f"(~({a}) & ({b}))"
        elif "xor" in m:
            expr = lambda a, b: f"(({a}) ^ ({b}))"
        elif "and" in m:
            expr = lambda a, b: f"(({a}) & ({b}))"
        else:
            expr = lambda a, b: f"(({a}) | ({b}))"
        if is_ymm:
            a_lo, a_hi = _read_ymm_pair(ops[1], nr)
            b_lo, b_hi = _read_ymm_pair(ops[2], nr)
            return (
                f"{{ Xmm128 _al = {a_lo}, _ah = {a_hi}, _bl = {b_lo}, _bh = {b_hi}; "
                f"for (int _i = 0; _i < 2; _i++) {{ c->xmm[{di}].q[_i] = {expr('_al.q[_i]', '_bl.q[_i]')}; "
                f"c->ymm_hi[{di}].q[_i] = {expr('_ah.q[_i]', '_bh.q[_i]')}; }} }}"
            )
        return (
            f"{{ Xmm128 _a = {read_xmm128(ops[1], nr)}, _b = {read_xmm128(ops[2], nr)}; "
            f"c->xmm[{di}].q[0] = {expr('_a.q[0]', '_b.q[0]')}; c->xmm[{di}].q[1] = {expr('_a.q[1]', '_b.q[1]')}; "
            f"memset(&c->ymm_hi[{di}], 0, 16); }}"
        )

    # vpshufd (128-bit and 256-bit per-lane)
    if m == "vpshufd":
        di, is_ymm = _vec_idx(ops[0])
        imm = parse_imm(ops[2]) or 0
        if is_ymm:
            s_lo, s_hi = _read_ymm_pair(ops[1], nr)
            return (
                f"{{ Xmm128 _sl = {s_lo}, _sh = {s_hi}, _rl, _rh; "
                f"for (int _i = 0; _i < 4; _i++) {{ unsigned _k = ({imm}U >> (_i * 2)) & 3U; "
                f"_rl.d[_i] = _sl.d[_k]; _rh.d[_i] = _sh.d[_k]; }} c->xmm[{di}] = _rl; c->ymm_hi[{di}] = _rh; }}"
            )
        return (
            f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}, _r; "
            f"for (int _i = 0; _i < 4; _i++) _r.d[_i] = _s.d[({imm}U >> (_i * 2)) & 3U]; "
            f"c->xmm[{di}] = _r; memset(&c->ymm_hi[{di}], 0, 16); }}"
        )

    # vinsertf128 / vinserti128
    if m in ("vinsertf128", "vinserti128"):
        di = int(ops[0][3:])
        a_lo, a_hi = _read_ymm_pair(ops[1], nr)
        ins128 = read_xmm128(ops[2], nr)
        lane = (parse_imm(ops[3]) or 0) & 1
        if lane == 0:
            return f"{{ Xmm128 _hi = {a_hi}, _in = {ins128}; c->xmm[{di}] = _in; c->ymm_hi[{di}] = _hi; }}"
        return f"{{ Xmm128 _lo = {a_lo}, _in = {ins128}; c->xmm[{di}] = _lo; c->ymm_hi[{di}] = _in; }}"

    # vextractf128 / vextracti128
    if m in ("vextractf128", "vextracti128"):
        si = int(ops[1][3:])
        lane = (parse_imm(ops[2]) or 0) & 1
        src_expr = f"c->ymm_hi[{si}]" if lane else f"c->xmm[{si}]"
        if ops[0] in REG_INFO and REG_INFO[ops[0]][2] == "xmm":
            di = int(ops[0][3:])
            return f"{{ Xmm128 _v = {src_expr}; c->xmm[{di}] = _v; memset(&c->ymm_hi[{di}], 0, 16); }}"
        mm = parse_mem(ops[0], nr)
        return f"W128({mm[1]}, {src_expr});"

    # vbroadcastss / vbroadcastsd
    if m in ("vbroadcastss", "vbroadcastsd"):
        di, is_ymm = _vec_idx(ops[0])
        if m == "vbroadcastss":
            sv = read_xmm_float(ops[1], nr)
            if is_ymm:
                return f"{{ float _v = {sv}; for (int _i = 0; _i < 4; _i++) {{ c->xmm[{di}].f[_i] = _v; c->ymm_hi[{di}].f[_i] = _v; }} }}"
            return f"{{ float _v = {sv}; for (int _i = 0; _i < 4; _i++) c->xmm[{di}].f[_i] = _v; memset(&c->ymm_hi[{di}], 0, 16); }}"
        sv = read_xmm_double(ops[1], nr)
        return f"{{ double _v = {sv}; for (int _i = 0; _i < 2; _i++) {{ c->xmm[{di}].df[_i] = _v; c->ymm_hi[{di}].df[_i] = _v; }} }}"

    # FMA3 scalar & packed: ALL 132/213/231 x fmadd/fmsub/fnmadd/fnmsub/fmaddsub/fmsubadd x ss/sd/ps/pd
    if m.startswith(("vfmadd", "vfmsub", "vfnmadd", "vfnmsub")) and len(m) >= 11 and m[-2:] in ("ss", "sd", "ps", "pd") and m[-5:-2] in ("132", "213", "231"):
        di, is_ymm = _vec_idx(ops[0])
        base = m[:-5]
        order = m[-5:-2]
        suf = m[-2:]
        is_neg = base.startswith("vfnm")
        is_addsub = base == "vfmaddsub"
        is_subadd = base == "vfmsubadd"
        is_sub = base in ("vfmsub", "vfnmsub")
        if suf in ("ss", "sd"):
            is_d = suf == "sd"
            fn = "fma" if is_d else "fmaf"
            fld = "df" if is_d else "f"
            o1 = f"c->xmm[{di}].{fld}[0]"
            o2 = f"c->{REG_INFO[ops[1]][0]}.{fld}[0]"
            o3 = read_xmm_double(ops[2], nr) if is_d else read_xmm_float(ops[2], nr)
            a, b, acc = (o1, o3, o2) if order == "132" else ((o2, o1, o3) if order == "213" else (o2, o3, o1))
            if is_neg:
                a = f"-({a})"
            if is_sub:
                acc = f"-({acc})"
            return (
                f"{{ Xmm128 _t = c->xmm[{di}]; _t.{fld}[0] = {fn}({a}, {b}, {acc}); "
                f"c->xmm[{di}] = _t; memset(&c->ymm_hi[{di}], 0, 16); }}"
            )
        is_d = suf == "pd"
        fn = "fma" if is_d else "fmaf"
        fld, cnt = ("df", 2) if is_d else ("f", 4)
        def _fma_lane(a_e: str, b_e: str, c_e: str, idx_var: str) -> str:
            x, y, z = (a_e, c_e, b_e) if order == "132" else ((b_e, a_e, c_e) if order == "213" else (b_e, c_e, a_e))
            if is_neg:
                x = f"-({x})"
            if is_addsub:
                z = f"(({idx_var} & 1) ? ({z}) : -({z}))"
            elif is_subadd:
                z = f"(({idx_var} & 1) ? -({z}) : ({z}))"
            elif is_sub:
                z = f"-({z})"
            return f"{fn}({x}, {y}, {z})"
        if is_ymm:
            a_lo, a_hi = _read_ymm_pair(ops[0], nr)
            b_lo, b_hi = _read_ymm_pair(ops[1], nr)
            c_lo, c_hi = _read_ymm_pair(ops[2], nr)
            return (
                f"{{ Xmm128 _al = {a_lo}, _ah = {a_hi}, _bl = {b_lo}, _bh = {b_hi}, _cl = {c_lo}, _ch = {c_hi}, _rl, _rh; "
                f"for (int _i = 0; _i < {cnt}; _i++) {{ "
                f"_rl.{fld}[_i] = {_fma_lane(f'_al.{fld}[_i]', f'_bl.{fld}[_i]', f'_cl.{fld}[_i]', '_i')}; "
                f"_rh.{fld}[_i] = {_fma_lane(f'_ah.{fld}[_i]', f'_bh.{fld}[_i]', f'_ch.{fld}[_i]', '_i')}; }} "
                f"c->xmm[{di}] = _rl; c->ymm_hi[{di}] = _rh; }}"
            )
        return (
            f"{{ Xmm128 _a = c->xmm[{di}], _b = {read_xmm128(ops[1], nr)}, _c = {read_xmm128(ops[2], nr)}, _r; "
            f"for (int _i = 0; _i < {cnt}; _i++) _r.{fld}[_i] = {_fma_lane(f'_a.{fld}[_i]', f'_b.{fld}[_i]', f'_c.{fld}[_i]', '_i')}; "
            f"c->xmm[{di}] = _r; memset(&c->ymm_hi[{di}], 0, 16); }}"
        )

    # Scalar comparisons
    if m in ("vcomiss", "vucomiss"):
        a = f"c->{REG_INFO[ops[0]][0]}.f[0]"
        b = read_xmm_float(ops[1], nr)
        return f"f_ucomi_f(c, {a}, {b});"
    if m in ("vcomisd", "vucomisd"):
        a = f"c->{REG_INFO[ops[0]][0]}.df[0]"
        b = read_xmm_double(ops[1], nr)
        return f"f_ucomi_d(c, {a}, {b});"

    # vcvtdq2pd (128-bit: 2x int32 -> 2x double; 256-bit: 4x int32 -> 4x double)
    if m == "vcvtdq2pd":
        di, is_ymm = _vec_idx(ops[0])
        if is_ymm:
            return (
                f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; "
                f"c->xmm[{di}].df[0] = (double)_s.sd[0]; c->xmm[{di}].df[1] = (double)_s.sd[1]; "
                f"c->ymm_hi[{di}].df[0] = (double)_s.sd[2]; c->ymm_hi[{di}].df[1] = (double)_s.sd[3]; }}"
            )
        s_expr = f"c->{REG_INFO[ops[1]][0]}" if (ops[1] in REG_INFO and REG_INFO[ops[1]][2] == "xmm") else f"((Xmm128){{ .q = {{ R64({parse_mem(ops[1], nr)[1]}), 0 }} }})"
        return (
            f"{{ Xmm128 _s = {s_expr}; c->xmm[{di}].df[0] = (double)_s.sd[0]; c->xmm[{di}].df[1] = (double)_s.sd[1]; "
            f"memset(&c->ymm_hi[{di}], 0, 16); }}"
        )

    # vpmovmskb (128-bit -> 16-bit mask; 256-bit -> 32-bit mask)
    if m == "vpmovmskb":
        si, is_ymm = _vec_idx(ops[1])
        w = op_width(ops[0], nr) or 32
        if is_ymm:
            return (
                f"{{ uint32_t _m = 0; for (int _i = 0; _i < 16; _i++) {{ "
                f"if (c->xmm[{si}].b[_i] & 0x80) _m |= (1U << _i); "
                f"if (c->ymm_hi[{si}].b[_i] & 0x80) _m |= (1U << (_i + 16)); }} "
                f"{write_op(ops[0], w, '_m', nr)}; }}"
            )
        return (
            f"{{ uint32_t _m = 0; for (int _i = 0; _i < 16; _i++) "
            f"if (c->xmm[{si}].b[_i] & 0x80) _m |= (1U << _i); "
            f"{write_op(ops[0], w, '_m', nr)}; }}"
        )

    # F16C: vcvtph2ps / vcvtps2ph
    if m == "vcvtph2ps":
        di, is_ymm = _vec_idx(ops[0])
        if is_ymm:
            return (
                f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; "
                f"for (int _i = 0; _i < 4; _i++) {{ c->xmm[{di}].f[_i] = rt_f16_to_f32(_s.w[_i]); "
                f"c->ymm_hi[{di}].f[_i] = rt_f16_to_f32(_s.w[_i + 4]); }} }}"
            )
        s_expr = f"c->{REG_INFO[ops[1]][0]}" if (ops[1] in REG_INFO and REG_INFO[ops[1]][2] == "xmm") else f"((Xmm128){{ .q = {{ R64({parse_mem(ops[1], nr)[1]}), 0 }} }})"
        return (
            f"{{ Xmm128 _s = {s_expr}; for (int _i = 0; _i < 4; _i++) c->xmm[{di}].f[_i] = rt_f16_to_f32(_s.w[_i]); "
            f"memset(&c->ymm_hi[{di}], 0, 16); }}"
        )
    if m == "vcvtps2ph":
        si, is_ymm = _vec_idx(ops[1])
        if is_ymm:
            if ops[0] in REG_INFO and REG_INFO[ops[0]][2] == "xmm":
                di = int(ops[0][3:])
                return (
                    f"{{ Xmm128 _r; for (int _i = 0; _i < 4; _i++) {{ _r.w[_i] = rt_f32_to_f16(c->xmm[{si}].f[_i]); "
                    f"_r.w[_i + 4] = rt_f32_to_f16(c->ymm_hi[{si}].f[_i]); }} c->xmm[{di}] = _r; memset(&c->ymm_hi[{di}], 0, 16); }}"
                )
            mm = parse_mem(ops[0], nr)
            return (
                f"{{ Xmm128 _r; for (int _i = 0; _i < 4; _i++) {{ _r.w[_i] = rt_f32_to_f16(c->xmm[{si}].f[_i]); "
                f"_r.w[_i + 4] = rt_f32_to_f16(c->ymm_hi[{si}].f[_i]); }} W128({mm[1]}, _r); }}"
            )
        if ops[0] in REG_INFO and REG_INFO[ops[0]][2] == "xmm":
            di = int(ops[0][3:])
            return (
                f"{{ Xmm128 _r; memset(&_r, 0, 16); for (int _i = 0; _i < 4; _i++) _r.w[_i] = rt_f32_to_f16(c->xmm[{si}].f[_i]); "
                f"c->xmm[{di}] = _r; memset(&c->ymm_hi[{di}], 0, 16); }}"
            )
        mm = parse_mem(ops[0], nr)
        return (
            f"{{ Xmm128 _r; memset(&_r, 0, 16); for (int _i = 0; _i < 4; _i++) _r.w[_i] = rt_f32_to_f16(c->xmm[{si}].f[_i]); "
            f"W64({mm[1]}, _r.q[0]); }}"
        )

    # VEX AES-NI & PCLMULQDQ (128-bit XMM and 256-bit YMM lanes)
    if m in ("vaesenc", "vaesenclast", "vaesdec", "vaesdeclast"):
        di, is_ymm = _vec_idx(ops[0])
        fn = "f_aesenc" if m.startswith("vaesenc") else "f_aesdec"
        last = 1 if m.endswith("last") else 0
        if is_ymm:
            a_lo, a_hi = _read_ymm_pair(ops[1], nr)
            b_lo, b_hi = _read_ymm_pair(ops[2], nr)
            return f"{{ Xmm128 _al = {a_lo}, _ah = {a_hi}, _bl = {b_lo}, _bh = {b_hi}; c->xmm[{di}] = {fn}(_al, _bl, {last}); c->ymm_hi[{di}] = {fn}(_ah, _bh, {last}); }}"
        return f"c->xmm[{di}] = {fn}({read_xmm128(ops[1], nr)}, {read_xmm128(ops[2], nr)}, {last}); memset(&c->ymm_hi[{di}], 0, 16);"
    if m == "vaesimc":
        di = int(ops[0][3:])
        return f"c->xmm[{di}] = f_aesimc({read_xmm128(ops[1], nr)}); memset(&c->ymm_hi[{di}], 0, 16);"
    if m == "vaeskeygenassist":
        di = int(ops[0][3:])
        imm = parse_imm(ops[2])
        return f"c->xmm[{di}] = f_aeskeygenassist({read_xmm128(ops[1], nr)}, 0x{imm & 0xFF:x}U); memset(&c->ymm_hi[{di}], 0, 16);"
    if m == "vpclmulqdq":
        di, is_ymm = _vec_idx(ops[0])
        imm = parse_imm(ops[3])
        if is_ymm:
            a_lo, a_hi = _read_ymm_pair(ops[1], nr)
            b_lo, b_hi = _read_ymm_pair(ops[2], nr)
            return f"{{ Xmm128 _al = {a_lo}, _ah = {a_hi}, _bl = {b_lo}, _bh = {b_hi}; c->xmm[{di}] = f_pclmulqdq(_al, _bl, 0x{imm & 0xFF:x}U); c->ymm_hi[{di}] = f_pclmulqdq(_ah, _bh, 0x{imm & 0xFF:x}U); }}"
        return f"c->xmm[{di}] = f_pclmulqdq({read_xmm128(ops[1], nr)}, {read_xmm128(ops[2], nr)}, 0x{imm & 0xFF:x}U); memset(&c->ymm_hi[{di}], 0, 16);"

    # VEX MXCSR
    if m == "vstmxcsr":
        mm = parse_mem(ops[0], nr)
        return f"W32({mm[1]}, c->mxcsr);"
    if m == "vldmxcsr":
        mm = parse_mem(ops[0], nr)
        return f"c->mxcsr = R32({mm[1]});"

    # Broadcasts (vbroadcasti128/f128, vpbroadcastb/w/d/q)
    if m in ("vbroadcasti128", "vbroadcastf128"):
        di = int(ops[0][3:])
        return f"{{ Xmm128 _v = {read_xmm128(ops[1], nr)}; c->xmm[{di}] = _v; c->ymm_hi[{di}] = _v; }}"
    if m in ("vpbroadcastb", "vpbroadcastw", "vpbroadcastd", "vpbroadcastq"):
        di, is_ymm = _vec_idx(ops[0])
        fld, bw, cnt = {"vpbroadcastb": ("b", 8, 16), "vpbroadcastw": ("w", 16, 8), "vpbroadcastd": ("d", 32, 4), "vpbroadcastq": ("q", 64, 2)}[m]
        if ops[1] in REG_INFO and REG_INFO[ops[1]][2] == "xmm":
            sv = f"c->{REG_INFO[ops[1]][0]}.{fld}[0]"
        elif ops[1] in REG_INFO:
            sv = f"(uint{bw}_t)({read_op(ops[1], bw, nr)})"
        else:
            sv = f"(uint{bw}_t)R{bw}({parse_mem(ops[1], nr)[1]})"
        if is_ymm:
            return f"{{ uint{bw}_t _v = {sv}; for (int _i=0; _i<{cnt}; _i++) {{ c->xmm[{di}].{fld}[_i] = _v; c->ymm_hi[{di}].{fld}[_i] = _v; }} }}"
        return f"{{ uint{bw}_t _v = {sv}; for (int _i=0; _i<{cnt}; _i++) c->xmm[{di}].{fld}[_i] = _v; memset(&c->ymm_hi[{di}], 0, 16); }}"

    # Cross-lane permutes: vperm2i128/2f128, vpermq, vpermpd, vpermd, vpermps, vpermilps/pd
    if m in ("vperm2i128", "vperm2f128"):
        di = int(ops[0][3:])
        a_lo, a_hi = _read_ymm_pair(ops[1], nr)
        b_lo, b_hi = _read_ymm_pair(ops[2], nr)
        imm = parse_imm(ops[3]) or 0
        def _sel(nib: int) -> str:
            if nib & 8:
                return "((Xmm128){0})"
            return ["_al", "_ah", "_bl", "_bh"][nib & 3]
        return f"{{ Xmm128 _al = {a_lo}, _ah = {a_hi}, _bl = {b_lo}, _bh = {b_hi}; c->xmm[{di}] = {_sel(imm & 0xF)}; c->ymm_hi[{di}] = {_sel((imm >> 4) & 0xF)}; }}"
    if m in ("vpermq", "vpermpd"):
        di = int(ops[0][3:])
        s_lo, s_hi = _read_ymm_pair(ops[1], nr)
        imm = parse_imm(ops[2]) or 0
        return (
            f"{{ Xmm128 _sl = {s_lo}, _sh = {s_hi}; uint64_t _q[4] = {{ _sl.q[0], _sl.q[1], _sh.q[0], _sh.q[1] }}; "
            f"c->xmm[{di}].q[0] = _q[{imm & 3}]; c->xmm[{di}].q[1] = _q[{(imm >> 2) & 3}]; "
            f"c->ymm_hi[{di}].q[0] = _q[{(imm >> 4) & 3}]; c->ymm_hi[{di}].q[1] = _q[{(imm >> 6) & 3}]; }}"
        )
    if m in ("vpermd", "vpermps"):
        di = int(ops[0][3:])
        idx_lo, idx_hi = _read_ymm_pair(ops[1], nr)
        s_lo, s_hi = _read_ymm_pair(ops[2], nr)
        return (
            f"{{ Xmm128 _il = {idx_lo}, _ih = {idx_hi}, _sl = {s_lo}, _sh = {s_hi}, _rl, _rh; "
            f"uint32_t _d[8] = {{ _sl.d[0], _sl.d[1], _sl.d[2], _sl.d[3], _sh.d[0], _sh.d[1], _sh.d[2], _sh.d[3] }}; "
            f"for (int _i=0; _i<4; _i++) {{ _rl.d[_i] = _d[_il.d[_i] & 7U]; _rh.d[_i] = _d[_ih.d[_i] & 7U]; }} "
            f"c->xmm[{di}] = _rl; c->ymm_hi[{di}] = _rh; }}"
        )
    if m in ("vpermilps", "vpermilpd"):
        di, is_ymm = _vec_idx(ops[0])
        is_pd = m.endswith("pd")
        imm_val = parse_imm(ops[2])
        if imm_val is not None:
            if is_pd:
                if is_ymm:
                    s_lo, s_hi = _read_ymm_pair(ops[1], nr)
                    return (
                        f"{{ Xmm128 _sl = {s_lo}, _sh = {s_hi}; "
                        f"c->xmm[{di}].q[0] = _sl.q[{imm_val & 1}]; c->xmm[{di}].q[1] = _sl.q[{(imm_val >> 1) & 1}]; "
                        f"c->ymm_hi[{di}].q[0] = _sh.q[{(imm_val >> 2) & 1}]; c->ymm_hi[{di}].q[1] = _sh.q[{(imm_val >> 3) & 1}]; }}"
                    )
                return (
                    f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; "
                    f"c->xmm[{di}].q[0] = _s.q[{imm_val & 1}]; c->xmm[{di}].q[1] = _s.q[{(imm_val >> 1) & 1}]; memset(&c->ymm_hi[{di}], 0, 16); }}"
                )
            if is_ymm:
                s_lo, s_hi = _read_ymm_pair(ops[1], nr)
                return (
                    f"{{ Xmm128 _sl = {s_lo}, _sh = {s_hi}, _rl, _rh; "
                    f"for (int _i=0; _i<4; _i++) {{ unsigned _k = ({imm_val}U >> (2*_i)) & 3U; _rl.d[_i] = _sl.d[_k]; _rh.d[_i] = _sh.d[_k]; }} "
                    f"c->xmm[{di}] = _rl; c->ymm_hi[{di}] = _rh; }}"
                )
            return (
                f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}, _r; "
                f"for (int _i=0; _i<4; _i++) _r.d[_i] = _s.d[({imm_val}U >> (2*_i)) & 3U]; "
                f"c->xmm[{di}] = _r; memset(&c->ymm_hi[{di}], 0, 16); }}"
            )
        # Variable control form
        if is_pd:
            if is_ymm:
                a_lo, a_hi = _read_ymm_pair(ops[1], nr)
                b_lo, b_hi = _read_ymm_pair(ops[2], nr)
                return (
                    f"{{ Xmm128 _al = {a_lo}, _ah = {a_hi}, _bl = {b_lo}, _bh = {b_hi}, _rl, _rh; "
                    f"for (int _i=0; _i<2; _i++) {{ _rl.q[_i] = _al.q[(_bl.q[_i] >> 1) & 1U]; _rh.q[_i] = _ah.q[(_bh.q[_i] >> 1) & 1U]; }} "
                    f"c->xmm[{di}] = _rl; c->ymm_hi[{di}] = _rh; }}"
                )
            return (
                f"{{ Xmm128 _a = {read_xmm128(ops[1], nr)}, _b = {read_xmm128(ops[2], nr)}, _r; "
                f"for (int _i=0; _i<2; _i++) _r.q[_i] = _a.q[(_b.q[_i] >> 1) & 1U]; "
                f"c->xmm[{di}] = _r; memset(&c->ymm_hi[{di}], 0, 16); }}"
            )
        if is_ymm:
            a_lo, a_hi = _read_ymm_pair(ops[1], nr)
            b_lo, b_hi = _read_ymm_pair(ops[2], nr)
            return (
                f"{{ Xmm128 _al = {a_lo}, _ah = {a_hi}, _bl = {b_lo}, _bh = {b_hi}, _rl, _rh; "
                f"for (int _i=0; _i<4; _i++) {{ _rl.d[_i] = _al.d[_bl.d[_i] & 3U]; _rh.d[_i] = _ah.d[_bh.d[_i] & 3U]; }} "
                f"c->xmm[{di}] = _rl; c->ymm_hi[{di}] = _rh; }}"
            )
        return (
            f"{{ Xmm128 _a = {read_xmm128(ops[1], nr)}, _b = {read_xmm128(ops[2], nr)}, _r; "
            f"for (int _i=0; _i<4; _i++) _r.d[_i] = _a.d[_b.d[_i] & 3U]; "
            f"c->xmm[{di}] = _r; memset(&c->ymm_hi[{di}], 0, 16); }}"
        )

    # AVX2 variable shifts (vpsllvd/vq, vpsrlvd/vq, vpsravd)
    if m in ("vpsllvd", "vpsllvq", "vpsrlvd", "vpsrlvq", "vpsravd"):
        di, is_ymm = _vec_idx(ops[0])
        is_q = m.endswith("q")
        cnt, bw = (2, 64) if is_q else (4, 32)
        fld = "q" if is_q else "d"
        if m == "vpsravd":
            lane_op = lambda a, b: f"((uint32_t)(((uint32_t){b} >= 32U) ? ((int32_t){a} >> 31) : ((int32_t){a} >> (uint32_t){b})))"
        elif "sll" in m:
            lane_op = lambda a, b: f"((({b}) >= {bw}U) ? 0 : (({a}) << ({b})))"
        else:
            lane_op = lambda a, b: f"((({b}) >= {bw}U) ? 0 : (({a}) >> ({b})))"
        if is_ymm:
            a_lo, a_hi = _read_ymm_pair(ops[1], nr)
            b_lo, b_hi = _read_ymm_pair(ops[2], nr)
            return (
                f"{{ Xmm128 _al = {a_lo}, _ah = {a_hi}, _bl = {b_lo}, _bh = {b_hi}, _rl, _rh; "
                f"for (int _i=0; _i<{cnt}; _i++) {{ _rl.{fld}[_i] = {lane_op(f'_al.{fld}[_i]', f'_bl.{fld}[_i]')}; "
                f"_rh.{fld}[_i] = {lane_op(f'_ah.{fld}[_i]', f'_bh.{fld}[_i]')}; }} c->xmm[{di}] = _rl; c->ymm_hi[{di}] = _rh; }}"
            )
        return (
            f"{{ Xmm128 _a = {read_xmm128(ops[1], nr)}, _b = {read_xmm128(ops[2], nr)}, _r; "
            f"for (int _i=0; _i<{cnt}; _i++) _r.{fld}[_i] = {lane_op(f'_a.{fld}[_i]', f'_b.{fld}[_i]')}; "
            f"c->xmm[{di}] = _r; memset(&c->ymm_hi[{di}], 0, 16); }}"
        )

    # AVX / AVX2 masked load/store (vpmaskmovd/q, vmaskmovps/pd)
    if m in ("vpmaskmovd", "vpmaskmovq", "vmaskmovps", "vmaskmovpd"):
        is_q = m in ("vpmaskmovq", "vmaskmovpd")
        fld, bw, cnt, sbit = ("q", 64, 2, 63) if is_q else ("d", 32, 4, 31)
        if ops[0] in REG_INFO and REG_INFO[ops[0]][2] in ("xmm", "ymm"):
            di, is_ymm = _vec_idx(ops[0])
            mm = parse_mem(ops[2], nr)
            if is_ymm:
                m_lo, m_hi = _read_ymm_pair(ops[1], nr)
                return (
                    f"{{ uint64_t _a = {mm[1]}; Xmm128 _ml = {m_lo}, _mh = {m_hi}, _rl = {{0}}, _rh = {{0}}; "
                    f"for (int _i=0; _i<{cnt}; _i++) {{ "
                    f"if ((_ml.{fld}[_i] >> {sbit}) & 1) _rl.{fld}[_i] = R{bw}(_a + (uint64_t)_i * {bw // 8}); "
                    f"if ((_mh.{fld}[_i] >> {sbit}) & 1) _rh.{fld}[_i] = R{bw}(_a + 16ULL + (uint64_t)_i * {bw // 8}); }} "
                    f"c->xmm[{di}] = _rl; c->ymm_hi[{di}] = _rh; }}"
                )
            return (
                f"{{ uint64_t _a = {mm[1]}; Xmm128 _ml = {read_xmm128(ops[1], nr)}, _rl = {{0}}; "
                f"for (int _i=0; _i<{cnt}; _i++) if ((_ml.{fld}[_i] >> {sbit}) & 1) _rl.{fld}[_i] = R{bw}(_a + (uint64_t)_i * {bw // 8}); "
                f"c->xmm[{di}] = _rl; memset(&c->ymm_hi[{di}], 0, 16); }}"
            )
        # Masked store: mem, mask, src
        mm = parse_mem(ops[0], nr)
        si, is_ymm = _vec_idx(ops[2])
        if is_ymm:
            m_lo, m_hi = _read_ymm_pair(ops[1], nr)
            return (
                f"{{ uint64_t _a = {mm[1]}; Xmm128 _ml = {m_lo}, _mh = {m_hi}; "
                f"for (int _i=0; _i<{cnt}; _i++) {{ "
                f"if ((_ml.{fld}[_i] >> {sbit}) & 1) W{bw}(_a + (uint64_t)_i * {bw // 8}, c->xmm[{si}].{fld}[_i]); "
                f"if ((_mh.{fld}[_i] >> {sbit}) & 1) W{bw}(_a + 16ULL + (uint64_t)_i * {bw // 8}, c->ymm_hi[{si}].{fld}[_i]); }} }}"
            )
        return (
            f"{{ uint64_t _a = {mm[1]}; Xmm128 _ml = {read_xmm128(ops[1], nr)}; "
            f"for (int _i=0; _i<{cnt}; _i++) if ((_ml.{fld}[_i] >> {sbit}) & 1) W{bw}(_a + (uint64_t)_i * {bw // 8}, c->xmm[{si}].{fld}[_i]); }}"
        )

    # AVX2 gathers (vgatherdps/dpd/qps/qpd, vpgatherdd/dq/qd/qq)
    if m in ("vgatherdps", "vgatherdpd", "vgatherqps", "vgatherqpd", "vpgatherdd", "vpgatherdq", "vpgatherqd", "vpgatherqq"):
        di, is_ymm = _vec_idx(ops[0])
        mi, _ = _vec_idx(ops[2])
        # Parse VSIB memory operand: [base + xmm/ymm*scale + disp]
        vsib = ops[1]
        inner = vsib[vsib.find("[") + 1:vsib.rfind("]")].strip()
        idx_reg = None
        scale = 1
        base_parts = []
        for tok in re.split(r'\s*([+-])\s*', inner):
            tok = tok.strip()
            if not tok or tok in ("+", "-"):
                base_parts.append(tok)
                continue
            tm = re.match(r'^([xy]mm\d+)(?:\*(\d+))?$', tok)
            tm2 = re.match(r'^(\d+)\*([xy]mm\d+)$', tok) if not tm else None
            if tm:
                idx_reg = tm.group(1)
                scale = int(tm.group(2)) if tm.group(2) else 1
                if base_parts and base_parts[-1] in ("+", "-"):
                    base_parts.pop()
            elif tm2:
                scale = int(tm2.group(1))
                idx_reg = tm2.group(2)
                if base_parts and base_parts[-1] in ("+", "-"):
                    base_parts.pop()
            else:
                base_parts.append(tok)
        base_expr_s = " ".join(p for p in base_parts if p).strip()
        if base_expr_s.startswith("+"):
            base_expr_s = base_expr_s[1:].strip()
        if not idx_reg:
            return None
        bm = parse_mem(f"[{base_expr_s}]", nr) if base_expr_s else (None, "0ULL")
        if bm is None:
            return None
        base_addr = bm[1]
        ii = int(idx_reg[3:])
        if ii >= 32 or di >= 32 or mi >= 32:
            return None
        idx_is_q = m in ("vgatherqps", "vgatherqpd", "vpgatherqd", "vpgatherqq")
        val_is_q = m in ("vgatherdpd", "vgatherqpd", "vpgatherdq", "vpgatherqq")
        idx_is_ymm = idx_reg.startswith("y")
        nlanes = (4 if val_is_q else 8) if (is_ymm or (idx_is_ymm and not val_is_q and not idx_is_q)) else (2 if val_is_q else 4)
        if m in ("vgatherqps", "vpgatherqd"):
            nlanes = 4 if idx_is_ymm else 2
        vw, vfld, msbit = (64, "q", 63) if val_is_q else (32, "d", 31)
        lines = [f"{{ uint64_t _base = {base_addr};"]
        for lane in range(nlanes):
            if idx_is_q:
                idx_e = f"(int64_t)(c->{'ymm_hi' if lane >= 2 else 'xmm'}[{ii}].sq[{lane & 1}])"
            else:
                idx_e = f"(int64_t)(c->{'ymm_hi' if lane >= 4 else 'xmm'}[{ii}].sd[{lane & 3}])"
            dst_arr = "ymm_hi" if (lane >= (2 if val_is_q else 4)) else "xmm"
            dl = lane & (1 if val_is_q else 3)
            lines.append(
                f"if ((c->{dst_arr}[{mi}].{vfld}[{dl}] >> {msbit}) & 1) "
                f"c->{dst_arr}[{di}].{vfld}[{dl}] = R{vw}(_base + (uint64_t)({idx_e}) * {scale}ULL);"
            )
        if not is_ymm:
            lines.append(f"memset(&c->ymm_hi[{di}], 0, 16);")
            lines.append(f"memset(&c->xmm[{mi}], 0, 16); memset(&c->ymm_hi[{mi}], 0, 16);")
        else:
            lines.append(f"memset(&c->xmm[{mi}], 0, 16); memset(&c->ymm_hi[{mi}], 0, 16);")
        if m in ("vgatherqps", "vpgatherqd") and not idx_is_ymm:
            lines.append(f"c->xmm[{di}].q[1] = 0;")
        lines.append("}")
        return " ".join(lines)

    # vmovmskps / vmovmskpd / vptest / vtestps / vtestpd / vpblendd
    if m in ("vmovmskps", "vmovmskpd"):
        si, is_ymm = _vec_idx(ops[1])
        w = op_width(ops[0], nr) or 32
        is_pd = m.endswith("pd")
        fld, cnt, sbit = ("q", 2, 63) if is_pd else ("d", 4, 31)
        if is_ymm:
            return (
                f"{{ uint32_t _m = 0; for (int _i=0; _i<{cnt}; _i++) {{ "
                f"if ((c->xmm[{si}].{fld}[_i] >> {sbit}) & 1) _m |= (1U << _i); "
                f"if ((c->ymm_hi[{si}].{fld}[_i] >> {sbit}) & 1) _m |= (1U << (_i + {cnt})); }} "
                f"{write_op(ops[0], w, '_m', nr)}; }}"
            )
        return (
            f"{{ uint32_t _m = 0; for (int _i=0; _i<{cnt}; _i++) if ((c->xmm[{si}].{fld}[_i] >> {sbit}) & 1) _m |= (1U << _i); "
            f"{write_op(ops[0], w, '_m', nr)}; }}"
        )
    if m in ("vptest", "vtestps", "vtestpd"):
        si, is_ymm = _vec_idx(ops[0])
        if m == "vptest":
            if is_ymm:
                b_lo, b_hi = _read_ymm_pair(ops[1], nr)
                return (
                    f"{{ Xmm128 _bl = {b_lo}, _bh = {b_hi}; "
                    f"c->zf = (((c->xmm[{si}].q[0] & _bl.q[0]) | (c->xmm[{si}].q[1] & _bl.q[1]) | (c->ymm_hi[{si}].q[0] & _bh.q[0]) | (c->ymm_hi[{si}].q[1] & _bh.q[1])) == 0); "
                    f"c->cf = (((~c->xmm[{si}].q[0] & _bl.q[0]) | (~c->xmm[{si}].q[1] & _bl.q[1]) | (~c->ymm_hi[{si}].q[0] & _bh.q[0]) | (~c->ymm_hi[{si}].q[1] & _bh.q[1])) == 0); "
                    f"c->of = c->sf = c->af = c->pf = 0; }}"
                )
            return (
                f"{{ Xmm128 _b = {read_xmm128(ops[1], nr)}; "
                f"c->zf = (((c->xmm[{si}].q[0] & _b.q[0]) | (c->xmm[{si}].q[1] & _b.q[1])) == 0); "
                f"c->cf = (((~c->xmm[{si}].q[0] & _b.q[0]) | (~c->xmm[{si}].q[1] & _b.q[1])) == 0); "
                f"c->of = c->sf = c->af = c->pf = 0; }}"
            )
        fld, cnt, sbit = ("q", 2, 63) if m == "vtestpd" else ("d", 4, 31)
        if is_ymm:
            b_lo, b_hi = _read_ymm_pair(ops[1], nr)
            return (
                f"{{ Xmm128 _bl = {b_lo}, _bh = {b_hi}; uint64_t _z = 0, _c = 0; "
                f"for (int _i=0; _i<{cnt}; _i++) {{ uint64_t _al = (c->xmm[{si}].{fld}[_i] >> {sbit}) & 1, _b0 = (_bl.{fld}[_i] >> {sbit}) & 1; _z |= (_al & _b0); _c |= ((~_al & 1) & _b0); "
                f"uint64_t _ah = (c->ymm_hi[{si}].{fld}[_i] >> {sbit}) & 1, _b1 = (_bh.{fld}[_i] >> {sbit}) & 1; _z |= (_ah & _b1); _c |= ((~_ah & 1) & _b1); }} "
                f"c->zf = (_z == 0); c->cf = (_c == 0); c->of = c->sf = c->af = c->pf = 0; }}"
            )
        return (
            f"{{ Xmm128 _b = {read_xmm128(ops[1], nr)}; uint64_t _z = 0, _c = 0; "
            f"for (int _i=0; _i<{cnt}; _i++) {{ uint64_t _a0 = (c->xmm[{si}].{fld}[_i] >> {sbit}) & 1, _b0 = (_b.{fld}[_i] >> {sbit}) & 1; _z |= (_a0 & _b0); _c |= ((~_a0 & 1) & _b0); }} "
            f"c->zf = (_z == 0); c->cf = (_c == 0); c->of = c->sf = c->af = c->pf = 0; }}"
        )
    if m == "vpblendd":
        di, is_ymm = _vec_idx(ops[0])
        imm = parse_imm(ops[3]) or 0
        if is_ymm:
            a_lo, a_hi = _read_ymm_pair(ops[1], nr)
            b_lo, b_hi = _read_ymm_pair(ops[2], nr)
            return (
                f"{{ Xmm128 _al = {a_lo}, _ah = {a_hi}, _bl = {b_lo}, _bh = {b_hi}, _rl, _rh; "
                f"for (int _i=0; _i<4; _i++) {{ _rl.d[_i] = (({imm} >> _i) & 1) ? _bl.d[_i] : _al.d[_i]; "
                f"_rh.d[_i] = (({imm} >> (_i + 4)) & 1) ? _bh.d[_i] : _ah.d[_i]; }} c->xmm[{di}] = _rl; c->ymm_hi[{di}] = _rh; }}"
            )
        return (
            f"{{ Xmm128 _a = {read_xmm128(ops[1], nr)}, _b = {read_xmm128(ops[2], nr)}, _r; "
            f"for (int _i=0; _i<4; _i++) _r.d[_i] = (({imm} >> _i) & 1) ? _b.d[_i] : _a.d[_i]; "
            f"c->xmm[{di}] = _r; memset(&c->ymm_hi[{di}], 0, 16); }}"
        )

    # Cross-width AVX/AVX2 converts (256-bit ymm <-> 128-bit xmm)
    if m == "vcvtps2pd" and ops[0] in REG_INFO and REG_INFO[ops[0]][2] == "ymm":
        di = int(ops[0][3:])
        return (
            f"{{ Xmm128 _s = {read_xmm128(ops[1], nr)}; "
            f"c->xmm[{di}].df[0] = (double)_s.f[0]; c->xmm[{di}].df[1] = (double)_s.f[1]; "
            f"c->ymm_hi[{di}].df[0] = (double)_s.f[2]; c->ymm_hi[{di}].df[1] = (double)_s.f[3]; }}"
        )
    if m == "vcvtpd2ps" and ((ops[1] in REG_INFO and REG_INFO[ops[1]][2] == "ymm") or "ymmword" in ops[1]):
        di = int(ops[0][3:])
        s_lo, s_hi = _read_ymm_pair(ops[1], nr)
        return (
            f"{{ Xmm128 _sl = {s_lo}, _sh = {s_hi}; "
            f"c->xmm[{di}].f[0] = (float)_sl.df[0]; c->xmm[{di}].f[1] = (float)_sl.df[1]; "
            f"c->xmm[{di}].f[2] = (float)_sh.df[0]; c->xmm[{di}].f[3] = (float)_sh.df[1]; memset(&c->ymm_hi[{di}], 0, 16); }}"
        )
    if m in ("vcvtpd2dq", "vcvttpd2dq") and ((ops[1] in REG_INFO and REG_INFO[ops[1]][2] == "ymm") or "ymmword" in ops[1]):
        di = int(ops[0][3:])
        s_lo, s_hi = _read_ymm_pair(ops[1], nr)
        cv = "(int32_t)" if m == "vcvttpd2dq" else "(int32_t)llrint"
        return (
            f"{{ Xmm128 _sl = {s_lo}, _sh = {s_hi}; "
            f"c->xmm[{di}].sd[0] = {cv}(_sl.df[0]); c->xmm[{di}].sd[1] = {cv}(_sl.df[1]); "
            f"c->xmm[{di}].sd[2] = {cv}(_sh.df[0]); c->xmm[{di}].sd[3] = {cv}(_sh.df[1]); memset(&c->ymm_hi[{di}], 0, 16); }}"
        )
    pmov_256 = {
        "vpmovsxbw": ("sb", "sw", 16, "int16_t", 16), "vpmovsxbd": ("sb", "sd", 8, "int32_t", 8),
        "vpmovsxbq": ("sb", "sq", 4, "int64_t", 4),  "vpmovsxwd": ("sw", "sd", 8, "int32_t", 16),
        "vpmovsxwq": ("sw", "sq", 4, "int64_t", 8),  "vpmovsxdq": ("sd", "sq", 4, "int64_t", 16),
        "vpmovzxbw": ("b",  "w",  16, "uint16_t", 16), "vpmovzxbd": ("b", "d", 8, "uint32_t", 8),
        "vpmovzxbq": ("b",  "q",  4, "uint64_t", 4),   "vpmovzxwd": ("w", "d", 8, "uint32_t", 16),
        "vpmovzxwq": ("w",  "q",  4, "uint64_t", 8),   "vpmovzxdq": ("d", "q", 4, "uint64_t", 16),
    }
    if m in pmov_256 and ops[0] in REG_INFO and REG_INFO[ops[0]][2] == "ymm":
        di = int(ops[0][3:])
        sf, df, cnt, ct, nb = pmov_256[m]
        half = cnt // 2
        mm = parse_mem(ops[1], nr)
        load_s = f"Xmm128 _s = {{0}}; memcpy(&_s, (const void *)RT_PTR({mm[1]}), {nb});" if mm is not None else f"Xmm128 _s = {read_xmm128(ops[1], nr)};"
        return (
            f"{{ {load_s} Xmm128 _rl = {{0}}, _rh = {{0}}; "
            f"for (int _i=0; _i<{half}; _i++) {{ _rl.{df}[_i] = ({ct})_s.{sf}[_i]; _rh.{df}[_i] = ({ct})_s.{sf}[_i + {half}]; }} "
            f"c->xmm[{di}] = _rl; c->ymm_hi[{di}] = _rh; }}"
        )

    # Generic VEX-to-SSE lane adapter for all remaining 128-bit & 256-bit lane-independent v<sse_op> instructions!
    base_m = m[1:]
    _VEX_UNARY_WITH_IMM = {
        "roundps", "roundpd", "pshufd", "pshufhw", "pshuflw",
        "pcmpistri", "pcmpistrm", "pcmpestri", "pcmpestrm", "aeskeygenassist",
    }
    _VEX_NO_DST_WRITE = {"comiss", "ucomiss", "comisd", "ucomisd", "pcmpistri", "pcmpestri"}
    has_ymm_op = any(op in REG_INFO and REG_INFO[op][2] == "ymm" for op in ops)
    if not has_ymm_op and ops:
        # 128-bit VEX: 2-op (vop dst, src[, imm]) or 3-op (vop dst, src1, src2[, imm/src3])
        dst_is_xmm = ops[0] in REG_INFO and REG_INFO[ops[0]][2] == "xmm"
        if (
            base_m not in _VEX_UNARY_WITH_IMM
            and dst_is_xmm
            and len(ops) >= 3
            and ops[1] in REG_INFO
            and REG_INFO[ops[1]][2] == "xmm"
        ):
            di = int(ops[0][3:])
            # 3-op/4-op VEX -> delegate safely to 2-op SSE on a temp copy, preserving aliasing
            s1 = f"c->xmm[{int(ops[1][3:])}]"
            src2_op = ops[2]
            extra_ops = list(ops[3:])
            sub_insn = Insn(insn.addr, insn.size, insn.text, "", base_m, [ops[0], src2_op] + extra_ops)
            sse_stmt = lift_sse(sub_insn)
            if sse_stmt is not None:
                if src2_op == ops[0] or any(e == ops[0] for e in extra_ops):
                    tmp_reg = f"xmm{(di + 1) & 15}"
                    while tmp_reg in (ops[1], src2_op) or tmp_reg in extra_ops:
                        tmp_reg = f"xmm{(int(tmp_reg[3:]) + 1) & 15}"
                    ti = int(tmp_reg[3:])
                    sub2 = Insn(insn.addr, insn.size, insn.text, "", base_m, [tmp_reg, src2_op] + extra_ops)
                    sse2 = lift_sse(sub2)
                    if sse2 is not None:
                        return (
                            f"{{ Xmm128 _sv = c->xmm[{ti}]; c->xmm[{ti}] = {s1}; {sse2} "
                            f"c->xmm[{di}] = c->xmm[{ti}]; c->xmm[{ti}] = _sv; memset(&c->ymm_hi[{di}], 0, 16); }}"
                        )
                return f"{{ c->xmm[{di}] = {s1}; {sse_stmt} memset(&c->ymm_hi[{di}], 0, 16); }}"
        else:
            sub_insn = Insn(insn.addr, insn.size, insn.text, "", base_m, list(ops))
            sse_stmt = lift_sse(sub_insn)
            if sse_stmt is not None:
                if base_m in ("pcmpistrm", "pcmpestrm"):
                    return f"{{ {sse_stmt} memset(&c->ymm_hi[0], 0, 16); }}"
                if dst_is_xmm and base_m not in _VEX_NO_DST_WRITE:
                    di = int(ops[0][3:])
                    return f"{{ {sse_stmt} memset(&c->ymm_hi[{di}], 0, 16); }}"
                return sse_stmt

    # 256-bit per-128-bit-lane VEX adapter (for vpadd*, vpsub*, vpmul*, vpmin*, vpmax*, vpcmpeq*, vpcmpgt*,
    # vpshufb, vpalignr, vshufps/pd, vunpck*, vpunpck*, vpack*, vblend*, vpblendw/vb, vdpps, vhadd*, vhsub*,
    # vaddsub*, vphadd*, vphsub*, vpmadd*, vpsadbw, vmpsadbw, vpabs*, vpsign*, vpavg*, vpsll*/srl*/sra*,
    # vsqrt*, vmin*, vmax*, vrcpps, vrsqrtps, vround*, vcmp*, vmovshdup/sldup/ddup, vpshufhw/lw, vcvtdq2ps/ps2dq/ttps2dq)
    if has_ymm_op and ops[0] in REG_INFO and REG_INFO[ops[0]][2] == "ymm":
        di = int(ops[0][3:])
        # Build safe 2-lane execution by temporarily running lift_sse on lo lane, then hi lane
        if (
            base_m not in _VEX_UNARY_WITH_IMM
            and len(ops) >= 3
            and ops[1] in REG_INFO
            and REG_INFO[ops[1]][2] == "ymm"
        ):
            s1i = int(ops[1][3:])
            # Determine which operand is the second 256-bit source (if any) vs scalar shift/imm
            s2_is_ymm = ops[2] in REG_INFO and REG_INFO[ops[2]][2] == "ymm"
            s2_is_mem256 = (parse_mem(ops[2], nr) is not None) and ("xmmword" not in ops[2]) and (base_m not in ("psllw","pslld","psllq","psrlw","psrld","psrlq","psraw","psrad"))
            s3_is_ymm = len(ops) >= 4 and ops[3] in REG_INFO and REG_INFO[ops[3]][2] == "ymm"
            # Pick scratch regs distinct from any xmm operands used
            used = {di, s1i}
            if s2_is_ymm or (ops[2] in REG_INFO and REG_INFO[ops[2]][2] == "xmm"):
                used.add(int(ops[2][3:]))
            if s3_is_ymm:
                used.add(int(ops[3][3:]))
            sc = [i for i in range(16) if i not in used]
            if len(sc) >= 3:
                rd, rb, rc = sc[0], sc[1], sc[2]
                sub_ops = [f"xmm{rd}"]
                sub_ops.append(f"xmm{rb}" if (s2_is_ymm or s2_is_mem256) else ops[2])
                if len(ops) >= 4:
                    sub_ops.append(f"xmm{rc}" if s3_is_ymm else ops[3])
                sub_insn = Insn(insn.addr, insn.size, insn.text, "", base_m, sub_ops)
                sse_body = lift_sse(sub_insn)
                if sse_body is not None:
                    b_lo_e, b_hi_e = _read_ymm_pair(ops[2], nr) if (s2_is_ymm or s2_is_mem256) else ("((Xmm128){0})", "((Xmm128){0})")
                    c_lo_e, c_hi_e = _read_ymm_pair(ops[3], nr) if s3_is_ymm else ("((Xmm128){0})", "((Xmm128){0})")
                    return (
                        f"{{ Xmm128 _sv0 = c->xmm[{rd}], _sv1 = c->xmm[{rb}], _sv2 = c->xmm[{rc}]; "
                        f"Xmm128 _al = c->xmm[{s1i}], _ah = c->ymm_hi[{s1i}]; "
                        f"Xmm128 _bl = {b_lo_e}, _bh = {b_hi_e}; "
                        f"Xmm128 _cl = {c_lo_e}, _ch = {c_hi_e}; "
                        f"c->xmm[{rd}] = _al; c->xmm[{rb}] = _bl; c->xmm[{rc}] = _cl; {sse_body} Xmm128 _rl = c->xmm[{rd}]; "
                        f"c->xmm[{rd}] = _ah; c->xmm[{rb}] = _bh; c->xmm[{rc}] = _ch; {sse_body} Xmm128 _rh = c->xmm[{rd}]; "
                        f"c->xmm[{rd}] = _sv0; c->xmm[{rb}] = _sv1; c->xmm[{rc}] = _sv2; "
                        f"c->xmm[{di}] = _rl; c->ymm_hi[{di}] = _rh; }}"
                    )
        elif len(ops) >= 2:
            # 2-op (or 2-op + imm) 256-bit VEX: vsqrtps, vrcpps, vrsqrtps, vpabs*, vpshufd/hw/lw, vround*, vmovshdup/sldup/ddup, vcvtdq2ps/ps2dq/ttps2dq
            s1_is_ymm = ops[1] in REG_INFO and REG_INFO[ops[1]][2] == "ymm"
            s1_is_mem256 = parse_mem(ops[1], nr) is not None
            if s1_is_ymm or s1_is_mem256:
                sc = [i for i in range(16) if i != di]
                rd, rb = sc[0], sc[1]
                sub_ops = [f"xmm{rd}", f"xmm{rb}"] + list(ops[2:])
                sub_insn = Insn(insn.addr, insn.size, insn.text, "", base_m, sub_ops)
                sse_body = lift_sse(sub_insn)
                if sse_body is not None:
                    s_lo_e, s_hi_e = _read_ymm_pair(ops[1], nr)
                    return (
                        f"{{ Xmm128 _sv0 = c->xmm[{rd}], _sv1 = c->xmm[{rb}]; "
                        f"Xmm128 _sl = {s_lo_e}, _sh = {s_hi_e}; "
                        f"c->xmm[{rb}] = _sl; {sse_body} Xmm128 _rl = c->xmm[{rd}]; "
                        f"c->xmm[{rb}] = _sh; {sse_body} Xmm128 _rh = c->xmm[{rd}]; "
                        f"c->xmm[{rd}] = _sv0; c->xmm[{rb}] = _sv1; "
                        f"c->xmm[{di}] = _rl; c->ymm_hi[{di}] = _rh; }}"
                    )

    return None


def _parse_fpu_st(op: str) -> Optional[int]:
    op = op.strip().lower()
    if op == "st":
        return 0
    if op.startswith("st(") and op.endswith(")") and op[3:-1].isdigit():
        return int(op[3:-1])
    return None


def _read_fpu_mem(op: str, nr: int) -> Optional[str]:
    mm = parse_mem(op, nr)
    if mm is None:
        return None
    w, addr = mm
    if w == 80 or "tbyte" in op:
        return f"fpu_read80({addr})"
    if w == 64 or "qword" in op:
        return f"({{ uint64_t _u = R64({addr}); double _d; memcpy(&_d, &_u, 8); _d; }})"
    return f"({{ uint32_t _u = R32({addr}); float _f; memcpy(&_f, &_u, 4); (double)_f; }})"


def lift_x87(insn: Insn) -> Optional[str]:
    m, ops, nr = insn.mnemonic, insn.ops, insn.next_addr

    if m == "fldz":
        return "fpu_push(c, 0.0);"
    if m == "fld1":
        return "fpu_push(c, 1.0);"
    if m == "fldpi":
        return "fpu_push(c, 3.14159265358979323846);"
    if m == "fldl2e":
        return "fpu_push(c, 1.44269504088896340736);"
    if m == "fldl2t":
        return "fpu_push(c, 3.32192809488736234787);"
    if m == "fldlg2":
        return "fpu_push(c, 0.30102999566398119521);"
    if m == "fldln2":
        return "fpu_push(c, 0.69314718055994530942);"

    if m == "fild":
        mm = parse_mem(ops[0], nr)
        if mm is not None:
            w, addr = mm
            w = w or 32
            return f"fpu_push(c, (double)(int{w}_t)R{w}({addr}));"
        return None

    if m in ("fist", "fistp", "fisttp"):
        mm = parse_mem(ops[0], nr)
        if mm is not None:
            w, addr = mm
            w = w or 32
            pop_s = " fpu_pop(c);" if m != "fist" else ""
            conv = "(int64_t)trunc(*fpu_st(c, 0))" if m == "fisttp" else "(int64_t)llrint(*fpu_st(c, 0))"
            return f"{{ int{w}_t _iv = (int{w}_t)({conv}); W{w}({addr}, (uint{w}_t)_iv);{pop_s} }}"
        return None

    if m == "fld":
        st = _parse_fpu_st(ops[0])
        if st is not None:
            return f"fpu_push(c, *fpu_st(c, {st}));"
        me = _read_fpu_mem(ops[0], nr)
        if me is not None:
            return f"fpu_push(c, {me});"
        return None

    if m in ("fst", "fstp"):
        pop_s = " fpu_pop(c);" if m == "fstp" else ""
        st = _parse_fpu_st(ops[0])
        if st is not None:
            if st == 0 and m == "fstp":
                return "fpu_pop(c);"
            return f"*fpu_st(c, {st}) = *fpu_st(c, 0);{pop_s}"
        mm = parse_mem(ops[0], nr)
        if mm is not None:
            w, addr = mm
            if w == 80 or "tbyte" in ops[0]:
                return f"fpu_write80({addr}, *fpu_st(c, 0));{pop_s}"
            if w == 64 or "qword" in ops[0]:
                return f"{{ double _d = *fpu_st(c, 0); uint64_t _u; memcpy(&_u, &_d, 8); W64({addr}, _u);{pop_s} }}"
            return f"{{ float _f = (float)*fpu_st(c, 0); uint32_t _u; memcpy(&_u, &_f, 4); W32({addr}, _u);{pop_s} }}"
        return None

    if m == "fxch":
        idx = _parse_fpu_st(ops[0]) if ops else 1
        if idx is None:
            idx = 1
        return f"{{ double _t = *fpu_st(c, 0); *fpu_st(c, 0) = *fpu_st(c, {idx}); *fpu_st(c, {idx}) = _t; }}"

    if m == "fabs":
        return "*fpu_st(c, 0) = fabs(*fpu_st(c, 0));"
    if m == "fchs":
        return "*fpu_st(c, 0) = -(*fpu_st(c, 0));"
    if m == "fsqrt":
        return "*fpu_st(c, 0) = sqrt(*fpu_st(c, 0));"
    if m == "fcos":
        return "*fpu_st(c, 0) = cos(*fpu_st(c, 0)); c->fpu_sw &= ~0x0400U;"
    if m == "fsin":
        return "*fpu_st(c, 0) = sin(*fpu_st(c, 0)); c->fpu_sw &= ~0x0400U;"
    if m == "fsincos":
        return "{ double _v = *fpu_st(c, 0); *fpu_st(c, 0) = sin(_v); fpu_push(c, cos(_v)); c->fpu_sw &= ~0x0400U; }"
    if m == "fpatan":
        return "{ double _x = fpu_pop(c); *fpu_st(c, 0) = atan2(*fpu_st(c, 0), _x); }"
    if m == "fptan":
        return "{ *fpu_st(c, 0) = tan(*fpu_st(c, 0)); fpu_push(c, 1.0); c->fpu_sw &= ~0x0400U; }"
    if m == "fxtract":
        return "{ int _e = 0; double _m = frexp(*fpu_st(c, 0), &_e); *fpu_st(c, 0) = (_m == 0.0) ? -INFINITY : (double)(_e - 1); fpu_push(c, (_m == 0.0) ? 0.0 : _m * 2.0); }"
    if m == "ftst":
        return "fpu_com(c, *fpu_st(c, 0), 0.0);"
    if m == "ffree":
        return "/* ffree */"
    if m == "fincstp":
        return "c->fpu_top = (c->fpu_top + 1) & 7;"
    if m == "fdecstp":
        return "c->fpu_top = (c->fpu_top - 1) & 7;"
    if m in ("fcmove", "fcmovne", "fcmovb", "fcmovbe", "fcmovnb", "fcmovnbe", "fcmovu", "fcmovnu"):
        cc_map = {"fcmove": "c->zf", "fcmovne": "!c->zf", "fcmovb": "c->cf", "fcmovbe": "(c->cf || c->zf)",
                  "fcmovnb": "!c->cf", "fcmovnbe": "(!c->cf && !c->zf)", "fcmovu": "c->pf", "fcmovnu": "!c->pf"}
        st = _parse_fpu_st(ops[-1]) if ops else 1
        return f"if ({cc_map[m]}) *fpu_st(c, 0) = *fpu_st(c, {st or 0});"
    if m == "frndint":
        return "*fpu_st(c, 0) = rint(*fpu_st(c, 0));"
    if m == "fscale":
        return "*fpu_st(c, 0) = ldexp(*fpu_st(c, 0), (int)trunc(*fpu_st(c, 1)));"
    if m == "f2xm1":
        return "*fpu_st(c, 0) = exp2(*fpu_st(c, 0)) - 1.0;"
    if m == "fyl2x":
        return "{ double _x = fpu_pop(c); *fpu_st(c, 0) *= log2(_x); }"
    if m == "fyl2xp1":
        return "{ double _x = fpu_pop(c); *fpu_st(c, 0) *= log2(_x + 1.0); }"
    if m == "fprem1":
        return "{ double _d = *fpu_st(c, 1); *fpu_st(c, 0) = remainder(*fpu_st(c, 0), _d); c->fpu_sw &= ~0x4700U; }"
    if m == "fprem":
        return "{ double _d = *fpu_st(c, 1); *fpu_st(c, 0) = fmod(*fpu_st(c, 0), _d); c->fpu_sw &= ~0x4700U; }"
    if m == "fxam":
        return "fpu_fxam(c, *fpu_st(c, 0));"

    if m in ("fadd", "faddp", "fsub", "fsubp", "fsubr", "fsubrp", "fmul", "fmulp", "fdiv", "fdivp", "fdivr", "fdivrp"):
        is_pop = m.endswith("p")
        base_m = m[:-1] if is_pop else m
        op_c = {"fadd": "+", "fsub": "-", "fsubr": "r-", "fmul": "*", "fdiv": "/", "fdivr": "r/"}[base_m]
        if not ops:
            dst_i, src_e = 1, "*fpu_st(c, 0)"
        elif len(ops) == 1:
            st = _parse_fpu_st(ops[0])
            if st is not None:
                dst_i, src_e = (st, "*fpu_st(c, 0)") if is_pop else (0, f"*fpu_st(c, {st})")
            else:
                me = _read_fpu_mem(ops[0], nr)
                if me is None:
                    return None
                dst_i, src_e = 0, me
        else:
            d_st = _parse_fpu_st(ops[0])
            s_st = _parse_fpu_st(ops[1])
            if d_st is None or s_st is None:
                return None
            dst_i, src_e = d_st, f"*fpu_st(c, {s_st})"
        pop_s = " fpu_pop(c);" if is_pop else ""
        if op_c == "r-":
            return f"{{ double _a = *fpu_st(c, {dst_i}), _b = {src_e}; *fpu_st(c, {dst_i}) = _b - _a;{pop_s} }}"
        if op_c == "r/":
            return f"{{ double _a = *fpu_st(c, {dst_i}), _b = {src_e}; *fpu_st(c, {dst_i}) = _b / _a;{pop_s} }}"
        return f"{{ double _a = *fpu_st(c, {dst_i}), _b = {src_e}; *fpu_st(c, {dst_i}) = _a {op_c} _b;{pop_s} }}"

    if m in ("fiadd", "fisub", "fisubr", "fimul", "fidiv", "fidivr"):
        mm = parse_mem(ops[0], nr)
        if mm is not None:
            w, addr = mm
            w = w or 32
            src_e = f"(double)(int{w}_t)R{w}({addr})"
            if m == "fisubr":
                return f"{{ double _a = *fpu_st(c, 0), _b = {src_e}; *fpu_st(c, 0) = _b - _a; }}"
            if m == "fidivr":
                return f"{{ double _a = *fpu_st(c, 0), _b = {src_e}; *fpu_st(c, 0) = _b / _a; }}"
            op_c = {"fiadd": "+", "fisub": "-", "fimul": "*", "fidiv": "/"}[m]
            return f"{{ double _a = *fpu_st(c, 0), _b = {src_e}; *fpu_st(c, 0) = _a {op_c} _b; }}"
        return None

    if m in ("ficom", "ficomp"):
        mm = parse_mem(ops[0], nr)
        if mm is not None:
            w, addr = mm
            w = w or 32
            pop_s = " fpu_pop(c);" if m == "ficomp" else ""
            return f"fpu_com(c, *fpu_st(c, 0), (double)(int{w}_t)R{w}({addr}));{pop_s}"
        return None

    if m in ("fcompp", "fucompp"):
        return "fpu_com(c, *fpu_st(c, 0), *fpu_st(c, 1)); fpu_pop(c); fpu_pop(c);"

    if m in ("fcom", "fcomp", "fucom", "fucomp"):
        is_pop = m.endswith("p")
        pop_s = " fpu_pop(c);" if is_pop else ""
        if not ops:
            rhs = "*fpu_st(c, 1)"
        else:
            st = _parse_fpu_st(ops[0])
            rhs = f"*fpu_st(c, {st})" if st is not None else _read_fpu_mem(ops[0], nr)
            if rhs is None:
                return None
        return f"fpu_com(c, *fpu_st(c, 0), {rhs});{pop_s}"

    if m in ("fcomi", "fcomip", "fcompi", "fucomi", "fucomip", "fucompi"):
        is_pop = m.endswith("pi") or m.endswith("ip")
        pop_s = " fpu_pop(c);" if is_pop else ""
        st = _parse_fpu_st(ops[-1]) if ops else 1
        if st is None:
            st = 1
        return f"f_ucomi_d(c, *fpu_st(c, 0), *fpu_st(c, {st}));{pop_s}"

    if m == "fldenv":
        mm = parse_mem(ops[0], nr)
        if mm is not None:
            return f"c->fpu_cw = R16({mm[1]}); c->fpu_sw = R16(({mm[1]}) + 4);"
    if m in ("fnstenv", "fstenv"):
        mm = parse_mem(ops[0], nr)
        if mm is not None:
            return f"memset(RT_PTR({mm[1]}), 0, 28); W16({mm[1]}, c->fpu_cw ? c->fpu_cw : 0x037FU); W16(({mm[1]}) + 4, c->fpu_sw);"
    return None


def lift_insn(
    insn: Insn,
    local_addrs: Set[int],
    has_ind_jmp: bool,
    unimpl: List[str],
    flags_dead: bool = False,
    direct_addrs: Optional[Set[int]] = None,
    is_arch32: bool = False,
) -> str:
    m, ops, pfx, nr = insn.mnemonic, insn.ops, insn.prefix, insn.next_addr

    if m in ("nop", "fnop", "endbr64", "endbr32", "rdsspq", "rdsspd", "incsspq", "incsspd",
             "pause", "clflush", "clflushopt", "clwb",
             "prefetch", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta", "prefetchw", "prefetchwt1",
             "prefetchit0", "prefetchit1", "<unknown>",
             "fnclex", "fclex", "fninit", "finit", "fwait", "wait", "emms", "femms"):
        return "/* nop */"
    if m == "fldcw":
        mm = parse_mem(ops[0], nr)
        return f"c->fpu_cw = R16({mm[1]});" if mm is not None else "/* fldcw */"
    if m == "mfence":
        return "__atomic_thread_fence(__ATOMIC_SEQ_CST);"
    if m == "sfence":
        return "__atomic_thread_fence(__ATOMIC_RELEASE);"
    if m == "lfence":
        return "__atomic_thread_fence(__ATOMIC_ACQUIRE);"
    if m in ("fnstcw", "fstcw"):
        return f"{write_op(ops[0], 16, 'c->fpu_cw ? c->fpu_cw : 0x037FU', nr)};"
    if m in ("fnstsw", "fstsw"):
        return f"{write_op(ops[0], 16, 'c->fpu_sw', nr)};"
    if m in ("rdrand", "rdseed"):
        w = op_width(ops[0], nr) or 32
        return (
            f"{{ uint64_t _rn = 0; arc4random_buf(&_rn, sizeof(_rn)); "
            f"{write_op(ops[0], w, '_rn', nr)}; c->cf = 1; c->of = c->sf = c->zf = c->af = c->pf = 0; }}"
        )
    if m == "xgetbv":
        return "SET32(c->rax, 0x3U); SET32(c->rdx, 0U);"
    if m == "int":
        return f'fprintf(stderr, "x64-mac-recomp: guest int {ops[0] if ops else 0} (__fastfail rcx=%llu) at 0x{insn.addr:x}\\n", (unsigned long long)c->rcx); abort();'
    if m == "cld":
        return "c->df = 0;"
    if m == "std":
        return "c->df = 1;"
    if m == "clc":
        return "c->cf = 0;"
    if m == "stc":
        return "c->cf = 1;"
    if m == "cmc":
        return "c->cf ^= 1;"
    if m in ("ud2", "int3", "hlt"):
        return f'fprintf(stderr, "x64-mac-recomp: trap {m} at 0x{insn.addr:x}\\n"); abort();'

    # Stack
    if m == "push":
        pw = op_width(ops[0], nr)
        if pw == 16:
            v = read_op(ops[0], 16, nr)
            if is_arch32:
                return f"{{ uint16_t _pv = (uint16_t)({v}); c->rsp = (uint32_t)(c->rsp - 2U); W16(c->rsp, _pv); }}"
            return f"{{ uint16_t _pv = (uint16_t)({v}); c->rsp -= 2ULL; W16(c->rsp, _pv); }}"
        if is_arch32:
            w = pw or 32
            v = sign_ext_expr(read_op(ops[0], w, nr), w) if w < 32 else read_op(ops[0], 32, nr)
            return f"push32(c, (uint32_t)({v}));"
        w = pw or 64
        v = sign_ext_expr(read_op(ops[0], w, nr), w) if w < 64 else read_op(ops[0], 64, nr)
        return f"push64(c, {v});"
    if m == "pop":
        pw = op_width(ops[0], nr)
        if pw == 16:
            if is_arch32:
                return f"{{ uint16_t _pv = R16(c->rsp); c->rsp = (uint32_t)(c->rsp + 2U); {write_op(ops[0], 16, '_pv', nr)}; }}"
            return f"{{ uint16_t _pv = R16(c->rsp); c->rsp += 2ULL; {write_op(ops[0], 16, '_pv', nr)}; }}"
        if is_arch32:
            return f"{{ uint32_t _pv = pop32(c); {write_op(ops[0], 32, '_pv', nr)}; }}"
        return f"{{ uint64_t _pv = pop64(c); {write_op(ops[0], 64, '_pv', nr)}; }}"
    if m == "leave":
        if is_arch32:
            return "c->rsp = (uint32_t)c->rbp; c->rbp = pop32(c);"
        return "c->rsp = c->rbp; c->rbp = pop64(c);"
    if m == "enter":
        sz = (parse_imm(ops[0]) or 0) & 0xFFFF
        lvl = (parse_imm(ops[1]) or 0) & 0x1F if len(ops) > 1 else 0
        if is_arch32:
            if lvl == 0:
                return f"push32(c, (uint32_t)c->rbp); c->rbp = (uint32_t)c->rsp; c->rsp = (uint32_t)(c->rsp - 0x{sz:x}U);"
            return (
                f"{{ push32(c, (uint32_t)c->rbp); uint32_t _ft = (uint32_t)c->rsp; "
                f"for (int _l = 1; _l < {lvl}; _l++) {{ c->rbp = (uint32_t)(c->rbp - 4U); push32(c, R32((uint32_t)c->rbp)); }} "
                f"push32(c, _ft); c->rbp = _ft; c->rsp = (uint32_t)(c->rsp - 0x{sz:x}U); }}"
            )
        if lvl == 0:
            return f"push64(c, c->rbp); c->rbp = c->rsp; c->rsp -= 0x{sz:x}ULL;"
        return (
            f"{{ push64(c, c->rbp); uint64_t _ft = c->rsp; "
            f"for (int _l = 1; _l < {lvl}; _l++) {{ c->rbp -= 8ULL; push64(c, R64(c->rbp)); }} "
            f"push64(c, _ft); c->rbp = _ft; c->rsp -= 0x{sz:x}ULL; }}"
        )
    if m in ("pushad", "pusha", "pushal"):
        return "{ uint32_t _sp=(uint32_t)c->rsp; push32(c,(uint32_t)c->rax); push32(c,(uint32_t)c->rcx); push32(c,(uint32_t)c->rdx); push32(c,(uint32_t)c->rbx); push32(c,_sp); push32(c,(uint32_t)c->rbp); push32(c,(uint32_t)c->rsi); push32(c,(uint32_t)c->rdi); }"
    if m in ("popad", "popa", "popal"):
        return "{ c->rdi=pop32(c); c->rsi=pop32(c); c->rbp=pop32(c); (void)pop32(c); c->rbx=pop32(c); c->rdx=pop32(c); c->rcx=pop32(c); c->rax=pop32(c); }"
    if m == "pushfd" or (m == "pushf" and is_arch32):
        return "push32(c, (uint32_t)((c->cf&1) | 2 | ((c->pf&1)<<2) | ((c->af&1)<<4) | ((c->zf&1)<<6) | ((c->sf&1)<<7) | ((c->df&1)<<10) | ((c->of&1)<<11)));"
    if m == "popfd" or (m == "popf" and is_arch32):
        return "{ uint32_t _f = pop32(c); c->cf=_f&1; c->pf=(_f>>2)&1; c->af=(_f>>4)&1; c->zf=(_f>>6)&1; c->sf=(_f>>7)&1; c->df=(_f>>10)&1; c->of=(_f>>11)&1; }"
    if m in ("fxsave", "fxsave64", "xsave", "xsave64", "xsaveopt", "xsaveopt64", "xsavec", "xsavec64"):
        mm = parse_mem(ops[0], nr)
        return (
            f"{{ uint64_t _a = {mm[1]}; memset(RT_PTR(_a), 0, 512); "
            f"W16(_a + 0, c->fpu_cw ? c->fpu_cw : 0x037FU); W16(_a + 2, c->fpu_sw); W32(_a + 24, c->mxcsr); "
            f"for (int _i=0; _i<16; _i++) W128(_a + 160ULL + (uint64_t)_i * 16ULL, c->xmm[_i]); }}"
        )
    if m in ("fxrstor", "fxrstor64", "xrstor", "xrstor64"):
        mm = parse_mem(ops[0], nr)
        return (
            f"{{ uint64_t _a = {mm[1]}; c->fpu_cw = R16(_a + 0); c->fpu_sw = R16(_a + 2); c->mxcsr = R32(_a + 24); "
            f"for (int _i=0; _i<16; _i++) c->xmm[_i] = R128(_a + 160ULL + (uint64_t)_i * 16ULL); }}"
        )

    # Control flow
    if m == "ret":
        imm = parse_imm(ops[0]) if ops else 0
        if is_arch32:
            if imm:
                return f"c->rip = pop32(c); c->rsp = (uint32_t)(c->rsp + 0x{imm & 0xFFFF:x}U); return;"
            return "c->rip = pop32(c); return;"
        if imm:
            return f"c->rip = pop64(c); c->rsp += 0x{imm & 0xFFFF:x}ULL; return;"
        return "c->rip = pop64(c); return;"

    if m == "call":
        t = parse_imm(ops[0])
        if is_arch32:
            if t is not None:
                if direct_addrs and t in direct_addrs:
                    return f"push32(c, 0x{nr & 0xFFFFFFFF:x}U); fn_{t:x}(c); if (c->halted) return;"
                return f"push32(c, 0x{nr & 0xFFFFFFFF:x}U); rt_call(c, 0x{t:x}ULL); if (c->halted) return;"
            target_expr = read_op(ops[0], 32, nr)
            return f"{{ uint32_t _t = (uint32_t)({target_expr}); push32(c, 0x{nr & 0xFFFFFFFF:x}U); rt_call(c, (uint64_t)_t); if (c->halted) return; }}"
        if t is not None:
            if direct_addrs and t in direct_addrs:
                return f"push64(c, 0x{nr:x}ULL); fn_{t:x}(c); if (c->halted) return;"
            return f"push64(c, 0x{nr:x}ULL); rt_call(c, 0x{t:x}ULL); if (c->halted) return;"
        target_expr = read_op(ops[0], 64, nr)
        return f"{{ uint64_t _t = {target_expr}; push64(c, 0x{nr:x}ULL); rt_call(c, _t); if (c->halted) return; }}"

    if m == "jmp":
        t = parse_imm(ops[0])
        if t is not None:
            if t in local_addrs:
                return f"goto L_{t:x};"
            if direct_addrs and t in direct_addrs:
                return f"fn_{t:x}(c); return;"
            return f"rt_tailcall(c, 0x{t:x}ULL); return;"
        target_expr = read_op(ops[0], 32 if is_arch32 else 64, nr)
        if has_ind_jmp:
            return f"{{ _ind_target = (uint64_t)({target_expr}); goto L_ind_dispatch; }}"
        return f"rt_tailcall(c, (uint64_t)({target_expr})); return;"

    if m.startswith("j") and m[1:] in CC_EXPR:
        cc = CC_EXPR[m[1:]]
        t = parse_imm(ops[0])
        if t in local_addrs:
            return f"if ({cc}) goto L_{t:x};"
        if direct_addrs and t in direct_addrs:
            return f"if ({cc}) {{ fn_{t:x}(c); return; }}"
        return f"if ({cc}) {{ rt_tailcall(c, 0x{t:x}ULL); return; }}"

    if m in ("jecxz", "jrcxz"):
        cond = "(GET32(c->rcx) == 0)" if m == "jecxz" else "(c->rcx == 0)"
        t = parse_imm(ops[0])
        if t in local_addrs:
            return f"if ({cond}) goto L_{t:x};"
        if direct_addrs and t in direct_addrs:
            return f"if ({cond}) {{ fn_{t:x}(c); return; }}"
        return f"if ({cond}) {{ rt_tailcall(c, 0x{t:x}ULL); return; }}"
    if m in ("loop", "loope", "loopz", "loopne", "loopnz"):
        t = parse_imm(ops[0])
        dec = "((c->rcx = (uint32_t)(c->rcx - 1U)) != 0)" if is_arch32 else "(--c->rcx != 0)"
        cond = dec if m == "loop" else (f"({dec} && c->zf)" if m in ("loope", "loopz") else f"({dec} && !c->zf)")
        if t in local_addrs:
            return f"if ({cond}) goto L_{t:x};"
        if direct_addrs and t in direct_addrs:
            return f"if ({cond}) {{ fn_{t:x}(c); return; }}"
        return f"if ({cond}) {{ rt_tailcall(c, 0x{t:x}ULL); return; }}"

    if m.startswith("set") and m[3:] in CC_EXPR:
        return f"{write_op(ops[0], 8, f'({CC_EXPR[m[3:]]}) ? 1ULL : 0ULL', nr)};"

    if m.startswith("cmov") and m[4:] in CC_EXPR:
        w = infer_width(ops, nr, 64)
        src = read_op(ops[1], w, nr)
        # Note: in x86_64, 32-bit cmovcc ALWAYS zeroes upper 32 bits of dst reg even if condition is false!
        if w == 32 and ops[0] in REG_INFO:
            return f"if ({CC_EXPR[m[4:]]}) {{ {write_op(ops[0], 32, src, nr)}; }} else {{ {write_op(ops[0], 32, read_op(ops[0], 32, nr), nr)}; }}"
        return f"if ({CC_EXPR[m[4:]]}) {{ {write_op(ops[0], w, src, nr)}; }}"

    # Data movement
    if m in ("mov", "movabs", "movnti"):
        w = infer_width(ops, nr, 64)
        return f"{write_op(ops[0], w, read_op(ops[1], w, nr), nr)};"
    if m == "movbe":
        w = infer_width(ops, nr, 64)
        v = read_op(ops[1], w, nr)
        bsw = {16: f"__builtin_bswap16((uint16_t)({v}))", 32: f"__builtin_bswap32((uint32_t)({v}))", 64: f"__builtin_bswap64((uint64_t)({v}))"}[w]
        return f"{write_op(ops[0], w, bsw, nr)};"
    if m in ("xlat", "xlatb"):
        return "SET8L(c->rax, R8(c->rbx + (uint64_t)GET8L(c->rax)));"
    if m == "movzx":
        dw = op_width(ops[0], nr) or 32
        sw = op_width(ops[1], nr) or 8
        return f"{write_op(ops[0], dw, read_op(ops[1], sw, nr), nr)};"
    if m in ("movsx", "movsxd"):
        dw = op_width(ops[0], nr) or 64
        sw = op_width(ops[1], nr) or (32 if m == "movsxd" else 8)
        return f"{write_op(ops[0], dw, sign_ext_expr(read_op(ops[1], sw, nr), sw), nr)};"
    if m == "lea":
        dw = op_width(ops[0], nr) or 64
        mm = parse_mem(ops[1], nr)
        return f"{write_op(ops[0], dw, mm[1], nr)};"
    if m == "xchg":
        w = infer_width(ops, nr, 64)
        if ops[0] == ops[1]:
            return f"{write_op(ops[0], w, read_op(ops[0], w, nr), nr)};"
        mm0 = parse_mem(ops[0], nr)
        mm1 = parse_mem(ops[1], nr)
        if mm0 is not None or mm1 is not None:
            # x86_64 xchg with a memory operand is ALWAYS implicitly LOCK-atomic.
            reg_op, mm = (ops[1], mm0) if mm0 is not None else (ops[0], mm1)
            ct = f"uint{w}_t"
            return (
                f"{{ {ct} _v = ({ct})({read_op(reg_op, w, nr)}); "
                f"{ct} _old = __atomic_exchange_n(({ct} *)RT_PTR({mm[1]}), _v, __ATOMIC_SEQ_CST); "
                f"{write_op(reg_op, w, '_old', nr)}; }}"
            )
        return (
            f"{{ uint64_t _a = {read_op(ops[0], w, nr)}, _b = {read_op(ops[1], w, nr)}; "
            f"{write_op(ops[0], w, '_b', nr)}; {write_op(ops[1], w, '_a', nr)}; }}"
        )
    if m == "bswap":
        w = op_width(ops[0], nr) or 32
        v = read_op(ops[0], w, nr)
        fn = "__builtin_bswap64" if w == 64 else "__builtin_bswap32"
        return f"{write_op(ops[0], w, f'{fn}({v})', nr)};"
    if m in ("cbw", "cbtw"):
        return "SET16(c->rax, (int16_t)(int8_t)GET8L(c->rax));"
    if m == "cwde":
        return "SET32(c->rax, (int32_t)(int16_t)GET16(c->rax));"
    if m in ("cdqe", "cltq"):
        return "c->rax = (uint64_t)(int64_t)(int32_t)GET32(c->rax);"
    if m == "cwd":
        return "SET16(c->rdx, ((int16_t)GET16(c->rax) < 0) ? 0xFFFF : 0);"
    if m == "cdq":
        return "SET32(c->rdx, ((int32_t)GET32(c->rax) < 0) ? 0xFFFFFFFFU : 0U);"
    if m in ("cqo", "cqto"):
        return "c->rdx = ((int64_t)c->rax < 0) ? ~0ULL : 0ULL;"

    # Atomics (lock prefix or cmpxchg/xadd)
    if m == "cmpxchg16b":
        mm = parse_mem(ops[0], nr)
        return (
            f"{{ __uint128_t _exp = ((__uint128_t)c->rdx << 64) | c->rax; "
            f"__uint128_t _des = ((__uint128_t)c->rcx << 64) | c->rbx; "
            f"int _ok = __atomic_compare_exchange_n((__uint128_t *)RT_PTR({mm[1]}), &_exp, _des, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); "
            f"c->zf = (uint8_t)_ok; if (!_ok) {{ c->rax = (uint64_t)_exp; c->rdx = (uint64_t)(_exp >> 64); }} }}"
        )
    if m == "cmpxchg8b":
        mm = parse_mem(ops[0], nr)
        return (
            f"{{ uint64_t _exp = ((uint64_t)GET32(c->rdx) << 32) | GET32(c->rax); "
            f"uint64_t _des = ((uint64_t)GET32(c->rcx) << 32) | GET32(c->rbx); "
            f"int _ok = __atomic_compare_exchange_n((uint64_t *)RT_PTR({mm[1]}), &_exp, _des, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); "
            f"c->zf = (uint8_t)_ok; if (!_ok) {{ SET32(c->rax, _exp); SET32(c->rdx, _exp >> 32); }} }}"
        )
    if m == "cmpxchg":
        w = infer_width(ops, nr, 64)
        mm = parse_mem(ops[0], nr)
        acc = {8: "GET8L(c->rax)", 16: "GET16(c->rax)", 32: "GET32(c->rax)", 64: "c->rax"}[w]
        acc_set = {8: "SET8L(c->rax, _old)", 16: "SET16(c->rax, _old)", 32: "SET32(c->rax, _old)", 64: "c->rax = _old"}[w]
        src = read_op(ops[1], w, nr)
        if mm is not None and pfx == "lock":
            ct = f"uint{w}_t"
            return (
                f"{{ {ct} _exp = ({ct})({acc}), _des = ({ct})({src}); "
                f"int _ok = __atomic_compare_exchange_n(({ct} *)RT_PTR({mm[1]}), &_exp, _des, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); "
                f"f_sub(c, {acc}, _exp, {w}); if (!_ok) {{ uint64_t _old = _exp; {acc_set}; }} }}"
            )
        return (
            f"{{ uint64_t _old = {read_op(ops[0], w, nr)}; f_sub(c, {acc}, _old, {w}); "
            f"if (c->zf) {{ {write_op(ops[0], w, src, nr)}; }} else {{ {acc_set}; }} }}"
        )
    if m == "xadd":
        w = infer_width(ops, nr, 64)
        mm = parse_mem(ops[0], nr)
        src = read_op(ops[1], w, nr)
        if mm is not None and pfx == "lock":
            ct = f"uint{w}_t"
            return (
                f"{{ {ct} _s = ({ct})({src}); {ct} _old = __atomic_fetch_add(({ct} *)RT_PTR({mm[1]}), _s, __ATOMIC_SEQ_CST); "
                f"f_add(c, _old, _s, {w}); {write_op(ops[1], w, '_old', nr)}; }}"
            )
        return (
            f"{{ uint64_t _a = {read_op(ops[0], w, nr)}, _b = {src}; "
            f"uint64_t _r = f_add(c, _a, _b, {w}); {write_op(ops[0], w, '_r', nr)}; {write_op(ops[1], w, '_a', nr)}; }}"
        )

    # Integer ALU (with lock atomic support for add/sub/and/or/xor/inc/dec on memory)
    if m in ("add", "adc", "sub", "sbb", "and", "or", "xor"):
        w = infer_width(ops, nr, 64)
        if m == "xor" and ops[0] == ops[1] and ops[0] in REG_INFO:
            if flags_dead:
                return f"{write_op(ops[0], w, '0ULL', nr)};"
            return f"{write_op(ops[0], w, '0ULL', nr)}; c->cf=0; c->of=0; c->zf=1; c->sf=0; c->pf=1;"
        mm = parse_mem(ops[0], nr)
        src = read_op(ops[1], w, nr)
        if pfx == "lock" and mm is not None and m in ("add", "sub", "and", "or", "xor"):
            ct = f"uint{w}_t"
            atomic_fn = {"add": "__atomic_fetch_add", "sub": "__atomic_fetch_sub",
                         "and": "__atomic_fetch_and", "or": "__atomic_fetch_or", "xor": "__atomic_fetch_xor"}[m]
            if flags_dead:
                return f"{{ {ct} _s = ({ct})({src}); (void){atomic_fn}(({ct} *)RT_PTR({mm[1]}), _s, __ATOMIC_SEQ_CST); }}"
            flag_stmt = {
                "add": f"f_add(c, _old, _s, {w});",
                "sub": f"f_sub(c, _old, _s, {w});",
                "and": f"f_logic(c, _old & _s, {w});",
                "or":  f"f_logic(c, _old | _s, {w});",
                "xor": f"f_logic(c, _old ^ _s, {w});",
            }[m]
            return f"{{ {ct} _s = ({ct})({src}); {ct} _old = {atomic_fn}(({ct} *)RT_PTR({mm[1]}), _s, __ATOMIC_SEQ_CST); {flag_stmt} }}"
        a = read_op(ops[0], w, nr)
        if flags_dead and m in ("add", "sub", "and", "or", "xor"):
            op_c = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^"}[m]
            return f"{{ uint64_t _r = (uint64_t)({a}) {op_c} (uint64_t)({src}); {write_op(ops[0], w, '_r', nr)}; }}"
        if m in ("add", "adc", "sub", "sbb"):
            return f"{{ uint64_t _r = f_{m}(c, {a}, {src}, {w}); {write_op(ops[0], w, '_r', nr)}; }}"
        op_c = {"and": "&", "or": "|", "xor": "^"}[m]
        return f"{{ uint64_t _r = f_logic(c, ({a}) {op_c} ({src}), {w}); {write_op(ops[0], w, '_r', nr)}; }}"

    if m in ("inc", "dec"):
        w = infer_width(ops, nr, 64)
        mm = parse_mem(ops[0], nr)
        if pfx == "lock" and mm is not None:
            ct = f"uint{w}_t"
            afn = "__atomic_fetch_add" if m == "inc" else "__atomic_fetch_sub"
            if flags_dead:
                return f"(void){afn}(({ct} *)RT_PTR({mm[1]}), 1, __ATOMIC_SEQ_CST);"
            return f"{{ {ct} _old = {afn}(({ct} *)RT_PTR({mm[1]}), 1, __ATOMIC_SEQ_CST); f_{m}(c, _old, {w}); }}"
        if flags_dead:
            op_c = "+" if m == "inc" else "-"
            return f"{{ uint64_t _r = (uint64_t)({read_op(ops[0], w, nr)}) {op_c} 1ULL; {write_op(ops[0], w, '_r', nr)}; }}"
        return f"{{ uint64_t _r = f_{m}(c, {read_op(ops[0], w, nr)}, {w}); {write_op(ops[0], w, '_r', nr)}; }}"

    if m == "neg":
        w = infer_width(ops, nr, 64)
        mm = parse_mem(ops[0], nr)
        if pfx == "lock" and mm is not None:
            ct = f"uint{w}_t"
            return (
                f"{{ {ct} *_p = ({ct} *)RT_PTR({mm[1]}), _old = __atomic_load_n(_p, __ATOMIC_RELAXED), _nv; "
                f"do {{ _nv = ({ct})(0U - _old); }} while (!__atomic_compare_exchange_n(_p, &_old, _nv, 1, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)); "
                f"{'' if flags_dead else f'f_sub(c, 0, _old, {w});'} }}"
            )
        if flags_dead:
            return f"{{ uint64_t _r = 0ULL - (uint64_t)({read_op(ops[0], w, nr)}); {write_op(ops[0], w, '_r', nr)}; }}"
        return f"{{ uint64_t _r = f_sub(c, 0, {read_op(ops[0], w, nr)}, {w}); {write_op(ops[0], w, '_r', nr)}; }}"
    if m == "not":
        w = infer_width(ops, nr, 64)
        mm = parse_mem(ops[0], nr)
        if pfx == "lock" and mm is not None:
            ct = f"uint{w}_t"
            return f"(void)__atomic_fetch_xor(({ct} *)RT_PTR({mm[1]}), ({ct})~({ct})0, __ATOMIC_SEQ_CST);"
        return f"{write_op(ops[0], w, f'~({read_op(ops[0], w, nr)})', nr)};"
    if m == "cmp":
        w = infer_width(ops, nr, 64)
        return f"f_sub(c, {read_op(ops[0], w, nr)}, {read_op(ops[1], w, nr)}, {w});"
    if m == "test":
        w = infer_width(ops, nr, 64)
        return f"f_logic(c, ({read_op(ops[0], w, nr)}) & ({read_op(ops[1], w, nr)}), {w});"

    # Multiply / divide
    if m == "imul":
        if len(ops) == 1:
            w = infer_width(ops, nr, 64)
            s = read_op(ops[0], w, nr)
            if w == 64:
                return f"{{ __int128 _p = (__int128)(int64_t)c->rax * (__int128)(int64_t)({s}); c->rax = (uint64_t)_p; c->rdx = (uint64_t)(_p >> 64); c->cf = c->of = (_p != (__int128)(int64_t)c->rax); }}"
            if w == 32:
                return f"{{ int64_t _p = (int64_t)(int32_t)GET32(c->rax) * (int64_t)(int32_t)({s}); SET32(c->rax, _p); SET32(c->rdx, (uint64_t)_p >> 32); c->cf = c->of = (_p != (int64_t)(int32_t)_p); }}"
            if w == 16:
                return f"{{ int32_t _p = (int32_t)(int16_t)GET16(c->rax) * (int32_t)(int16_t)({s}); SET16(c->rax, _p); SET16(c->rdx, (uint32_t)_p >> 16); c->cf = c->of = (_p != (int32_t)(int16_t)_p); }}"
            return f"{{ int16_t _p = (int16_t)(int8_t)GET8L(c->rax) * (int16_t)(int8_t)({s}); SET16(c->rax, _p); c->cf = c->of = (_p != (int16_t)(int8_t)_p); }}"
        w = op_width(ops[0], nr) or 64
        if len(ops) == 2:
            a, b = read_op(ops[0], w, nr), read_op(ops[1], w, nr)
        else:
            a, b = read_op(ops[1], w, nr), read_op(ops[2], w, nr)
        if w == 64:
            if flags_dead:
                return f"{{ uint64_t _p = (uint64_t)({a}) * (uint64_t)({b}); {write_op(ops[0], 64, '_p', nr)}; }}"
            return f"{{ __int128 _p = (__int128)(int64_t)({a}) * (__int128)(int64_t)({b}); {write_op(ops[0], 64, '(uint64_t)_p', nr)}; c->cf = c->of = (_p != (__int128)(int64_t)(uint64_t)_p); }}"
        if w == 32:
            if flags_dead:
                return f"{{ uint32_t _p = (uint32_t)({a}) * (uint32_t)({b}); {write_op(ops[0], 32, '_p', nr)}; }}"
            return f"{{ int64_t _p = (int64_t)(int32_t)({a}) * (int64_t)(int32_t)({b}); {write_op(ops[0], 32, '(uint32_t)_p', nr)}; c->cf = c->of = (_p != (int64_t)(int32_t)_p); }}"
        if flags_dead:
            return f"{{ uint16_t _p = (uint16_t)({a}) * (uint16_t)({b}); {write_op(ops[0], 16, '_p', nr)}; }}"
        return f"{{ int32_t _p = (int32_t)(int16_t)({a}) * (int32_t)(int16_t)({b}); {write_op(ops[0], 16, '(uint16_t)_p', nr)}; c->cf = c->of = (_p != (int32_t)(int16_t)_p); }}"

    if m == "mul":
        w = infer_width(ops, nr, 64)
        s = read_op(ops[0], w, nr)
        if w == 64:
            return f"{{ __uint128_t _p = (__uint128_t)c->rax * (__uint128_t)({s}); c->rax = (uint64_t)_p; c->rdx = (uint64_t)(_p >> 64); c->cf = c->of = (c->rdx != 0); }}"
        if w == 32:
            return f"{{ uint64_t _p = (uint64_t)GET32(c->rax) * (uint64_t)(uint32_t)({s}); SET32(c->rax, _p); SET32(c->rdx, _p >> 32); c->cf = c->of = (c->rdx != 0); }}"
        if w == 16:
            return f"{{ uint32_t _p = (uint32_t)GET16(c->rax) * (uint32_t)(uint16_t)({s}); SET16(c->rax, _p); SET16(c->rdx, _p >> 16); c->cf = c->of = (GET16(c->rdx) != 0); }}"
        return f"{{ uint16_t _p = (uint16_t)GET8L(c->rax) * (uint16_t)(uint8_t)({s}); SET16(c->rax, _p); c->cf = c->of = ((_p >> 8) != 0); }}"

    if m == "idiv":
        w = infer_width(ops, nr, 64)
        s = read_op(ops[0], w, nr)
        if w == 64:
            return f"{{ __int128 _num = (__int128)(((__uint128_t)c->rdx << 64) | (__uint128_t)c->rax); int64_t _d = (int64_t)({s}); if (_d == 0) {{ fprintf(stderr, \"x64-mac-recomp: idiv64 by 0\\n\"); abort(); }} c->rax = (uint64_t)(int64_t)(_num / _d); c->rdx = (uint64_t)(int64_t)(_num % _d); }}"
        if w == 32:
            return f"{{ int64_t _num = (int64_t)(((uint64_t)GET32(c->rdx) << 32) | (uint64_t)GET32(c->rax)); int32_t _d = (int32_t)({s}); if (_d == 0) {{ fprintf(stderr, \"x64-mac-recomp: idiv32 by 0\\n\"); abort(); }} SET32(c->rax, (int32_t)(_num / _d)); SET32(c->rdx, (int32_t)(_num % _d)); }}"
        if w == 16:
            return f"{{ int32_t _num = (int32_t)(((uint32_t)GET16(c->rdx) << 16) | (uint32_t)GET16(c->rax)); int16_t _d = (int16_t)({s}); if (_d == 0) {{ fprintf(stderr, \"x64-mac-recomp: idiv16 by 0\\n\"); abort(); }} SET16(c->rax, (int16_t)(_num / _d)); SET16(c->rdx, (int16_t)(_num % _d)); }}"
        return f"{{ int16_t _num = (int16_t)GET16(c->rax); int8_t _d = (int8_t)({s}); if (_d == 0) {{ fprintf(stderr, \"x64-mac-recomp: idiv8 by 0\\n\"); abort(); }} SET8L(c->rax, (int8_t)(_num / _d)); SET8H(c->rax, (int8_t)(_num % _d)); }}"

    if m == "div":
        w = infer_width(ops, nr, 64)
        s = read_op(ops[0], w, nr)
        if w == 64:
            return f"{{ __uint128_t _num = ((__uint128_t)c->rdx << 64) | (__uint128_t)c->rax; uint64_t _d = ({s}); if (_d == 0) {{ fprintf(stderr, \"x64-mac-recomp: div64 by 0\\n\"); abort(); }} c->rax = (uint64_t)(_num / _d); c->rdx = (uint64_t)(_num % _d); }}"
        if w == 32:
            return f"{{ uint64_t _num = ((uint64_t)GET32(c->rdx) << 32) | (uint64_t)GET32(c->rax); uint32_t _d = (uint32_t)({s}); if (_d == 0) {{ fprintf(stderr, \"x64-mac-recomp: div32 by 0\\n\"); abort(); }} SET32(c->rax, (uint32_t)(_num / _d)); SET32(c->rdx, (uint32_t)(_num % _d)); }}"
        if w == 16:
            return f"{{ uint32_t _num = ((uint32_t)GET16(c->rdx) << 16) | (uint32_t)GET16(c->rax); uint16_t _d = (uint16_t)({s}); if (_d == 0) {{ fprintf(stderr, \"x64-mac-recomp: div16 by 0\\n\"); abort(); }} SET16(c->rax, (uint16_t)(_num / _d)); SET16(c->rdx, (uint16_t)(_num % _d)); }}"
        return f"{{ uint16_t _num = GET16(c->rax); uint8_t _d = (uint8_t)({s}); if (_d == 0) {{ fprintf(stderr, \"x64-mac-recomp: div8 by 0\\n\"); abort(); }} SET8L(c->rax, (uint8_t)(_num / _d)); SET8H(c->rax, (uint8_t)(_num % _d)); }}"

    # Shifts / rotates
    if m in ("shl", "sal", "shr", "sar", "rol", "ror"):
        w = op_width(ops[0], nr) or 64
        cnt = read_op(ops[1], 8, nr) if len(ops) > 1 else "1ULL"
        if flags_dead and m in ("shl", "sal", "shr", "sar"):
            cmask = 63 if w == 64 else 31
            a = read_op(ops[0], w, nr)
            if m in ("shl", "sal"):
                return f"{{ uint64_t _r = (uint64_t)({a}) << (({cnt}) & {cmask}U); {write_op(ops[0], w, '_r', nr)}; }}"
            if m == "shr":
                return f"{{ uint64_t _r = (uint64_t)({a}) >> (({cnt}) & {cmask}U); {write_op(ops[0], w, '_r', nr)}; }}"
            return f"{{ uint64_t _r = (uint64_t)((int64_t)(int{w}_t)({a}) >> (({cnt}) & {cmask}U)); {write_op(ops[0], w, '_r', nr)}; }}"
        fn = "f_shl" if m in ("shl", "sal") else f"f_{m}"
        return f"{{ uint64_t _r = {fn}(c, {read_op(ops[0], w, nr)}, {cnt}, {w}); {write_op(ops[0], w, '_r', nr)}; }}"

    if m in ("rcl", "rcr"):
        w = op_width(ops[0], nr) or 64
        cnt = read_op(ops[1], 8, nr) if len(ops) > 1 else "1ULL"
        cmask = 63 if w == 64 else 31
        wmask = "~0ULL" if w == 64 else f"((1ULL << {w}) - 1ULL)"
        if m == "rcr":
            return (
                f"{{ uint64_t _v = ({read_op(ops[0], w, nr)}) & {wmask}; "
                f"unsigned _c = (unsigned)(({cnt}) & {cmask}U) % {w + 1}U; uint8_t _cf = c->cf & 1; "
                f"for (unsigned _i = 0; _i < _c; _i++) {{ uint8_t _nc = (uint8_t)(_v & 1); _v = (_v >> 1) | ((uint64_t)_cf << {w - 1}); _cf = _nc; }} "
                f"c->cf = _cf; if ((({cnt}) & {cmask}U) == 1) c->of = (uint8_t)(((_v >> {w - 1}) ^ (_v >> {w - 2})) & 1); "
                f"{write_op(ops[0], w, '_v', nr)}; }}"
            )
        return (
            f"{{ uint64_t _v = ({read_op(ops[0], w, nr)}) & {wmask}; "
            f"unsigned _c = (unsigned)(({cnt}) & {cmask}U) % {w + 1}U; uint8_t _cf = c->cf & 1; "
            f"for (unsigned _i = 0; _i < _c; _i++) {{ uint8_t _nc = (uint8_t)((_v >> {w - 1}) & 1); _v = ((_v << 1) | _cf) & {wmask}; _cf = _nc; }} "
            f"c->cf = _cf; if ((({cnt}) & {cmask}U) == 1) c->of = (uint8_t)(((_v >> {w - 1}) ^ _cf) & 1); "
            f"{write_op(ops[0], w, '_v', nr)}; }}"
        )

    if m == "lahf":
        return "SET8H(c->rax, (uint8_t)((c->cf&1) | 2 | ((c->pf&1)<<2) | ((c->af&1)<<4) | ((c->zf&1)<<6) | ((c->sf&1)<<7)));"
    if m == "sahf":
        return "{ uint8_t _f = GET8H(c->rax); c->cf=_f&1; c->pf=(_f>>2)&1; c->af=(_f>>4)&1; c->zf=(_f>>6)&1; c->sf=(_f>>7)&1; }"
    if m in ("pushfq", "pushf"):
        return "push64(c, (uint64_t)((c->cf&1) | 2 | ((c->pf&1)<<2) | ((c->af&1)<<4) | ((c->zf&1)<<6) | ((c->sf&1)<<7) | ((c->df&1)<<10) | ((c->of&1)<<11)));"
    if m in ("popfq", "popf"):
        return "{ uint64_t _f = pop64(c); c->cf=_f&1; c->pf=(_f>>2)&1; c->af=(_f>>4)&1; c->zf=(_f>>6)&1; c->sf=(_f>>7)&1; c->df=(_f>>10)&1; c->of=(_f>>11)&1; }"

    if m in ("shld", "shrd"):
        w = op_width(ops[0], nr) or 64
        d = read_op(ops[0], w, nr)
        s = read_op(ops[1], w, nr)
        cnt = read_op(ops[2], 8, nr)
        cmask = 63 if w == 64 else 31
        if m == "shld":
            return (
                f"{{ uint64_t _cnt = ({cnt}) & {cmask}U; if (_cnt && _cnt < {w}) {{ "
                f"uint64_t _a = {d}, _b = {s}; "
                f"uint64_t _r = (_a << _cnt) | (_b >> ({w} - _cnt)); "
                f"uint8_t _cf = (uint8_t)((_a >> ({w} - _cnt)) & 1); f_logic(c, _r, {w}); c->cf = _cf; "
                f"if (_cnt == 1) c->of = (uint8_t)(((_r ^ _a) >> ({w} - 1)) & 1); {write_op(ops[0], w, '_r', nr)}; }} }}"
            )
        return (
            f"{{ uint64_t _cnt = ({cnt}) & {cmask}U; if (_cnt && _cnt < {w}) {{ "
            f"uint64_t _a = {d}, _b = {s}; "
            f"uint64_t _r = (_a >> _cnt) | (_b << ({w} - _cnt)); "
            f"uint8_t _cf = (uint8_t)((_a >> (_cnt - 1)) & 1); f_logic(c, _r, {w}); c->cf = _cf; "
            f"if (_cnt == 1) c->of = (uint8_t)(((_r ^ _a) >> ({w} - 1)) & 1); {write_op(ops[0], w, '_r', nr)}; }} }}"
        )

    if m == "crc32":
        dw = op_width(ops[0], nr) or 32
        sw = op_width(ops[1], nr) or 32
        d = read_op(ops[0], 32, nr)
        s = read_op(ops[1], sw, nr)
        return f"{write_op(ops[0], dw, f'(uint64_t)rt_crc32c((uint32_t)({d}), (uint64_t)({s}), {sw // 8})', nr)};"

    # BMI1 / BMI2 (shlx, shrx, sarx, rorx, bzhi, andn)
    if m in ("shlx", "shrx", "sarx"):
        w = op_width(ops[0], nr) or 64
        cmask = 63 if w == 64 else 31
        v = read_op(ops[1], w, nr)
        cnt = read_op(ops[2], w, nr)
        if m == "shlx":
            return f"{{ uint64_t _r = (uint64_t)({v}) << (({cnt}) & {cmask}U); {write_op(ops[0], w, '_r', nr)}; }}"
        if m == "shrx":
            return f"{{ uint64_t _r = (uint64_t)({v}) >> (({cnt}) & {cmask}U); {write_op(ops[0], w, '_r', nr)}; }}"
        return f"{{ uint64_t _r = (uint64_t)((int64_t)(int{w}_t)({v}) >> (({cnt}) & {cmask}U)); {write_op(ops[0], w, '_r', nr)}; }}"
    if m == "rorx":
        w = op_width(ops[0], nr) or 64
        v = read_op(ops[1], w, nr)
        cnt = (parse_imm(ops[2]) or 0) & (w - 1)
        if cnt == 0:
            return f"{write_op(ops[0], w, v, nr)};"
        return f"{{ uint64_t _v = ({v}); uint64_t _r = (_v >> {cnt}) | (_v << {w - cnt}); {write_op(ops[0], w, '_r', nr)}; }}"
    if m == "bzhi":
        w = op_width(ops[0], nr) or 64
        v = read_op(ops[1], w, nr)
        idx = read_op(ops[2], w, nr)
        return (
            f"{{ uint64_t _v = ({v}); unsigned _n = (unsigned)(({idx}) & 0xFFU); "
            f"c->cf = (_n >= {w}U); uint64_t _r = (_n >= {w}U) ? _v : (_v & ((1ULL << _n) - 1ULL)); "
            f"c->zf = (_r == 0); c->sf = ((_r >> {w - 1}) & 1); c->of = 0; {write_op(ops[0], w, '_r', nr)}; }}"
        )
    if m == "andn":
        w = op_width(ops[0], nr) or 64
        a = read_op(ops[1], w, nr)
        b = read_op(ops[2], w, nr)
        return f"{{ uint64_t _r = f_logic(c, (~({a})) & ({b}), {w}); {write_op(ops[0], w, '_r', nr)}; }}"
    if m == "bextr":
        w = op_width(ops[0], nr) or 64
        src = read_op(ops[1], w, nr)
        ctrl = read_op(ops[2], w, nr)
        return (
            f"{{ uint64_t _s = ({src}), _ctrl = ({ctrl}); unsigned _st = (unsigned)(_ctrl & 0xFFU), _ln = (unsigned)((_ctrl >> 8) & 0xFFU); "
            f"uint64_t _r = (_st >= {w}U || _ln == 0U) ? 0ULL : ((_s >> _st) & ((_ln >= 64U) ? ~0ULL : ((1ULL << _ln) - 1ULL))); "
            f"c->zf = (_r == 0); c->cf = c->of = 0; {write_op(ops[0], w, '_r', nr)}; }}"
        )
    if m == "blsi":
        w = op_width(ops[0], nr) or 64
        src = read_op(ops[1], w, nr)
        return (
            f"{{ uint64_t _s = ({src}); uint64_t _r = _s & (0ULL - _s); "
            f"c->cf = (_s != 0); c->zf = (_r == 0); c->sf = ((_r >> {w - 1}) & 1); c->of = 0; {write_op(ops[0], w, '_r', nr)}; }}"
        )
    if m == "blsmsk":
        w = op_width(ops[0], nr) or 64
        src = read_op(ops[1], w, nr)
        return (
            f"{{ uint64_t _s = ({src}); uint64_t _r = _s ^ (_s - 1ULL); "
            f"c->cf = (_s == 0); c->zf = 0; c->sf = ((_r >> {w - 1}) & 1); c->of = 0; {write_op(ops[0], w, '_r', nr)}; }}"
        )
    if m == "blsr":
        w = op_width(ops[0], nr) or 64
        src = read_op(ops[1], w, nr)
        return (
            f"{{ uint64_t _s = ({src}); uint64_t _r = _s & (_s - 1ULL); "
            f"c->cf = (_s == 0); c->zf = (_r == 0); c->sf = ((_r >> {w - 1}) & 1); c->of = 0; {write_op(ops[0], w, '_r', nr)}; }}"
        )
    if m == "mulx":
        w = op_width(ops[0], nr) or 64
        s = read_op(ops[2], w, nr)
        if w == 64:
            return f"{{ __uint128_t _p = (__uint128_t)c->rdx * (__uint128_t)({s}); {write_op(ops[1], 64, '(uint64_t)_p', nr)}; {write_op(ops[0], 64, '(uint64_t)(_p >> 64)', nr)}; }}"
        return f"{{ uint64_t _p = (uint64_t)GET32(c->rdx) * (uint64_t)(uint32_t)({s}); {write_op(ops[1], 32, '(uint32_t)_p', nr)}; {write_op(ops[0], 32, '(uint32_t)(_p >> 32)', nr)}; }}"
    if m in ("pdep", "pext"):
        w = op_width(ops[0], nr) or 64
        a = read_op(ops[1], w, nr)
        b = read_op(ops[2], w, nr)
        return f"{write_op(ops[0], w, f'f_{m}((uint64_t)({a}), (uint64_t)({b}))', nr)};"
    if m in ("adcx", "adox"):
        w = op_width(ops[0], nr) or 64
        a = read_op(ops[0], w, nr)
        b = read_op(ops[1], w, nr)
        fl = "cf" if m == "adcx" else "of"
        if w == 64:
            return f"{{ __uint128_t _s = (__uint128_t)({a}) + (__uint128_t)({b}) + (uint64_t)(c->{fl} & 1); c->{fl} = (uint8_t)(_s >> 64); {write_op(ops[0], 64, '(uint64_t)_s', nr)}; }}"
        return f"{{ uint64_t _s = (uint64_t)(uint32_t)({a}) + (uint64_t)(uint32_t)({b}) + (uint64_t)(c->{fl} & 1); c->{fl} = (uint8_t)(_s >> 32); {write_op(ops[0], 32, '(uint32_t)_s', nr)}; }}"

    # Bit ops
    if m in ("bt", "bts", "btr", "btc"):
        w = op_width(ops[0], nr) or 64
        b = read_op(ops[1], w, nr)
        pm = parse_mem(ops[0], nr)
        imm_b = parse_imm(ops[1])
        if pm is not None and (imm_b is None or pfx == "lock"):
            st = {16: "int16_t", 32: "int32_t", 64: "int64_t"}.get(w, "int64_t")
            ea = pm[1]
            bo_expr = f"(int64_t)({imm_b & (w - 1)}U)" if imm_b is not None else f"(int64_t)({st})({b})"
            if m == "bt":
                return (
                    f"{{ int64_t _bo = {bo_expr}; "
                    f"int64_t _by = (_bo >= 0) ? (_bo / 8) : (((_bo + 1) / 8) - 1); "
                    f"uint64_t _ea = (uint64_t)({ea}) + (uint64_t)_by; "
                    f"c->cf = (uint8_t)((R8(_ea) >> ((uint64_t)_bo & 7U)) & 1U); }}"
                )
            if pfx == "lock":
                afn = {"bts": "__atomic_fetch_or", "btr": "__atomic_fetch_and", "btc": "__atomic_fetch_xor"}[m]
                amk = "(uint8_t)(~_mk)" if m == "btr" else "_mk"
                return (
                    f"{{ int64_t _bo = {bo_expr}; "
                    f"int64_t _by = (_bo >= 0) ? (_bo / 8) : (((_bo + 1) / 8) - 1); "
                    f"uint64_t _ea = (uint64_t)({ea}) + (uint64_t)_by; "
                    f"uint8_t _mk = (uint8_t)(1U << ((uint64_t)_bo & 7U)); "
                    f"uint8_t _v = {afn}((uint8_t *)RT_PTR(_ea), {amk}, __ATOMIC_SEQ_CST); "
                    f"c->cf = ((_v & _mk) != 0); }}"
                )
            bit_op = {"bts": "|", "btr": "& ~", "btc": "^"}[m]
            return (
                f"{{ int64_t _bo = {bo_expr}; "
                f"int64_t _by = (_bo >= 0) ? (_bo / 8) : (((_bo + 1) / 8) - 1); "
                f"uint64_t _ea = (uint64_t)({ea}) + (uint64_t)_by; "
                f"uint8_t _v = R8(_ea), _mk = (uint8_t)(1U << ((uint64_t)_bo & 7U)); "
                f"c->cf = ((_v & _mk) != 0); W8(_ea, (uint8_t)(_v {bit_op}(_mk))); }}"
            )
        a = read_op(ops[0], w, nr)
        if m == "bt":
            return f"c->cf = (uint8_t)((({a}) >> (({b}) & {w - 1}U)) & 1ULL);"
        bit_op = {"bts": "|", "btr": "& ~", "btc": "^"}[m]
        return (
            f"{{ uint64_t _v = {a}, _bit = 1ULL << (({b}) & {w - 1}U); "
            f"c->cf = ((_v & _bit) != 0); _v = _v {bit_op}(_bit); {write_op(ops[0], w, '_v', nr)}; }}"
        )
    if m in ("bsf", "tzcnt"):
        w = op_width(ops[0], nr) or 64
        s = read_op(ops[1], w, nr)
        if m == "bsf":
            return (
                f"{{ uint64_t _s = {s}; if (_s == 0) {{ c->zf = 1; }} "
                f"else {{ c->zf = 0; {write_op(ops[0], w, '__builtin_ctzll(_s)', nr)}; }} }}"
            )
        return (
            f"{{ uint64_t _s = {s}; if (_s == 0) {{ c->zf = 0; c->cf = 1; {write_op(ops[0], w, f'{w}ULL', nr)}; }} "
            f"else {{ uint64_t _r = (uint64_t)__builtin_ctzll(_s); c->cf = 0; c->zf = (_r == 0); {write_op(ops[0], w, '_r', nr)}; }} }}"
        )
    if m in ("bsr", "lzcnt"):
        w = op_width(ops[0], nr) or 64
        s = read_op(ops[1], w, nr)
        if m == "bsr":
            return f"{{ uint64_t _s = {s}; if (_s == 0) {{ c->zf = 1; }} else {{ c->zf = 0; {write_op(ops[0], w, '63 - __builtin_clzll(_s)', nr)}; }} }}"
        return f"{{ uint64_t _s = {s}; if (_s == 0) {{ c->cf = 1; c->zf = 0; {write_op(ops[0], w, f'{w}ULL', nr)}; }} else {{ c->cf = 0; uint64_t _r = (uint64_t)(__builtin_clzll(_s) - {64 - w}); c->zf = (_r == 0); {write_op(ops[0], w, '_r', nr)}; }} }}"
    if m == "popcnt":
        w = op_width(ops[0], nr) or 64
        s = read_op(ops[1], w, nr)
        return f"{{ uint64_t _r = (uint64_t)__builtin_popcountll({s}); c->zf = (_r == 0); c->cf = c->of = c->sf = c->pf = 0; {write_op(ops[0], w, '_r', nr)}; }}"

    # String ops (movs*, stos*, cmps*, scas*) — never match SSE2 movsd/cmpsd with xmm operands!
    has_xmm_op = any(op in REG_INFO and REG_INFO[op][2] == "xmm" for op in ops)
    cx_expr = "(c->rcx = (uint32_t)c->rcx)" if is_arch32 else "c->rcx"
    if not has_xmm_op and m in ("movsb", "movsw", "movsd", "movsq") and (len(ops) == 0 or "ptr" in ops[0]):
        sz = {"b": 1, "w": 2, "d": 4, "q": 8}[m[-1]]
        bits = sz * 8
        step = f"{{ W{bits}(c->rdi, R{bits}(c->rsi)); int64_t _d = c->df ? -{sz} : {sz}; c->rsi += _d; c->rdi += _d; }}"
        return f"while ({cx_expr}) {{ {step} c->rcx--; }}" if pfx == "rep" else step
    if m in ("stosb", "stosw", "stosd", "stosq"):
        sz = {"b": 1, "w": 2, "d": 4, "q": 8}[m[-1]]
        bits = sz * 8
        val = {8: "GET8L(c->rax)", 16: "GET16(c->rax)", 32: "GET32(c->rax)", 64: "c->rax"}[bits]
        step = f"{{ W{bits}(c->rdi, {val}); c->rdi += c->df ? -{sz} : {sz}; }}"
        return f"while ({cx_expr}) {{ {step} c->rcx--; }}" if pfx == "rep" else step
    if m in ("lodsb", "lodsw", "lodsd", "lodsq"):
        sz = {"b": 1, "w": 2, "d": 4, "q": 8}[m[-1]]
        bits = sz * 8
        set_ax = {8: "SET8L(c->rax, _v)", 16: "SET16(c->rax, _v)", 32: "SET32(c->rax, _v)", 64: "c->rax = _v"}[bits]
        step = f"{{ uint{bits}_t _v = R{bits}(c->rsi); {set_ax}; c->rsi += c->df ? -{sz} : {sz}; }}"
        return f"while ({cx_expr}) {{ {step} c->rcx--; }}" if pfx == "rep" else step
    if m in ("scasb", "scasw", "scasd", "scasq"):
        sz = {"b": 1, "w": 2, "d": 4, "q": 8}[m[-1]]
        bits = sz * 8
        val = {8: "GET8L(c->rax)", 16: "GET16(c->rax)", 32: "GET32(c->rax)", 64: "c->rax"}[bits]
        step = f"f_sub(c, {val}, R{bits}(c->rdi), {bits}); c->rdi += c->df ? -{sz} : {sz};"
        if pfx in ("rep", "repe", "repz"):
            return f"while ({cx_expr}) {{ {step} c->rcx--; if (!c->zf) break; }}"
        if pfx in ("repne", "repnz"):
            return f"while ({cx_expr}) {{ {step} c->rcx--; if (c->zf) break; }}"
        return f"{{ {step} }}"
    if not has_xmm_op and m in ("cmpsb", "cmpsw", "cmpsd", "cmpsq") and (len(ops) == 0 or "ptr" in ops[0]):
        sz = {"b": 1, "w": 2, "d": 4, "q": 8}[m[-1]]
        bits = sz * 8
        step = f"f_sub(c, R{bits}(c->rsi), R{bits}(c->rdi), {bits}); int64_t _d = c->df ? -{sz} : {sz}; c->rsi += _d; c->rdi += _d;"
        if pfx in ("rep", "repe", "repz"):
            return f"while ({cx_expr}) {{ {step} c->rcx--; if (!c->zf) break; }}"
        if pfx in ("repne", "repnz"):
            return f"while ({cx_expr}) {{ {step} c->rcx--; if (c->zf) break; }}"
        return f"{{ {step} }}"

    # CPUID / RDTSC
    if m == "cpuid":
        return (
            "{ uint32_t _leaf = GET32(c->rax); "
            "if (_leaf == 0) { SET32(c->rax, 1); SET32(c->rbx, 0x756e6547); SET32(c->rdx, 0x49656e69); SET32(c->rcx, 0x6c65746e); } "
            "else if (_leaf == 1) { SET32(c->rax, 0x000306c3); SET32(c->rbx, 0); SET32(c->rcx, 0x00982201); SET32(c->rdx, 0x078bfbff); } "
            "else if (_leaf == 0x80000000U) { SET32(c->rax, 0x80000001U); SET32(c->rbx, 0); SET32(c->rcx, 0); SET32(c->rdx, 0); } "
            "else if (_leaf == 0x80000001U) { SET32(c->rax, 0); SET32(c->rbx, 0); SET32(c->rcx, 0x00000021U); SET32(c->rdx, 0x2c100800U); } "
            "else { SET32(c->rax, 0); SET32(c->rbx, 0); SET32(c->rcx, 0); SET32(c->rdx, 0); } }"
        )
    if m in ("rdtsc", "rdtscp"):
        aux = " SET32(c->rcx, 0);" if m == "rdtscp" else ""
        return f"{{ uint64_t _t = 0; __asm__ volatile(\"mrs %0, cntvct_el0\" : \"=r\"(_t)); SET32(c->rax, _t); SET32(c->rdx, _t >> 32);{aux} }}"
    if m in ("rdfsbase", "rdgsbase"):
        base = "c->fs_base" if m == "rdfsbase" else "c->gs_base"
        sz = REG_INFO[ops[0]][1] if ops[0] in REG_INFO else 64
        return write_op(ops[0], sz, base, nr) + ";"
    if m in ("wrfsbase", "wrgsbase"):
        base = "c->fs_base" if m == "wrfsbase" else "c->gs_base"
        sz = REG_INFO[ops[0]][1] if ops[0] in REG_INFO else 64
        return f"{base} = {read_op(ops[0], sz, nr)};"
    if m == "salc":
        return "SET8L(c->rax, c->cf ? 0xFF : 0);"

    # AVX / AVX2 / FMA3 / AVX-512
    avx_code = lift_avx(insn)
    if avx_code is not None:
        return avx_code

    # Legacy 64-bit MMX
    mmx_code = lift_mmx(insn)
    if mmx_code is not None:
        return mmx_code

    # SSE/SSE2/SSE4.1
    sse_code = lift_sse(insn)
    if sse_code is not None:
        return sse_code

    # x87 FPU
    fpu_code = lift_x87(insn)
    if fpu_code is not None:
        return fpu_code

    unimpl.append(f"0x{insn.addr:x}: {insn.text}")
    _safe = insn.text.replace("\\", "\\\\").replace('"', "'")
    return f'fputs("x64-mac-recomp: UNIMPLEMENTED x86_64 insn at 0x{insn.addr:x}: {_safe}\\n", stderr); abort();'


def _is_msvc_setjmp(func: LiftedFunc) -> bool:
    if len(func.insns) < 12:
        return False
    t0, t1, t2 = func.insns[0].text, func.insns[1].text, func.insns[2].text
    return ("[rcx]" in t0 and "rdx" in t0 and
            ("[rcx + 8]" in t1 or "[rcx + 0x8]" in t1) and "rbx" in t1 and
            "[rcx + 0x18]" in t2 and "rbp" in t2)


_MSVC_SETJMP_SIG = bytes.fromhex("4889114889590848896918")  # mov [rcx],rdx; mov [rcx+8],rbx; mov [rcx+18h],rbp


def _scan_msvc_setjmps(img: bytes, map_addr: int, exec_ranges, roots) -> Set[int]:
    """Statically linked MSVC _setjmp (and `jmp` thunks to it) over a whole module.

    A chunk only disassembles its own code, so its calls to a _setjmp in another chunk have to be known up front."""
    out: Set[int] = set()
    for lo, hi in exec_ranges:
        pos = img.find(_MSVC_SETJMP_SIG, int(lo) - map_addr, int(hi) - map_addr)
        while pos >= 0:
            out.add(map_addr + pos)
            pos = img.find(_MSVC_SETJMP_SIG, pos + 1, int(hi) - map_addr)
    if out:
        for root in roots:
            off = int(root) - map_addr
            if 0 <= off <= len(img) - 5 and img[off] == 0xE9:
                if int(root) + 5 + int.from_bytes(img[off + 1:off + 5], "little", signed=True) in out:
                    out.add(int(root))
    return out


_FULL_FLAG_KILLERS = frozenset({
    "add", "sub", "and", "or", "xor", "cmp", "test", "neg",
    "comiss", "comisd", "ucomiss", "ucomisd",
    "vcomiss", "vcomisd", "vucomiss", "vucomisd", "ptest",
})
_PARTIAL_FLAG_WRITERS = frozenset({
    "inc", "dec", "imul", "shl", "sal", "shr", "sar",
})
_FLAG_PRESERVING = frozenset({
    "mov", "movabs", "movnti", "movzx", "movsx", "movsxd", "lea", "xchg", "bswap",
    "cbw", "cbtw", "cwde", "cdqe", "cltq", "cwd", "cdq", "cqo", "cqto",
    "push", "pop", "leave", "not", "nop", "endbr64", "endbr32", "pause",
    "mfence", "lfence", "sfence", "cld", "std", "crc32", "rdtsc", "rdtscp",
    "prefetch", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta", "prefetchw", "prefetchwt1",
    "movss", "movsd", "movaps", "movups", "movapd", "movupd", "movdqa", "movdqu",
    "movntdq", "movntps", "movntpd", "movd", "movq", "movlps", "movhps", "movlpd", "movhpd",
    "movlhps", "movhlps", "movsldup", "movshdup", "movddup", "movmskps", "movmskpd", "pmovmskb",
    "addss", "subss", "mulss", "divss", "sqrtss", "minss", "maxss", "rcpss", "rsqrtss",
    "addsd", "subsd", "mulsd", "divsd", "sqrtsd", "minsd", "maxsd",
    "addps", "subps", "mulps", "divps", "sqrtps", "minps", "maxps", "rcpps", "rsqrtps",
    "addpd", "subpd", "mulpd", "divpd", "sqrtpd", "minpd", "maxpd",
    "xorps", "xorpd", "andps", "andpd", "andnps", "andnpd", "orps", "orpd",
    "pxor", "pand", "pandn", "por", "pshufd", "shufps", "shufpd", "unpcklps", "unpckhps",
    "unpcklpd", "unpckhpd", "punpcklbw", "punpcklwd", "punpckldq", "punpcklqdq",
    "punpckhbw", "punpckhwd", "punpckhdq", "punpckhqdq", "pshufb", "pshuflw", "pshufhw",
    "paddb", "paddw", "paddd", "paddq", "psubb", "psubw", "psubd", "psubq",
    "pmullw", "pmulld", "pmuludq", "pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpgtb", "pcmpgtw", "pcmpgtd",
    "pslld", "psrld", "psrad", "psllq", "psrlq", "psllw", "psrlw", "psraw", "pslldq", "psrldq",
    "cvtsi2ss", "cvtsi2sd", "cvttss2si", "cvttsd2si", "cvtss2si", "cvtsd2si", "cvtss2sd", "cvtsd2ss",
    "cvtdq2ps", "cvtps2dq", "cvttps2dq", "cvtdq2pd", "cvtpd2dq", "cvttpd2dq", "cvtps2pd", "cvtpd2ps",
    "vzeroupper", "vzeroall", "vmovdqu", "vmovdqa", "vmovntdq", "vmovaps", "vmovups", "vmovapd", "vmovupd",
    "vmovss", "vmovsd", "vmovd", "vmovq", "vaddss", "vsubss", "vmulss", "vdivss",
    "vaddsd", "vsubsd", "vmulsd", "vdivsd", "vaddps", "vsubps", "vmulps", "vdivps",
    "vaddpd", "vsubpd", "vmulpd", "vdivpd", "vpxor", "vpand", "vpor", "vpandn",
    "vxorps", "vxorpd", "vandps", "vandpd", "vorps", "vorpd", "vpshufd",
    "vinsertf128", "vinserti128", "vextractf128", "vextracti128", "vbroadcastss", "vbroadcastsd",
    "vcvtdq2pd", "vpmovmskb",
    "vfmadd132ss", "vfmadd213ss", "vfmadd231ss", "vfmadd132sd", "vfmadd213sd", "vfmadd231sd",
    "vfmsub132ss", "vfmsub213ss", "vfmsub231ss", "vfmsub132sd", "vfmsub213sd", "vfmsub231sd",
    "vfnmadd132ss", "vfnmadd213ss", "vfnmadd231ss", "vfnmadd132sd", "vfnmadd213sd", "vfnmadd231sd",
    "vfmadd213ps", "vfmadd231ps", "vfmadd213pd", "vfmadd231pd",
})


def compute_dead_flags(insns: List[Insn]) -> List[bool]:
    """Conservative backward intra-block flag liveness: dead[i] is True iff no
    arithmetic flag produced by insns[i] can be read before being overwritten."""
    n = len(insns)
    dead = [False] * n
    live = True
    for i in range(n - 1, -1, -1):
        m = insns[i].mnemonic
        if m in _FULL_FLAG_KILLERS:
            dead[i] = not live
            live = False
        elif m in _PARTIAL_FLAG_WRITERS:
            dead[i] = not live
        elif m in _FLAG_PRESERVING:
            pass
        else:
            live = True
    return dead


def _func_has_ind_jmp(func: LiftedFunc, is_arch32: bool = False) -> bool:
    return any(
        ins.mnemonic == "jmp"
        and parse_imm(ins.ops[0]) is None
        and not ins.ops[0].startswith("qword ptr [rip")
        and not (is_arch32 and re.match(r"^(dword ptr )?\[0x[0-9a-fA-F]+\]$", ins.ops[0].strip()))
        for ins in func.insns
    )


# Unity (2022 and 6) Windows Mono serializer loads and stores List<T>._size at +0x18.
# Stack-frame displacements and RIP-relative targets vary across builds.
_UNITY_LIST_SIZE_PATTERN = re.compile(
    bytes.fromhex("48 8b 45") + rb"." + b"(" + bytes.fromhex("8b 48 18") + b")"
    + bytes.fromhex("89 4d") + rb"." + bytes.fromhex("48 8d 55") + rb"."
    + bytes.fromhex("33 c9 ff 15") + rb".{115,140}"
    + bytes.fromhex("83 7d") + rb"." + bytes.fromhex("01 75 3d 48 8b 45") + rb"."
    + bytes.fromhex("8b 4d") + rb"." + b"(" + bytes.fromhex("89 48 18") + b")"
    + bytes.fromhex("48 8b 05"),
    re.DOTALL,
)


def _unity_list_size_sites(image: bytes, base: int) -> Set[int]:
    return {
        base + match.start(group)
        for match in _UNITY_LIST_SIZE_PATTERN.finditer(image)
        for group in (1, 2)
    }


_UNITY_LIST_UNPACK_PATTERN = re.compile(
    rb"[\x48\x4c]\x8b([\x40\x43\x48\x4b\x50\x53\x58\x5b])\x10"
    rb"(?:\x48\x83\xc2\x20)?"
    rb"((?:[\x40\x44])?\x8b[\x40\x43\x48\x4b\x50\x53\x58\x5b]\x18)"
    rb"[\x48\x49]\x83[\xc0-\xc7]\x20"
)
_UNITY_LIST_RESIZE_PATTERN = re.compile(
    b"(" + re.escape(bytes.fromhex("41 8b 46 08")) + b")"
    + re.escape(bytes.fromhex("3b ce 7d")) + rb"."
    + rb".{60,120}"
    + b"(" + re.escape(bytes.fromhex("41 89 76 08")) + b")"
    + rb".{20,60}"
    + b"(" + re.escape(bytes.fromhex("41 89 76 08")) + b")",
    re.DOTALL,
)
_UNITY_LIST_VER_INC_PATTERN = re.compile(
    re.escape(bytes.fromhex("48 83 c6 08 48 8d 0c c8 48 3b f1 75 c4"))
    + b"(" + re.escape(bytes.fromhex("ff 43 1c")) + b")"
    + re.escape(bytes.fromhex("49 89 1c 24"))
)
_MODRM_REG_BASE = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi")


def _unity_class_userdata_overrides(
    image: bytes, base: int, exec_ranges: Optional[List[Tuple[int, int]]] = None
) -> Dict[int, str]:
    """Route Unity's direct `*(klass + userdata_offset)` reads to the runtime's class -> type map.

    Upstream MonoClass has no userdata field, so mono_class_get_userdata_offset() returns 0. Follow
    that API from its name to the global holding the offset, then to every read through it: register
    allocation differs between Unity versions, and one missed read breaks GetComponent<T>()."""
    regs = _MODRM_REG_BASE + ("r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")

    def target(pos: int) -> int:
        return pos + 4 + struct.unpack_from("<i", image, pos)[0]

    name = image.find(b"mono_class_get_userdata_offset\0")
    if name < 0:
        return {}
    spans = (
        [(max(0, int(lo) - base), min(len(image), int(hi) - base)) for lo, hi in exec_ranges if int(hi) > int(lo)]
        if exec_ranges is not None
        else [(0, len(image))]
    )
    fn_ptrs: Set[int] = set()
    lea_pat = re.compile(rb"\x48\x8d\x15(?=....)", re.DOTALL)
    call_pat = re.compile(rb"\xff\x15(?=....)", re.DOTALL)
    movsxd_pat = re.compile(rb"[\x48\x4c]\x63[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](?=....)", re.DOTALL)
    for s_lo, s_hi in spans:
        for m in lea_pat.finditer(image, s_lo, s_hi):
            if target(m.end()) == name:
                st = image.find(b"\x48\x89\x05", m.end(), min(s_hi, m.end() + 0x40))
                if st >= 0:
                    fn_ptrs.add(target(st + 3))
    offsets: Set[int] = set()
    for s_lo, s_hi in spans:
        for m in call_pat.finditer(image, s_lo, s_hi):
            if target(m.end()) in fn_ptrs:
                st = image.find(b"\x89\x05", m.end() + 4, min(s_hi, m.end() + 0x60))
                if st >= 0:
                    offsets.add(target(st + 2))
    ov: Dict[int, str] = {}
    for s_lo, s_hi in spans:
        for m in movsxd_pat.finditer(image, s_lo, s_hi):
            if target(m.end()) not in offsets:
                continue
            off_reg = ((image[m.end() - 1] >> 3) & 7) | (8 if image[m.start()] & 4 else 0)
            # mov r64, [base + index] with one of the two holding the offset
            for ld in re.finditer(rb"[\x48-\x4f]\x8b[\x04\x0c\x14\x1c\x24\x2c\x34\x3c][\x00-\x3f]", image[m.end() + 4:min(s_hi, m.end() + 36)]):
                rex, _, modrm, sib = ld.group()
                idx = ((sib >> 3) & 7) | (8 if rex & 2 else 0)
                bas = (sib & 7) | (8 if rex & 1 else 0)
                if off_reg not in (idx, bas) or idx == 4 or (sib & 7) == 5:
                    continue
                dst = ((modrm >> 3) & 7) | (8 if rex & 4 else 0)
                klass = bas if off_reg == idx else idx
                ov[base + m.end() + 4 + ld.start()] = f"SET64(c->{regs[dst]}, rt_mono_class_get_userdata(c->{regs[klass]}));"
                break
            else:
                print(f"lift64: warning: Unity class userdata read at 0x{base + m.start():x} has an unknown shape", file=sys.stderr)
    return ov


def _unity_mono_overrides(
    image: bytes, base: int, exec_ranges: Optional[List[Tuple[int, int]]] = None
) -> Dict[int, str]:
    """Rewrite Unity Windows Mono ABI assumptions for upstream ARM64 Mono 6.14."""
    ov: Dict[int, str] = {}
    ov.update(_unity_class_userdata_overrides(image, base, exec_ranges))
    for m in _UNITY_LIST_UNPACK_PATTERN.finditer(image):
        cnt_ins = m.group(2)
        rex = cnt_ins[0] if len(cnt_ins) == 4 else 0
        modrm = cnt_ins[-2]
        dst_idx = ((modrm >> 3) & 7) | (8 if (rex & 4) else 0)
        base_idx = (modrm & 7) | (8 if (rex & 1) else 0)
        regs = _MODRM_REG_BASE + ("r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
        ov[base + m.start(2)] = f"SET32(c->{regs[dst_idx]}, R32(rt_mono_list_size_address(c->{regs[base_idx]})));"
    for m in _UNITY_LIST_RESIZE_PATTERN.finditer(image):
        ov[base + m.start(1)] = "SET32(c->rax, R32(rt_mono_list_size_address(c->r14 - 0x10ULL)));"
        ov[base + m.start(2)] = "W32(rt_mono_list_size_address(c->r14 - 0x10ULL), GET32(c->rsi));"
        ov[base + m.start(3)] = "W32(rt_mono_list_size_address(c->r14 - 0x10ULL), GET32(c->rsi));"
    for m in _UNITY_LIST_VER_INC_PATTERN.finditer(image):
        ov[base + m.start(1)] = "{ uint64_t _va = rt_mono_list_version_address(c->rbx); uint64_t _r = f_inc(c, R32(_va), 32); W32(_va, _r); }"
    return ov


def emit_function_c(
    func: LiftedFunc,
    unimpl: List[str],
    setjmp_addrs: Optional[Set[int]] = None,
    direct_addrs: Optional[Set[int]] = None,
    is_arch32: bool = False,
    eh_funcs: Optional[Set[int]] = None,
    unity_list_size_sites: Optional[Set[int]] = None,
    unity_mono_overrides: Optional[Dict[int, str]] = None,
) -> str:
    local_addrs = {ins.addr for ins in func.insns}
    is_eh = bool(eh_funcs and func.addr in eh_funcs and not is_arch32)
    # Determine whether this function has an intra-function indirect jump (switch table).
    has_ind_jmp = _func_has_ind_jmp(func, is_arch32)
    # Collect needed jump labels: targets of local branches, or all insns if switch table present.
    labels: Set[int] = set()
    if has_ind_jmp:
        labels = set(local_addrs)
    else:
        for ins in func.insns:
            if (ins.mnemonic == "jmp" or (ins.mnemonic.startswith("j") and ins.mnemonic[1:] in CC_EXPR)
                    or ins.mnemonic in ("jecxz", "jrcxz", "loop", "loope", "loopz", "loopne", "loopnz")) and ins.ops:
                t = parse_imm(ins.ops[0])
                if t is not None and t in local_addrs:
                    labels.add(t)

    seh_targets: Set[int] = set()
    if is_eh:
        seh_targets.update(labels)
        for i in range(1, len(func.insns)):
            pm = func.insns[i - 1].mnemonic
            if pm in ("jmp", "ret", "call", "ud2", "int3", "nop"):
                seh_targets.add(func.insns[i].addr)
        labels.update(seh_targets)

    # Identify calls to statically linked MSVC _setjmp so sigsetjmp lives in this host frame.
    sj_sites: Dict[int, int] = {}
    if setjmp_addrs:
        for ins in func.insns:
            if ins.mnemonic == "call" and ins.ops:
                t = parse_imm(ins.ops[0])
                if t is not None and t in setjmp_addrs:
                    sj_sites[ins.addr] = len(sj_sites)

    # Avoid O(N^2) LLVM optimizer blowup on huge intra-function switch tables.
    opt_attr = "__attribute__((optnone)) " if ((has_ind_jmp or is_eh) and len(labels) > 250) else ""
    header_lines = [f"/* {func.name} @ 0x{func.addr:x} */", f"{opt_attr}void fn_{func.addr:x}(CPU64 * __restrict c) {{"]
    if has_ind_jmp:
        header_lines.append("    uint64_t _ind_target = 0;")
    for idx in range(len(sj_sites)):
        header_lines.append(f"    sigjmp_buf _sjb_{idx};")
    if is_eh:
        header_lines.append("    sigjmp_buf _seh_jb;")
        header_lines.append(f"    int _seh_slot = rt_seh_push(0x{func.addr:x}ULL, c->rsp, &_seh_jb);")
        header_lines.append("    if (sigsetjmp(_seh_jb, 0) != 0) {")
        header_lines.append("        uint64_t _st = c->seh_resume_rip; c->seh_resume_rip = 0;")
        header_lines.append("        switch (_st) {")
        for a in sorted(seh_targets):
            header_lines.append(f"            case 0x{a:x}ULL: goto L_{a:x};")
        header_lines.append("            default: rt_seh_pop(_seh_slot); rt_tailcall(c, _st); return;")
        header_lines.append("        }")
        header_lines.append("    }")
    if has_ind_jmp:
        header_lines.append("    if (__builtin_expect(c->entry_rip != 0, 0)) { _ind_target = c->entry_rip; c->entry_rip = 0; goto L_ind_dispatch; }")
    body_lines: List[str] = []
    dead_flags = compute_dead_flags(func.insns)
    for i, ins in enumerate(func.insns):
        if ins.addr in labels:
            body_lines.append(f"L_{ins.addr:x}:;")
        if ins.addr in sj_sites:
            idx = sj_sites[ins.addr]
            body_lines.append(
                f"    {{ int _jr = sigsetjmp(_sjb_{idx}, 0); "
                f"if (_jr == 0) {{ rt_setjmp_save(c->rcx, &_sjb_{idx}, c); "
                f"W64(c->rcx, c->rdx ? c->rdx : 1ULL); c->rax = 0; }} "
                f"else {{ c->rax = (uint64_t)_jr; }} }}"
            )
            continue
        if unity_list_size_sites and ins.addr in unity_list_size_sites:
            addr = "rt_mono_list_size_address(c->rax)"
            if ins.ops[0] == "ecx":
                body_lines.append(f"    SET32(c->rcx, R32({addr}));")
            else:
                body_lines.append(f"    W32({addr}, GET32(c->rcx));")
            continue
        if unity_mono_overrides and ins.addr in unity_mono_overrides:
            body_lines.append(f"    {unity_mono_overrides[ins.addr]}")
            continue
        try:
            stmt = lift_insn(ins, local_addrs, has_ind_jmp, unimpl, flags_dead=dead_flags[i], direct_addrs=direct_addrs, is_arch32=is_arch32)
        except (KeyError, ValueError, TypeError, IndexError):
            unimpl.append(f"0x{ins.addr:x}: {ins.text}")
            _safe = ins.text.replace("\\", "\\\\").replace('"', "'")
            stmt = f'fputs("x64-mac-recomp: UNIMPLEMENTED x86_64 insn at 0x{ins.addr:x}: {_safe}\\n", stderr); abort();'
        body_lines.append(f"    {stmt}")

    # Fall-through out of function (e.g. tail block aligned into next function).
    # Skip trailing unlabeled alignment NOPs so leaf functions ending in `ret; nop`
    # do not get a dead fallthrough call that would block leaf GPR promotion.
    if func.insns:
        last_real = None
        for ins in reversed(func.insns):
            if ins.mnemonic == "nop" and ins.addr not in labels:
                continue
            last_real = ins
            break
        if last_real and last_real.mnemonic not in ("ret", "jmp", "ud2", "hlt", "int3"):
            end_next = func.insns[-1].next_addr
            if direct_addrs and end_next in direct_addrs:
                body_lines.append(f"    fn_{end_next:x}(c); return;")
            else:
                body_lines.append(f"    rt_tailcall(c, 0x{end_next:x}ULL); return;")

    if has_ind_jmp:
        body_lines.append("L_ind_dispatch:")
        body_lines.append("    switch (_ind_target) {")
        for a in sorted(labels):
            body_lines.append(f"        case 0x{a:x}ULL: goto L_{a:x};")
        body_lines.append("        default: rt_tailcall(c, _ind_target); return;")
        body_lines.append("    }")

    if is_eh:
        body_text = "\n".join(body_lines).replace("return;", "{ rt_seh_pop(_seh_slot); return; }")
        return "\n".join(header_lines) + "\n" + body_text + "\n    rt_seh_pop(_seh_slot);\n}"

    # Leaf-function GPR promotion: hoist hot GPRs into C locals so Clang allocates
    # them into ARM64 hardware registers (x0..x15) even across guest memory stores.
    if not has_ind_jmp and not sj_sites and len(func.insns) >= 3:
        body_text = "\n".join(body_lines)
        if not _LEAF_FORBID_RE.search(body_text):
            counts: Dict[str, int] = {}
            for m_reg in _GPR_ACCESS_RE.finditer(body_text):
                rn = m_reg.group(1)
                if rn != "rsp":
                    counts[rn] = counts.get(rn, 0) + 1
            hot = [r for r in _PROMOTE_GPRS if counts.get(r, 0) >= 2]
            if hot:
                hot_set = set(hot)
                decls = "    uint64_t " + ", ".join(f"_r_{r} = c->{r}" for r in hot) + ";"
                flush = " ".join(f"c->{r} = _r_{r};" for r in hot) + " return;"
                body_text = _GPR_ACCESS_RE.sub(
                    lambda mm: f"_r_{mm.group(1)}" if mm.group(1) in hot_set else mm.group(0),
                    body_text,
                )
                body_text = body_text.replace("return;", flush)
                return "\n".join(header_lines) + "\n" + decls + "\n" + body_text + "\n}"

    return "\n".join(header_lines + body_lines + ["}"])


_FN_REF_RE = re.compile(r"\bfn_([0-9a-f]+)\(c\)")
_EXT_CALL_RE = re.compile(r"\brt_(?:tail)?call\(c, 0x([0-9a-f]+)ULL\)")


def _emit_shard_worker(task: Tuple[str, str, List[LiftedFunc], Set[int], Set[int], bool, Set[int], Set[int], Dict[int, str]]) -> Tuple[str, List[str]]:
    cpath, header, bucket, mod_setjmps, mod_direct, is_arch32, mod_eh, unity_list_size_sites, unity_mono_ov = task
    local_unimpl: List[str] = []
    chunks = [header]
    for fn in bucket:
        chunks.append(emit_function_c(fn, local_unimpl, mod_setjmps, direct_addrs=mod_direct, is_arch32=is_arch32,
                                      eh_funcs=mod_eh, unity_list_size_sites=unity_list_size_sites,
                                      unity_mono_overrides=unity_mono_ov))
        chunks.append("\n\n")
    with open(cpath, "w") as f:
        f.write("".join(chunks))
    return os.path.abspath(cpath), local_unimpl


_LEA_RIP_RE = re.compile(r"\[rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]")


def _lea_rip_targets(insns: List[Insn]) -> Set[int]:
    """Addresses taken with `lea reg, [rip +/- disp]`: possible function pointers."""
    out: Set[int] = set()
    for ins in insns:
        if ins.mnemonic == "lea" and len(ins.ops) == 2:
            m = _LEA_RIP_RE.search(ins.ops[1])
            if m:
                disp = int(m.group(2), 0)
                out.add(ins.next_addr + (disp if m.group(1) == "+" else -disp))
    return out


def _lift_pe_chunk_worker(
    task: Tuple[str, str, str, int, List[int], List[List[int]], List[int], bool, Set[int], Set[int], Set[int], Dict[int, str], int, bool, Set[int], str]
) -> Tuple[str, List[Tuple[int, int]], Set[int], Set[int], List[str]]:
    """Disassemble and emit one bounded exec-range chunk so huge PE64 DLLs stay within RAM."""
    (cpath, header, elf_path, base, croots, cexec, mod_eh_list, is_arch32,
     mod_direct, unity_list_size_sites, unity_mono_ov, image_path, map_addr, is_pe, module_setjmps, fmt) = task
    mfuncs = disassemble_module(
        elf_path, base, croots, is_pe=is_pe, vma_delta=0,
        image_path=image_path, map_addr=map_addr, exec_ranges=cexec, is_arch32=is_arch32, fmt=fmt,
    )
    if not mfuncs:
        return "", [], set(), set(), []
    mod_setjmps = set(module_setjmps) | {fn.addr for fn in mfuncs if _is_msvc_setjmp(fn)}
    if mod_setjmps:
        for fn in mfuncs:
            if fn.insns and fn.insns[0].mnemonic == "jmp" and fn.insns[0].ops:
                t = parse_imm(fn.insns[0].ops[0])
                if t is not None and t in mod_setjmps:
                    mod_setjmps.add(fn.addr)
    chunk_direct = mod_direct - mod_setjmps
    mod_eh = set(mod_eh_list)
    local_unimpl: List[str] = []
    func_meta: List[Tuple[int, int]] = []
    direct_refs: Set[int] = set()
    ext_refs: Set[int] = set()
    with open(cpath, "w") as f:
        f.write(header)
        for fn in mfuncs:
            end_a = fn.insns[-1].next_addr if (fn.insns and _func_has_ind_jmp(fn, is_arch32)) else 0
            func_meta.append((fn.addr, end_a))
            code = emit_function_c(
                fn, local_unimpl, mod_setjmps, direct_addrs=chunk_direct, is_arch32=is_arch32,
                eh_funcs=mod_eh, unity_list_size_sites=unity_list_size_sites,
                unity_mono_overrides=unity_mono_ov,
            )
            for mref in _FN_REF_RE.finditer(code):
                direct_refs.add(int(mref.group(1), 16))
            for eref in _EXT_CALL_RE.finditer(code):
                ext_refs.add(int(eref.group(1), 16))
            # A function whose address is only taken from another chunk (codec dispatch tables,
            # callbacks) has no call site to discover it by; the caller drops non-code targets.
            ext_refs |= {t for t in _lea_rip_targets(fn.insns) if (t & 0xF) == 0}
            f.write(code)
            f.write("\n\n")
    return os.path.abspath(cpath), func_meta, direct_refs, ext_refs, local_unimpl


def _lift_missed_ext_shard(
    mod: dict,
    cpath: str,
    header: str,
    missed: List[int],
    is_arch32: bool,
    is_pe: bool,
    u_sites: Set[int],
    u_ov: Dict[int, str],
    import_addrs: Set[int],
    seen_addrs: Set[int],
    fmt: str = "",
) -> Tuple[str, List[Tuple[int, int]], Set[int], List[str]]:
    """Lift cross-chunk non-.pdata leaf call/tailcall targets missed by bounded PE chunks."""
    import x86dec as _x86dec
    eff_fmt = fmt or ("pe64" if (is_pe and not is_arch32) else ("pe32" if (is_pe and is_arch32) else ""))
    mod_base = int(mod["base"])
    er = sorted((int(lo), int(hi)) for lo, hi in (mod.get("exec_ranges") or []) if hi > lo)
    all_roots = sorted({int(r) for r in (mod.get("code_roots") or [])} | set(missed))
    map_addr = int(mod.get("map_addr", mod_base))
    with open(mod["image_path"], "rb") as f:
        img = f.read()
    mod_eh = set(mod.get("eh_funcs", []))
    setjmps = set() if is_arch32 else _scan_msvc_setjmps(img, map_addr, er, all_roots)
    local_unimpl: List[str] = []
    func_meta: List[Tuple[int, int]] = []
    direct_refs: Set[int] = set()
    emitted: Set[int] = set()
    batch_funcs: List[LiftedFunc] = []
    queue = sorted(set(missed))
    pending_idx = 0
    while pending_idx < len(queue):
        addr = queue[pending_idx]
        pending_idx += 1
        if addr in emitted or addr in seen_addrs or addr in import_addrs:
            continue
        hi_lim = 0
        for lo, hi in er:
            if lo <= addr < hi:
                hi_lim = hi
                break
        if not hi_lim:
            continue
        ri = bisect.bisect_right(all_roots, addr)
        stop = min(hi_lim, addr + 0x4000)
        if ri < len(all_roots) and all_roots[ri] < stop:
            stop = all_roots[ri]
        off, end_off = addr - map_addr, stop - map_addr
        if off < 0 or end_off <= off or end_off > len(img):
            continue
        raw_tsv = _x86dec.decode_raw(img[off:end_off], addr, is_arch32)
        if not raw_tsv:
            continue
        insns: List[Insn] = []
        for line in raw_tsv.splitlines():
            ins = _parse_capstone_line(line)
            if ins is not None:
                insns.append(ins)
        if not insns:
            continue
        fn = LiftedFunc(addr, f"sub_{addr:x}", insns)
        _prune_inline_jump_tables([fn], mod_base, eff_fmt)
        insns = fn.insns
        # Trim cleanly at the first unreachable padding byte after a terminator unless jumped to.
        fn_end = insns[-1].next_addr
        max_tgt = addr
        for k, ins in enumerate(insns):
            if ins.ops and (ins.mnemonic == "jmp" or (ins.mnemonic.startswith("j") and ins.mnemonic[1:] in CC_EXPR)):
                t = parse_imm(ins.ops[0])
                if t is not None and addr <= t < fn_end and t > max_tgt:
                    max_tgt = t
            if ins.mnemonic in ("ret", "retf", "int3", "ud2") and ins.next_addr > max_tgt and (
                k + 1 == len(insns) or insns[k + 1].mnemonic == "int3"
            ):
                if ins.mnemonic in ("ret", "ud2", "retf"):
                    insns = insns[:k + 1]
                    break
                if k > 0:
                    insns = insns[:k]
                    break
        if not insns:
            continue
        fn.insns = insns
        emitted.add(addr)
        batch_funcs.append(fn)
        for ins in insns:
            if ins.ops and (
                ins.mnemonic in ("call", "jmp", "jecxz", "jrcxz", "loop", "loope", "loopz", "loopne", "loopnz")
                or (ins.mnemonic.startswith("j") and ins.mnemonic[1:] in CC_EXPR)
            ):
                t = parse_imm(ins.ops[0])
                if t is not None and t not in emitted and t not in seen_addrs and t not in import_addrs and any(lo <= t < hi for lo, hi in er):
                    queue.append(t)
        for t in _lea_rip_targets(insns):
            if (t & 0xF) == 0 and t not in emitted and t not in seen_addrs and t not in import_addrs and any(lo <= t < hi for lo, hi in er):
                queue.append(t)
        end_next = insns[-1].next_addr
        if insns[-1].mnemonic not in ("ret", "retf", "jmp", "ud2", "hlt", "int3"):
            if end_next not in emitted and end_next not in seen_addrs and end_next not in import_addrs and any(lo <= end_next < hi for lo, hi in er):
                queue.append(end_next)
    if not batch_funcs:
        return "", [], set(), []
    _prune_inline_jump_tables(batch_funcs, mod_base, eff_fmt)
    with open(cpath, "w") as out:
        out.write(header)
        for fn in batch_funcs:
            if not fn.insns:
                continue
            end_a = fn.insns[-1].next_addr if _func_has_ind_jmp(fn, is_arch32) else 0
            func_meta.append((fn.addr, end_a))
            code = emit_function_c(
                fn, local_unimpl, setjmps, direct_addrs=set(), is_arch32=is_arch32,
                eh_funcs=mod_eh, unity_list_size_sites=u_sites,
                unity_mono_overrides=u_ov,
            )
            for mref in _FN_REF_RE.finditer(code):
                direct_refs.add(int(mref.group(1), 16))
            out.write(code)
            out.write("\n\n")
    if not func_meta:
        try:
            os.remove(cpath)
        except OSError:
            pass
        return "", [], set(), []
    return os.path.abspath(cpath), func_meta, direct_refs, local_unimpl


def _split_pe_chunks(exec_ranges: List[List[int]], code_roots: List[int], target_bytes: int = 4 * 1024 * 1024) -> List[Tuple[List[List[int]], List[int]]]:
    import bisect
    sorted_roots = sorted(set(int(r) for r in code_roots))
    chunks: List[Tuple[List[List[int]], List[int]]] = []
    for raw_lo, raw_hi in sorted((int(a), int(b)) for a, b in exec_ranges if b > a):
        cur = raw_lo
        while cur < raw_hi:
            if raw_hi - cur <= target_bytes + (target_bytes // 2):
                end = raw_hi
            else:
                want = cur + target_bytes
                ri = bisect.bisect_left(sorted_roots, want)
                end = sorted_roots[ri] if (ri < len(sorted_roots) and sorted_roots[ri] < raw_hi) else raw_hi
            r_lo = bisect.bisect_left(sorted_roots, cur)
            r_hi = bisect.bisect_left(sorted_roots, end)
            chunks.append(([[cur, end]], sorted_roots[r_lo:r_hi]))
            cur = end
    return chunks


def lift_layout(layout_path: str, out_dir: str, shards: int = 8, strict: bool = False) -> dict:
    with open(layout_path) as f:
        layout = json.load(f)

    layout_fmt = layout.get("format", "")
    is_pe = layout_fmt in ("pe64", "pe32", "macho32", "macho64")
    is_win64 = layout.get("abi") in ("win64", "win32")
    is_arch32 = layout.get("arch") == "x86"

    os.makedirs(out_dir, exist_ok=True)
    seen_addrs: Set[int] = set()
    all_func_meta: List[Tuple[int, int]] = []
    all_direct_refs: Set[int] = set()
    unimpl: List[str] = []
    shard_files: List[str] = []
    header = '#include "runtime64.h"\n#include "lifted_decls.h"\n#include <stdio.h>\n#include <stdlib.h>\n#include <math.h>\n\n'

    def _unity_mod_header_and_ov(mod: dict) -> Tuple[str, Set[int], Dict[int, str]]:
        mod_header = header
        u_sites: Set[int] = set()
        u_ov: Dict[int, str] = {}
        is_il2cpp = any(m["name"].lower() == "gameassembly.dll" for m in layout.get("modules", []))
        if layout.get("abi") == "win64" and mod["name"].lower() == "unityplayer.dll" and not is_il2cpp:
            with open(mod["image_path"], "rb") as image:
                img_bytes = image.read()
            u_sites = _unity_list_size_sites(img_bytes, mod["map_addr"])
            u_ov = _unity_mono_overrides(img_bytes, mod["map_addr"], mod.get("exec_ranges"))
            ov_vals = " ".join(u_ov.values())
            if u_sites or "rt_mono_list_size_address" in ov_vals:
                mod_header += "uint64_t rt_mono_list_size_address(uint64_t object);\n"
            if "rt_mono_list_version_address" in ov_vals:
                mod_header += "uint64_t rt_mono_list_version_address(uint64_t object);\n"
            if "rt_mono_class_get_userdata" in ov_vals:
                mod_header += "uint64_t rt_mono_class_get_userdata(uint64_t klass);\n"
            if mod_header != header:
                mod_header += "\n"
        return mod_header, u_sites, u_ov

    def _dis_mod(mod: dict) -> List[LiftedFunc]:
        return disassemble_module(
            mod["elf_path"],
            mod["base"],
            mod["code_roots"],
            is_pe=is_pe,
            vma_delta=mod.get("vma_delta", 0),
            image_path=mod.get("image_path"),
            map_addr=mod.get("map_addr", mod["base"]),
            exec_ranges=mod.get("exec_ranges"),
            is_arch32=is_arch32,
            fmt=layout_fmt,
        )

    mods = layout["modules"]
    import_addrs = {imp["addr"] for imp in layout.get("imports", [])}
    total_exec = sum(
        int(hi) - int(lo)
        for m in mods
        for lo, hi in (m.get("exec_ranges") or [])
        if hi > lo
    )
    use_chunked = is_pe and total_exec > 12 * 1024 * 1024
    _main_file = getattr(sys.modules.get("__main__"), "__file__", None)
    _can_mp = bool(_main_file and os.path.isfile(_main_file))

    if use_chunked:
        try:
            import x86dec as _x86dec
            use_chunked = bool(_x86dec.available())
        except ImportError:
            use_chunked = False

    if use_chunked:
        chunk_tasks = []
        mod_meta_info: List[Tuple[int, dict, str, Set[int], Dict[int, str], List[Tuple[int, int]]]] = []
        all_ext_refs: Set[int] = set()
        for mi, mod in enumerate(mods):
            er = mod.get("exec_ranges") or []
            if not er or not mod.get("image_path") or not mod.get("code_roots"):
                continue
            mod_header, u_sites, u_ov = _unity_mod_header_and_ov(mod)
            er_t = [(int(lo), int(hi)) for lo, hi in er if hi > lo]
            mod_meta_info.append((mi, mod, mod_header, u_sites, u_ov, er_t))
            safe = re.sub(r"[^a-zA-Z0-9_]", "_", mod["name"])
            mod_direct = {
                int(r) for r in mod["code_roots"]
                if any(lo <= int(r) < hi for lo, hi in er_t)
            } - import_addrs
            mod_eh_list = list(mod.get("eh_funcs", []))
            with open(mod["image_path"], "rb") as image:
                mod_setjmps = set() if is_arch32 else _scan_msvc_setjmps(
                    image.read(), mod.get("map_addr", mod["base"]), er_t, mod["code_roots"])
            # 1 MiB of x86 lifts to roughly 20 MB of C; larger chunks make parallel clang jobs swap.
            pieces = _split_pe_chunks(er, mod["code_roots"], target_bytes=1024 * 1024)
            for si, (cexec, croots) in enumerate(pieces):
                if not croots:
                    continue
                cpath = os.path.join(out_dir, f"m{mi:02d}_{safe}_{si:02d}.c")
                chunk_tasks.append((
                    cpath, mod_header, mod["elf_path"], mod["base"], croots, cexec, mod_eh_list,
                    is_arch32, mod_direct, u_sites, u_ov, mod["image_path"],
                    mod.get("map_addr", mod["base"]), is_pe, mod_setjmps, layout_fmt,
                ))
        if _can_mp and len(chunk_tasks) > 1:
            workers = min(4, len(chunk_tasks), os.cpu_count() or 4)
            with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as pool:
                for spath, fmeta, drefs, erefs, sunimpl in pool.map(_lift_pe_chunk_worker, chunk_tasks):
                    if not spath:
                        continue
                    shard_files.append(spath)
                    unimpl.extend(sunimpl)
                    all_direct_refs.update(drefs)
                    all_ext_refs.update(erefs)
                    for addr, end_a in fmeta:
                        if addr not in seen_addrs:
                            seen_addrs.add(addr)
                            all_func_meta.append((addr, end_a))
        else:
            for task in chunk_tasks:
                spath, fmeta, drefs, erefs, sunimpl = _lift_pe_chunk_worker(task)
                if not spath:
                    continue
                shard_files.append(spath)
                unimpl.extend(sunimpl)
                all_direct_refs.update(drefs)
                all_ext_refs.update(erefs)
                for addr, end_a in fmeta:
                    if addr not in seen_addrs:
                        seen_addrs.add(addr)
                        all_func_meta.append((addr, end_a))
        for mi, mod, mod_header, u_sites, u_ov, er_t in mod_meta_info:
            missed = [
                t for t in all_ext_refs
                if t not in seen_addrs and t not in import_addrs and any(lo <= t < hi for lo, hi in er_t)
            ]
            if not missed:
                continue
            safe = re.sub(r"[^a-zA-Z0-9_]", "_", mod["name"])
            epath = os.path.join(out_dir, f"m{mi:02d}_{safe}_ext.c")
            spath, fmeta, drefs, sunimpl = _lift_missed_ext_shard(
                mod, epath, mod_header, missed, is_arch32, is_pe, u_sites, u_ov, import_addrs, seen_addrs, layout_fmt,
            )
            if not spath:
                continue
            shard_files.append(spath)
            unimpl.extend(sunimpl)
            all_direct_refs.update(drefs)
            for addr, end_a in fmeta:
                if addr not in seen_addrs:
                    seen_addrs.add(addr)
                    all_func_meta.append((addr, end_a))
        all_func_meta.sort(key=lambda pair: pair[0])
        missing_direct = sorted(all_direct_refs - seen_addrs)
    else:
        if len(mods) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(mods), os.cpu_count() or 4)) as pool:
                per_mod_funcs = list(pool.map(_dis_mod, mods))
        else:
            per_mod_funcs = [_dis_mod(m) for m in mods]

        per_mod_dedup: List[Tuple[int, dict, List[LiftedFunc]]] = []
        for mi, (mod, raw_funcs) in enumerate(zip(mods, per_mod_funcs)):
            mfuncs: List[LiftedFunc] = []
            for fn in raw_funcs:
                if fn.addr not in seen_addrs:
                    seen_addrs.add(fn.addr)
                    mfuncs.append(fn)
                    end_a = fn.insns[-1].next_addr if (fn.insns and _func_has_ind_jmp(fn, is_arch32)) else 0
                    all_func_meta.append((fn.addr, end_a))
            mfuncs.sort(key=lambda fn: fn.addr)
            if mfuncs:
                per_mod_dedup.append((mi, mod, mfuncs))

        all_func_meta.sort(key=lambda pair: pair[0])
        direct_addrs = seen_addrs - import_addrs
        missing_direct = []

        shard_tasks: List[Tuple[str, str, List[LiftedFunc], Set[int], Set[int], bool, Set[int], Set[int], Dict[int, str]]] = []
        for mi, mod, mfuncs in per_mod_dedup:
            mod_setjmps = {fn.addr for fn in mfuncs if _is_msvc_setjmp(fn)}
            if mod_setjmps:
                for fn in mfuncs:
                    if fn.insns and fn.insns[0].mnemonic == "jmp" and fn.insns[0].ops:
                        t = parse_imm(fn.insns[0].ops[0])
                        if t is not None and t in mod_setjmps:
                            mod_setjmps.add(fn.addr)
            mod_direct = direct_addrs - mod_setjmps
            mod_eh = set(mod.get("eh_funcs", []))
            mod_header, unity_list_size_sites, unity_mono_ov = _unity_mod_header_and_ov(mod)
            safe = re.sub(r"[^a-zA-Z0-9_]", "_", mod["name"])
            mshards = max(1, min(shards, (len(mfuncs) + 1999) // 2000))
            buckets: List[List[LiftedFunc]] = [[] for _ in range(mshards)]
            for i, fn in enumerate(mfuncs):
                buckets[i % mshards].append(fn)
            for si, bucket in enumerate(buckets):
                cpath = os.path.join(out_dir, f"m{mi:02d}_{safe}_{si:02d}.c")
                shard_tasks.append((cpath, mod_header, bucket, mod_setjmps, mod_direct, is_arch32, mod_eh, unity_list_size_sites, unity_mono_ov))

        if _can_mp and len(shard_tasks) > 1 and len(all_func_meta) >= 800:
            with concurrent.futures.ProcessPoolExecutor(max_workers=min(len(shard_tasks), os.cpu_count() or 4)) as pool:
                for spath, sunimpl in pool.map(_emit_shard_worker, shard_tasks):
                    shard_files.append(spath)
                    unimpl.extend(sunimpl)
        else:
            for task in shard_tasks:
                spath, sunimpl = _emit_shard_worker(task)
                shard_files.append(spath)
                unimpl.extend(sunimpl)

    decls_path = os.path.join(out_dir, "lifted_decls.h")
    with open(decls_path, "w") as f:
        f.write("#ifndef ELF64_LIFTED_DECLS_H\n#define ELF64_LIFTED_DECLS_H\n")
        for addr, _ in all_func_meta:
            f.write(f"void fn_{addr:x}(CPU64 *c);\n")
        for addr in missing_direct:
            f.write(f"void fn_{addr:x}(CPU64 *c);\n")
        f.write("#endif\n")

    if unimpl:
        print(f"lift64: WARNING {len(unimpl)} unimplemented instruction(s):", file=sys.stderr)
        for u in unimpl[:20]:
            print(f"  {u}", file=sys.stderr)
        if strict:
            raise RuntimeError(f"{len(unimpl)} unimplemented x86_64 instructions")

    # Emit recomp_manifest.c binding all modules, imports, exports, and lifted functions.
    def _c_str(s: object) -> str:
        # Emit UTF-8 octal escapes instead of json.dumps UTF-16 surrogates (rejected by clang C11 for non-BMP chars).
        out = ['"']
        for b in str(s).encode("utf-8", errors="surrogatepass"):
            if b == 0x22:
                out.append('\\"')
            elif b == 0x5C:
                out.append('\\\\')
            elif b == 0x0A:
                out.append('\\n')
            elif b == 0x0D:
                out.append('\\r')
            elif b == 0x09:
                out.append('\\t')
            elif 0x20 <= b <= 0x7E:
                out.append(chr(b))
            else:
                out.append(f'\\{b:03o}')
        out.append('"')
        return "".join(out)

    manifest_path = os.path.join(out_dir, "recomp_manifest.c")
    with open(manifest_path, "w") as f:
        f.write('#include "runtime64.h"\n\n')
        for addr, _ in all_func_meta:
            f.write(f"void fn_{addr:x}(CPU64 *c);\n")
        for addr in missing_direct:
            f.write(f"void fn_{addr:x}(CPU64 *c) {{ rt_tailcall(c, 0x{addr:x}ULL); }}\n")
        f.write("\nconst RTModuleSpec g_rt_modules[] = {\n")
        for m in layout["modules"]:
            t = m["tls"]
            f.write(
                f'    {{ {_c_str(m["name"])}, {_c_str(m["image_path"])}, '
                f'0x{m["map_addr"]:x}ULL, 0x{m["mem_size"]:x}ULL, '
                f'0x{t["vaddr"]:x}ULL, 0x{t["filesz"]:x}ULL, 0x{t["memsz"]:x}ULL, {t["tpoff"]}LL }},\n'
            )
        f.write(f"}};\nconst size_t g_rt_module_count = {len(layout['modules'])};\n\n")

        f.write("const RTImportSpec g_rt_imports[] = {\n")
        for imp in layout["imports"]:
            dll = _c_str(imp["dll"]) if imp.get("dll") else "NULL"
            f.write(f'    {{ {_c_str(imp["name"])}, {dll}, 0x{imp["addr"]:x}ULL }},\n')
        f.write(f"    {{ NULL, NULL, 0 }}\n}};\nconst size_t g_rt_import_count = {len(layout['imports'])};\n\n")

        f.write("const RTImportSpec g_rt_data_imports[] = {\n")
        for imp in layout["data_imports"]:
            f.write(f'    {{ {_c_str(imp["name"])}, NULL, 0x{imp["addr"]:x}ULL }},\n')
        f.write(f"    {{ NULL, NULL, 0 }}\n}};\nconst size_t g_rt_data_import_count = {len(layout['data_imports'])};\n\n")

        f.write("const RTCopyReloc g_rt_copy_relocs[] = {\n")
        for cr in layout["copy_relocs"]:
            f.write(f'    {{ 0x{cr["dst"]:x}ULL, 0x{cr["src"]:x}ULL, 0x{cr["size"]:x}ULL }},\n')
        f.write(f"    {{ 0, 0, 0 }}\n}};\nconst size_t g_rt_copy_reloc_count = {len(layout['copy_relocs'])};\n\n")

        f.write("const RTIrelative g_rt_irelatives[] = {\n")
        for ir in layout["irelatives"]:
            f.write(f'    {{ 0x{ir["got"]:x}ULL, 0x{ir["resolver"]:x}ULL }},\n')
        f.write(f"    {{ 0, 0 }}\n}};\nconst size_t g_rt_irelative_count = {len(layout['irelatives'])};\n\n")

        f.write("const uint64_t g_rt_init_array[] = {\n")
        for addr in layout["init_order"]:
            f.write(f"    0x{addr:x}ULL,\n")
        f.write(f"    0ULL\n}};\nconst size_t g_rt_init_array_count = {len(layout['init_order'])};\n\n")

        exports = []
        for m in layout["modules"]:
            mbase = m["map_addr"]
            for name, addr in m["exports"].items():
                exports.append((name, mbase, addr))
        f.write("const RTExportSpec g_rt_exports[] = {\n")
        for name, mbase, addr in exports:
            f.write(f'    {{ {_c_str(name)}, 0x{mbase:x}ULL, 0x{addr:x}ULL }},\n')
        f.write(f"    {{ NULL, 0, 0 }}\n}};\nconst size_t g_rt_export_count = {len(exports)};\n\n")

        f.write("const RTFuncEntry g_rt_funcs[] = {\n")
        for addr, end_a in all_func_meta:
            f.write(f"    {{ 0x{addr:x}ULL, fn_{addr:x}, 0x{end_a:x}ULL }},\n")
        f.write(f"    {{ 0, NULL, 0 }}\n}};\nconst size_t g_rt_func_count = {len(all_func_meta)};\n\n")

        dll_inits = layout.get("dll_inits", [])
        f.write("const RTDllInit g_rt_dll_inits[] = {\n")
        for di in dll_inits:
            f.write(f'    {{ {_c_str(di["name"])}, 0x{di["entry"]:x}ULL, 0x{di["hmodule"]:x}ULL }},\n')
        f.write(f"    {{ NULL, 0, 0 }}\n}};\nconst size_t g_rt_dll_init_count = {len(dll_inits)};\n\n")

        f.write(f"const uint64_t g_rt_entry_addr = 0x{layout['entry']:x}ULL;\n")
        f.write(f"const uint64_t g_rt_main_addr = 0x{layout['main_symbol']:x}ULL;\n")
        f.write(f"const uint64_t g_rt_total_tls_size = 0x{layout['total_tls_size']:x}ULL;\n")
        f.write(f"const uint64_t g_rt_data_import_base = 0x{layout['data_import_base']:x}ULL;\n")
        f.write(f"const int g_rt_is_win64 = {1 if is_win64 else 0};\n")

    return {
        "funcs": len(all_func_meta),
        "shards": shard_files,
        "manifest": os.path.abspath(manifest_path),
        "unimpl": unimpl,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Lift prepared ELF64 x86_64 layout.json to C.")
    ap.add_argument("layout", help="Path to layout.json from elfprep64.py")
    ap.add_argument("-o", "--out-dir", required=True, help="Output directory for lifted C shards")
    ap.add_argument("-j", "--shards", type=int, default=8, help="Number of C shards")
    ap.add_argument("--strict", action="store_true", help="Fail if any instruction is unimplemented")
    args = ap.parse_args()

    res = lift_layout(args.layout, args.out_dir, shards=args.shards, strict=args.strict)
    print(f"lift64: lifted {res['funcs']} function(s) across {len(res['shards'])} shard(s), unimpl={len(res['unimpl'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

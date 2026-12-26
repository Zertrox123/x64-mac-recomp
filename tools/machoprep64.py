#!/usr/bin/env python3
"""64-bit Mach-O (x86_64) static loader for macOS Intel binaries & bundles.

Extracts the x86_64 slice (from thin or Universal Fat Mach-O), rebases all
segments to MODULE_BASE_START (0x7000000000), processes LC_DYLD_CHAINED_FIXUPS
and classic LC_DYSYMTAB indirect symbol tables, resolves host imports/data
imports, collects LC_FUNCTION_STARTS + LC_SYMTAB + __mod_init_func roots, and
writes layout.json + .img consumed by lift64.py in x86_64 System V ABI mode.
"""

from __future__ import annotations

import json
import os
import struct
from typing import Dict, List, Optional, Tuple

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
CPU_TYPE_X86_64 = 0x01000007

LC_SYMTAB = 0x2
LC_UNIXTHREAD = 0x5
LC_DYSYMTAB = 0xB
LC_SEGMENT_64 = 0x19
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_MAIN = 0x80000028
LC_DYLD_CHAINED_FIXUPS = 0x80000034

S_NON_LAZY_SYMBOL_POINTERS = 0x6
S_LAZY_SYMBOL_POINTERS = 0x7
S_SYMBOL_STUBS = 0x8
S_MOD_INIT_FUNC_POINTERS = 0x9

MODULE_BASE_START = 0x7000000000
THUNK_BASE = 0x7F00000000
THUNK_STRIDE = 16
DATA_IMPORT_BASE = 0x7F80000000

MACHO_DATA_IMPORTS = {
    "__stdinp", "__stdoutp", "__stderrp",
    "__stack_chk_guard", "_DefaultRuneLocale", "environ",
}


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def read_cstr(buf: bytes | bytearray, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    if end == -1:
        end = len(buf)
    return bytes(buf[off:end]).decode("utf-8", errors="replace")


def read_uleb128(buf: bytes, pos: int, end: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while pos < end:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return val, pos


def extract_x86_64_slice(raw: bytes, path: str) -> bytes:
    if len(raw) < 32:
        raise ValueError(f"{path}: truncated Mach-O")
    magic_be = struct.unpack_from(">I", raw, 0)[0]
    if magic_be == FAT_MAGIC:
        nfat = struct.unpack_from(">I", raw, 4)[0]
        for i in range(nfat):
            ct, _st, off, sz, _al = struct.unpack_from(">IIIII", raw, 8 + i * 20)
            if ct == CPU_TYPE_X86_64:
                return raw[off : off + sz]
        raise ValueError(f"{path}: universal Mach-O has no x86_64 slice")
    magic_le = struct.unpack_from("<I", raw, 0)[0]
    if magic_le != MH_MAGIC_64:
        raise ValueError(f"{path}: not a 64-bit Mach-O (magic=0x{magic_le:08x})")
    cputype = struct.unpack_from("<I", raw, 4)[0]
    if cputype != CPU_TYPE_X86_64:
        raise ValueError(f"{path}: Mach-O cputype 0x{cputype:x} is not x86_64")
    return raw


def _strip_macho_sym(name: str) -> str:
    if name.startswith("_"):
        return name[1:]
    return name


def prepare_macho64_modules(paths: List[str], out_dir: str) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    path = paths[0]
    with open(path, "rb") as f:
        raw = extract_x86_64_slice(f.read(), path)

    _magic, _ct, _st, _ft, ncmds, _szcmds, _flags, _res = struct.unpack_from("<IIIIIIII", raw, 0)
    segments: List[dict] = []
    sections: List[dict] = []
    symtab_info = None
    dysymtab_info = None
    chained_info = None
    func_starts_info = None
    data_in_code_info = None
    entry_fileoff: Optional[int] = None
    entry_vmaddr = 0

    pos = 32
    for _ in range(ncmds):
        if pos + 8 > len(raw):
            break
        cmd, cmdsize = struct.unpack_from("<II", raw, pos)
        if cmdsize < 8 or pos + cmdsize > len(raw):
            break
        if cmd == LC_SEGMENT_64:
            segname_b, vmaddr, vmsize, fileoff, filesize, _mp, _ip, nsects, _fl = struct.unpack_from(
                "<16sQQQQIIII", raw, pos + 8
            )
            segname = segname_b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            segments.append({
                "name": segname, "vmaddr": vmaddr, "vmsize": vmsize,
                "fileoff": fileoff, "filesize": filesize,
            })
            spos = pos + 72
            for _s in range(nsects):
                sn_b, gn_b, saddr, ssz, soff, _al, _ro, _nr, sflags, res1, res2, _res3 = struct.unpack_from(
                    "<16s16sQQIIIIIIII", raw, spos
                )
                sn = sn_b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                gn = gn_b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                sections.append({
                    "sect": sn, "seg": gn, "addr": saddr, "size": ssz,
                    "offset": soff, "flags": sflags, "res1": res1, "res2": res2,
                })
                spos += 80
        elif cmd == LC_SYMTAB:
            symtab_info = struct.unpack_from("<IIII", raw, pos + 8)
        elif cmd == LC_DYSYMTAB:
            dysymtab_info = struct.unpack_from("<II", raw, pos + 56)
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            chained_info = struct.unpack_from("<II", raw, pos + 8)
        elif cmd == LC_FUNCTION_STARTS:
            func_starts_info = struct.unpack_from("<II", raw, pos + 8)
        elif cmd == LC_DATA_IN_CODE:
            data_in_code_info = struct.unpack_from("<II", raw, pos + 8)
        elif cmd == LC_MAIN:
            entry_fileoff = struct.unpack_from("<Q", raw, pos + 8)[0]
        elif cmd == LC_UNIXTHREAD and cmdsize >= 16 + 17 * 8:
            # x86_THREAD_STATE64: rip is register #16 (+16 + 16*8 = +144)
            entry_vmaddr = struct.unpack_from("<Q", raw, pos + 16 + 16 * 8)[0]
        pos += cmdsize

    load_segs = [s for s in segments if s["name"] not in ("__PAGEZERO", "__LINKEDIT") and s["vmsize"] > 0]
    if not load_segs:
        raise ValueError(f"{path}: Mach-O has no loadable segments")

    text_vmaddr = next((s["vmaddr"] for s in load_segs if s["name"] == "__TEXT"), load_segs[0]["vmaddr"])
    min_va = min(s["vmaddr"] for s in load_segs)
    max_va = align_up(max(s["vmaddr"] + s["vmsize"] for s in load_segs), 0x4000)
    mem_size = align_up(max_va - min_va, 0x4000)

    base = MODULE_BASE_START
    vma_delta = base - min_va
    mem = bytearray(mem_size)

    for seg in load_segs:
        if seg["filesize"] > 0:
            dst_off = seg["vmaddr"] - min_va
            n = min(seg["filesize"], len(raw) - seg["fileoff"], mem_size - dst_off)
            if n > 0:
                mem[dst_off : dst_off + n] = raw[seg["fileoff"] : seg["fileoff"] + n]

    exec_ranges: List[List[int]] = []
    for sec in sections:
        stype = sec["flags"] & 0xFF
        is_exec = ((sec["flags"] & 0x80000400) != 0) or sec["sect"] in ("__text", "__stubs", "__stub_helper")
        if sec["size"] > 0 and is_exec and stype != S_NON_LAZY_SYMBOL_POINTERS:
            exec_ranges.append([sec["addr"] + vma_delta, sec["addr"] + sec["size"] + vma_delta])

    # Subtract LC_DATA_IN_CODE intervals (inline switch jump tables inside __text) from exec_ranges
    if data_in_code_info:
        doff, dsz = data_in_code_info
        for p in range(doff, doff + dsz - 7, 8):
            eoff, elen, _ekind = struct.unpack_from("<IHH", raw, p)
            if elen == 0:
                continue
            d_lo = text_vmaddr + eoff + vma_delta
            d_hi = d_lo + elen
            new_ranges: List[List[int]] = []
            for lo, hi in exec_ranges:
                if d_hi <= lo or d_lo >= hi:
                    new_ranges.append([lo, hi])
                else:
                    if d_lo > lo:
                        new_ranges.append([lo, d_lo])
                    if d_hi < hi:
                        new_ranges.append([d_hi, hi])
            exec_ranges = new_ranges

    def in_exec(va: int) -> bool:
        return any(lo <= va < hi for lo, hi in exec_ranges)

    # Parse nlist_64 symbol table
    syms: List[Tuple[str, int, int, int]] = []
    exports: Dict[str, int] = {}
    code_roots: List[int] = []
    main_sym = 0
    if symtab_info:
        symoff, nsyms, stroff, _strsz = symtab_info
        for i in range(nsyms):
            n_strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from("<IBBHQ", raw, symoff + i * 16)
            nm = read_cstr(raw, stroff + n_strx)
            syms.append((nm, n_type, n_sect, n_value))
            if (n_type & 0xE0) == 0 and (n_type & 0x0E) == 0x0E and n_value >= min_va and n_value < max_va:
                rebased = n_value + vma_delta
                if nm == "_main":
                    main_sym = rebased
                if nm:
                    exports[_strip_macho_sym(nm)] = rebased
                    exports[nm] = rebased
                if in_exec(rebased):
                    code_roots.append(rebased)

    # LC_FUNCTION_STARTS -> discover every function root even in stripped binaries
    if func_starts_info:
        foff, fsz = func_starts_info
        fpos = foff
        fend = foff + fsz
        cur_va = text_vmaddr
        while fpos < fend:
            delta, fpos = read_uleb128(raw, fpos, fend)
            if delta == 0:
                break
            cur_va += delta
            rva = cur_va + vma_delta
            if in_exec(rva):
                code_roots.append(rva)

    entry_addr = 0
    if entry_fileoff is not None:
        entry_addr = text_vmaddr + entry_fileoff + vma_delta
    elif entry_vmaddr:
        entry_addr = entry_vmaddr + vma_delta
    if not main_sym and entry_addr:
        main_sym = entry_addr
    if entry_addr:
        code_roots.append(entry_addr)
    if main_sym:
        code_roots.append(main_sym)

    thunk_cursor = THUNK_BASE
    data_cursor = DATA_IMPORT_BASE
    imports_by_name: Dict[str, int] = {}
    imports_out: List[dict] = []
    data_by_name: Dict[str, int] = {}
    data_imports_out: List[dict] = []

    def resolve_import(raw_name: str) -> int:
        nonlocal thunk_cursor, data_cursor
        clean = _strip_macho_sym(raw_name)
        if clean in MACHO_DATA_IMPORTS:
            if clean not in data_by_name:
                addr = data_cursor
                data_cursor += 8
                data_by_name[clean] = addr
                data_imports_out.append({"name": clean, "addr": addr})
            return data_by_name[clean]
        if clean not in imports_by_name:
            addr = thunk_cursor
            thunk_cursor += THUNK_STRIDE
            imports_by_name[clean] = addr
            imports_out.append({"name": clean, "addr": addr})
        return imports_by_name[clean]

    # Process LC_DYLD_CHAINED_FIXUPS (modern macOS 12+ x86_64 binaries)
    if chained_info:
        doff, dsz = chained_info
        if dsz >= 28:
            (_ver, starts_off, imps_off, syms_off, imps_cnt, imps_fmt, _syms_fmt) = struct.unpack_from(
                "<7I", raw, doff
            )
            chained_syms: List[Tuple[str, int]] = []
            ipos = doff + imps_off
            for _ in range(imps_cnt):
                if imps_fmt == 1:  # DYLD_CHAINED_IMPORT
                    w = struct.unpack_from("<I", raw, ipos)[0]
                    ipos += 4
                    name_off = (w >> 9) & 0x7FFFFF
                    addend = 0
                elif imps_fmt == 2:  # DYLD_CHAINED_IMPORT_ADDEND
                    w, addend = struct.unpack_from("<Ii", raw, ipos)
                    ipos += 8
                    name_off = (w >> 9) & 0x7FFFFF
                else:  # DYLD_CHAINED_IMPORT_ADDEND64
                    w, addend = struct.unpack_from("<Qq", raw, ipos)
                    ipos += 16
                    name_off = (w >> 32) & 0xFFFFFFFF
                chained_syms.append((read_cstr(raw, doff + syms_off + name_off), addend))

            sbase = doff + starts_off
            seg_count = struct.unpack_from("<I", raw, sbase)[0]
            for si in range(seg_count):
                seg_info_off = struct.unpack_from("<I", raw, sbase + 4 + si * 4)[0]
                if seg_info_off == 0:
                    continue
                sib = sbase + seg_info_off
                (_sz, page_size, ptr_fmt, seg_off, _max_vp, page_cnt) = struct.unpack_from("<IHHQI H", raw, sib)
                for pi in range(page_cnt):
                    pstart = struct.unpack_from("<H", raw, sib + 22 + pi * 2)[0]
                    if pstart == 0xFFFF or (pstart & 0x8000):
                        continue
                    cur = seg_off + pi * page_size + pstart
                    # Map file offset -> guest memory offset via matching segment
                    seg_match = next(
                        (s for s in load_segs if s["fileoff"] <= cur < s["fileoff"] + s["filesize"]),
                        None,
                    )
                    if seg_match is None:
                        continue
                    mem_delta = (seg_match["vmaddr"] - min_va) - seg_match["fileoff"]
                    for _guard in range(65536):
                        moff = cur + mem_delta
                        if moff < 0 or moff + 8 > len(mem):
                            break
                        val = struct.unpack_from("<Q", mem, moff)[0]
                        is_bind = (val >> 63) & 1
                        nxt = (val >> 51) & 0xFFF
                        if is_bind:
                            ordinal = val & 0xFFFFFF
                            inline_add = (val >> 24) & 0xFF
                            if ordinal < len(chained_syms):
                                sname, sym_add = chained_syms[ordinal]
                                target = resolve_import(sname) + sym_add + inline_add
                                struct.pack_into("<Q", mem, moff, target & 0xFFFFFFFFFFFFFFFF)
                        else:
                            raw_t = val & 0xFFFFFFFFF
                            if ptr_fmt == 6:  # DYLD_CHAINED_PTR_64_OFFSET (offset from text_vmaddr)
                                target = base + (text_vmaddr - min_va) + raw_t
                            else:  # DYLD_CHAINED_PTR_64 (absolute vmaddr)
                                target = raw_t + vma_delta
                            struct.pack_into("<Q", mem, moff, target & 0xFFFFFFFFFFFFFFFF)
                            if in_exec(target):
                                code_roots.append(target)
                        if nxt == 0:
                            break
                        cur += nxt * 4

    # Fallback / supplement: classic LC_DYSYMTAB indirect pointers (__got / __nl_symbol_ptr / __la_symbol_ptr)
    if dysymtab_info and syms:
        ind_off, nind = dysymtab_info
        for sec in sections:
            stype = sec["flags"] & 0xFF
            if stype in (S_NON_LAZY_SYMBOL_POINTERS, S_LAZY_SYMBOL_POINTERS):
                cnt = sec["size"] // 8
                for i in range(cnt):
                    idx = sec["res1"] + i
                    if idx < nind:
                        si = struct.unpack_from("<I", raw, ind_off + idx * 4)[0]
                        if si < len(syms):
                            moff = (sec["addr"] + i * 8) - min_va
                            if 0 <= moff <= len(mem) - 8:
                                cur_v = struct.unpack_from("<Q", mem, moff)[0]
                                if cur_v == 0 or not (THUNK_BASE <= cur_v < DATA_IMPORT_BASE + 0x100000):
                                    target = resolve_import(syms[si][0])
                                    struct.pack_into("<Q", mem, moff, target & 0xFFFFFFFFFFFFFFFF)

    # Collect __mod_init_func C/C++ initializers (already rebased by chained fixups above)
    init_array: List[int] = []
    for sec in sections:
        if (sec["flags"] & 0xFF) == S_MOD_INIT_FUNC_POINTERS:
            cnt = sec["size"] // 8
            for i in range(cnt):
                moff = (sec["addr"] + i * 8) - min_va
                if 0 <= moff <= len(mem) - 8:
                    fn = struct.unpack_from("<Q", mem, moff)[0]
                    if min_va <= fn < max_va:
                        fn += vma_delta
                        struct.pack_into("<Q", mem, moff, fn)
                    if in_exec(fn):
                        init_array.append(fn)
                        code_roots.append(fn)

    mname = os.path.basename(path)
    img_path = os.path.join(out_dir, f"{mname}.img")
    with open(img_path, "wb") as f:
        f.write(mem)
    slice_path = os.path.join(out_dir, f"{mname}.x86_64.macho")
    with open(slice_path, "wb") as f:
        f.write(raw)

    layout = {
        "arch": "x86_64",
        "format": "macho64",
        "abi": "sysv64",
        "platform": "macho64",
        "entry": entry_addr,
        "main_symbol": main_sym,
        "total_tls_size": 0,
        "data_import_base": DATA_IMPORT_BASE,
        "modules": [{
            "name": mname,
            "elf_path": os.path.abspath(slice_path),
            "image_path": os.path.abspath(img_path),
            "is_main": True,
            "is_pe": False,
            "is_macho": True,
            "base": base,
            "map_addr": base,
            "vma_delta": vma_delta,
            "mem_size": mem_size,
            "entry": entry_addr,
            "exec_ranges": exec_ranges,
            "init_array": init_array,
            "fini_array": [],
            "needed": [],
            "tls": {"mod_id": 0, "vaddr": 0, "filesz": 0, "memsz": 0, "align": 16, "tpoff": 0},
            "code_roots": sorted(set(code_roots)),
            "exports": exports,
        }],
        "imports": imports_out,
        "data_imports": data_imports_out,
        "copy_relocs": [],
        "irelatives": [],
        "init_order": init_array,
        "dll_inits": [],
    }
    with open(os.path.join(out_dir, "layout.json"), "w") as f:
        json.dump(layout, f, indent=2)
    return layout

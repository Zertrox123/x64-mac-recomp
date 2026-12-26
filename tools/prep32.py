#!/usr/bin/env python3
"""32-bit x86 static loader for Windows PE32 (i386) and macOS Mach-O (i386).

Loads 32-bit x86 binaries into a 32-bit virtual address space (< 2 GiB) that
maps cleanly into runtime64.c's 4 GiB contiguous 32-bit virtual arena on Apple
Silicon, resolves imports/exports/relocations, and emits layout.json + .img files
consumed by lift64.py in 32-bit mode ("arch": "x86").
"""

from __future__ import annotations

import json
import os
import struct
from typing import Dict, List, Optional, Set, Tuple

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x010B
IMAGE_FILE_DLL = 0x2000
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000

MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
CPU_TYPE_I386 = 7
CPU_TYPE_X86_64 = 0x01000007
LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_UNIXTHREAD = 0x5
LC_DYSYMTAB = 0xB
LC_MAIN = 0x80000028

THUNK_BASE_32 = 0x70000000
THUNK_STRIDE_32 = 8
DATA_IMPORT_BASE_32 = 0x70800000


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def read_cstr(buf: bytes | bytearray, off: int) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    if end == -1:
        end = len(buf)
    return bytes(buf[off:end]).decode("utf-8", errors="replace")


def detect_binary_kind(path: str) -> str:
    """Return 'pe32', 'pe64', 'macho32', 'elf64', or 'unknown'."""
    with open(path, "rb") as f:
        hdr = f.read(512)
    if len(hdr) >= 64 and hdr[:2] == b"MZ":
        pe_off = struct.unpack_from("<I", hdr, 0x3C)[0]
        if pe_off + 26 <= len(hdr) and hdr[pe_off : pe_off + 4] == b"PE\x00\x00":
            machine = struct.unpack_from("<H", hdr, pe_off + 4)[0]
            if machine == IMAGE_FILE_MACHINE_I386:
                return "pe32"
            if machine == 0x8664:
                return "pe64"
        with open(path, "rb") as f:
            f.seek(pe_off)
            sig = f.read(6)
            if len(sig) == 6 and sig[:4] == b"PE\x00\x00":
                machine = struct.unpack_from("<H", sig, 4)[0]
                return "pe32" if machine == IMAGE_FILE_MACHINE_I386 else "pe64"
    if len(hdr) >= 4:
        magic_le = struct.unpack_from("<I", hdr, 0)[0]
        magic_be = struct.unpack_from(">I", hdr, 0)[0]
        if magic_le == MH_MAGIC_64:
            cputype = struct.unpack_from("<I", hdr, 4)[0]
            if cputype == CPU_TYPE_X86_64:
                return "macho64"
        if magic_le == MH_MAGIC:
            cputype = struct.unpack_from("<I", hdr, 4)[0]
            if cputype == CPU_TYPE_I386:
                return "macho32"
        if magic_be == FAT_MAGIC and len(hdr) >= 8:
            nfat = struct.unpack_from(">I", hdr, 4)[0]
            has_i386 = False
            for i in range(min(nfat, 8)):
                if 8 + (i + 1) * 20 <= len(hdr):
                    ct = struct.unpack_from(">I", hdr, 8 + i * 20)[0]
                    if ct == CPU_TYPE_X86_64:
                        return "macho64"
                    if ct == CPU_TYPE_I386:
                        has_i386 = True
            if has_i386:
                return "macho32"
        if hdr[:4] == b"\x7fELF":
            return "elf64"
    return "unknown"


def prepare_pe32_modules(pe_paths: List[str], out_dir: str) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    thunk_cursor = THUNK_BASE_32
    imports_by_key: Dict[Tuple[str, str], int] = {}
    imports_out: List[dict] = []
    modules_out: List[dict] = []
    dll_inits: List[dict] = []
    init_order: List[int] = []
    base_cursor = 0x00400000
    entry_addr = 0

    def alloc_thunk(dll: str, sym: str) -> int:
        nonlocal thunk_cursor
        key = (dll.lower(), sym)
        if key not in imports_by_key:
            addr = thunk_cursor
            thunk_cursor += THUNK_STRIDE_32
            imports_by_key[key] = addr
            imports_out.append({"name": sym, "dll": dll.lower(), "addr": addr})
        return imports_by_key[key]

    loaded = []
    for idx, path in enumerate(pe_paths):
        with open(path, "rb") as f:
            raw = f.read()
        pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
        if raw[pe_off : pe_off + 4] != b"PE\x00\x00":
            raise ValueError(f"{path}: missing PE signature")
        machine, num_secs, _ts, _sym, _nsym, opt_sz, chars = struct.unpack_from("<HHIIIHH", raw, pe_off + 4)
        if machine != IMAGE_FILE_MACHINE_I386:
            raise ValueError(f"{path}: expected I386 (0x14c), got 0x{machine:x}")
        opt_off = pe_off + 24
        magic = struct.unpack_from("<H", raw, opt_off)[0]
        if magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC:
            raise ValueError(f"{path}: expected PE32 (0x10b), got 0x{magic:x}")

        entry_rva = struct.unpack_from("<I", raw, opt_off + 16)[0]
        orig_base = struct.unpack_from("<I", raw, opt_off + 28)[0]
        size_of_image = struct.unpack_from("<I", raw, opt_off + 56)[0]
        size_of_headers = struct.unpack_from("<I", raw, opt_off + 60)[0]
        num_rva = struct.unpack_from("<I", raw, opt_off + 92)[0]
        data_dirs = []
        for i in range(min(num_rva, 16)):
            data_dirs.append(struct.unpack_from("<II", raw, opt_off + 96 + i * 8))
        while len(data_dirs) < 16:
            data_dirs.append((0, 0))

        sec_off = opt_off + opt_sz
        sections = []
        for i in range(num_secs):
            nb, vsz, va, rsz, rptr, _, _, _, _, schars = struct.unpack_from("<8sIIIIIIHHI", raw, sec_off + i * 40)
            sections.append((nb.split(b"\x00", 1)[0].decode("utf-8", errors="replace"), vsz, va, rsz, rptr, schars))

        mem_size = align_up(size_of_image, 0x4000)
        base = orig_base if (idx == 0 and 0x00100000 <= orig_base < 0x18000000) else base_cursor
        base_cursor = align_up(max(base_cursor, base + mem_size), 0x01000000)
        if base_cursor > THUNK_BASE_32:
            raise ValueError(f"{path}: 32-bit virtual address space overflow past THUNK_BASE_32 (0x{THUNK_BASE_32:x})")
        delta = (base - orig_base) & 0xFFFFFFFF

        mem = bytearray(mem_size)
        hdr_copy = min(size_of_headers, len(raw), mem_size)
        mem[:hdr_copy] = raw[:hdr_copy]
        reloc_raw = bytearray(raw)
        exec_ranges: List[Tuple[int, int]] = []
        for sname, vsz, va, rsz, rptr, schars in sections:
            if rsz > 0 and va < mem_size:
                n = min(rsz, len(raw) - rptr, mem_size - va)
                if n > 0:
                    mem[va : va + n] = raw[rptr : rptr + n]
            span = max(vsz, rsz)
            if span and (schars & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)):
                exec_ranges.append((base + va, base + va + span))

        def rva_to_raw(rva: int) -> Optional[int]:
            for _n, vsz, va, rsz, rptr, _c in sections:
                if va <= rva < va + max(vsz, rsz):
                    off = rva - va
                    return (rptr + off) if off < rsz else None
            return None

        # Apply PE32 HIGHLOW relocations & collect relocated code pointers (WndProc/DlgProc/vtables)
        rel_code_roots: List[int] = []
        rel_rva, rel_sz = data_dirs[5]
        if rel_rva and rel_sz:
            pos, end = rel_rva, rel_rva + rel_sz
            while pos + 8 <= end:
                page_rva, blk_sz = struct.unpack_from("<II", mem, pos)
                if blk_sz < 8:
                    break
                for i in range((blk_sz - 8) // 2):
                    ent = struct.unpack_from("<H", mem, pos + 8 + i * 2)[0]
                    rtype, off = ent >> 12, ent & 0xFFF
                    if rtype == 3:  # IMAGE_REL_BASED_HIGHLOW
                        rva = page_rva + off
                        if rva + 4 > len(mem):
                            continue
                        nv = (struct.unpack_from("<I", mem, rva)[0] + delta) & 0xFFFFFFFF
                        if delta != 0:
                            struct.pack_into("<I", mem, rva, nv)
                            ro = rva_to_raw(rva)
                            if ro is not None and ro + 4 <= len(reloc_raw):
                                struct.pack_into("<I", reloc_raw, ro, nv)
                        if any(lo <= nv < hi for lo, hi in exec_ranges):
                            rel_code_roots.append(nv)
                pos += blk_sz

        # Exports
        exports: Dict[str, int] = {}
        exp_rva, exp_sz = data_dirs[0]
        if exp_rva and exp_sz and exp_rva + 40 <= len(mem):
            ord_base, nfuncs, nnames, fn_rva, nm_rva, ord_rva = struct.unpack_from("<IIIIII", mem, exp_rva + 16)
            if fn_rva + nfuncs * 4 <= len(mem):
                for oi in range(nfuncs):
                    frva = struct.unpack_from("<I", mem, fn_rva + oi * 4)[0]
                    if frva and not (exp_rva <= frva < exp_rva + exp_sz):
                        exports.setdefault(f"#{ord_base + oi}", base + frva)
            for i in range(nnames):
                if nm_rva + (i + 1) * 4 > len(mem) or ord_rva + (i + 1) * 2 > len(mem):
                    break
                nrva = struct.unpack_from("<I", mem, nm_rva + i * 4)[0]
                oi = struct.unpack_from("<H", mem, ord_rva + i * 2)[0]
                if oi < nfuncs and fn_rva + (oi + 1) * 4 <= len(mem):
                    frva = struct.unpack_from("<I", mem, fn_rva + oi * 4)[0]
                    if exp_rva <= frva < exp_rva + exp_sz:
                        continue
                    ename = read_cstr(mem, nrva)
                    exports[ename] = base + frva
                    if "@" in ename and not ename.startswith("?"):
                        head, tail = ename.rsplit("@", 1)
                        if tail.isdigit():
                            exports.setdefault(head.removeprefix("_"), base + frva)

        # TLS callbacks (PE32: 4-byte VA pointers at TLS dir + 12)
        tls_cbs: List[int] = []
        tls_rva, tls_sz = data_dirs[9]
        if tls_rva and tls_sz and tls_rva + 24 <= len(mem):
            cb_va = struct.unpack_from("<I", mem, tls_rva + 12)[0]
            if base <= cb_va < base + mem_size:
                rva = cb_va - base
                while rva + 4 <= len(mem):
                    fn = struct.unpack_from("<I", mem, rva)[0]
                    if fn == 0:
                        break
                    init_order.append(fn)
                    tls_cbs.append(fn)
                    rva += 4

        loaded.append({
            "name": os.path.basename(path),
            "path": os.path.abspath(path),
            "base": base,
            "orig_base": orig_base,
            "vma_delta": base - orig_base,
            "mem_size": mem_size,
            "entry": (base + entry_rva) if entry_rva else 0,
            "is_dll": bool(chars & IMAGE_FILE_DLL),
            "mem": mem,
            "reloc_raw": reloc_raw,
            "data_dirs": data_dirs,
            "exports": exports,
            "tls_cbs": tls_cbs,
            "rel_code_roots": rel_code_roots,
            "exec_ranges": exec_ranges,
        })
        if idx == 0:
            entry_addr = loaded[0]["entry"]

    # Resolve 32-bit standard and delay-load IAT/ILT imports across loaded modules + host thunks
    exp_by_dll: Dict[str, Dict[str, int]] = {}
    mod_key_by_alias: Dict[str, str] = {}
    for m in loaded:
        dk = m["name"].lower()
        exp_by_dll[dk] = m["exports"]
        mod_key_by_alias[dk] = dk
        if dk.endswith(".dll"):
            exp_by_dll[dk[:-4]] = m["exports"]
            mod_key_by_alias[dk[:-4]] = dk
    guest_deps: Dict[str, List[str]] = {m["name"].lower(): [] for m in loaded}

    for m in loaded:
        mem = m["mem"]
        mkey = m["name"].lower()

        def _patch_iat(dll: str, src_rva: int, iat_rva: int) -> None:
            dk = dll.lower()
            dep = mod_key_by_alias.get(dk) or (mod_key_by_alias.get(dk[:-4]) if dk.endswith(".dll") else None)
            if dep and dep not in guest_deps[mkey]:
                guest_deps[mkey].append(dep)
            tbl = exp_by_dll.get(dk) or (exp_by_dll.get(dk[:-4]) if dk.endswith(".dll") else None) or {}
            idx = 0
            while src_rva + idx * 4 + 4 <= len(mem) and iat_rva + idx * 4 + 4 <= len(mem):
                ent = struct.unpack_from("<I", mem, src_rva + idx * 4)[0]
                if ent == 0:
                    break
                if ent & 0x80000000:
                    sym = f"#{ent & 0xFFFF}"
                else:
                    sym = read_cstr(mem, (ent & 0x7FFFFFFF) + 2)
                    if "@" in sym and not sym.startswith("?"):
                        # Normalize Win32 stdcall decoration 'ExitProcess@4' -> 'ExitProcess'
                        head, tail = sym.rsplit("@", 1)
                        if tail.isdigit():
                            sym = head.removeprefix("_")
                target = tbl.get(sym)
                if target is None:
                    target = alloc_thunk(dll, sym)
                struct.pack_into("<I", mem, iat_rva + idx * 4, target & 0xFFFFFFFF)
                idx += 1

        imp_rva, imp_sz = m["data_dirs"][1]
        if imp_rva and imp_sz:
            off = imp_rva
            while off + 20 <= len(mem):
                ilt_rva, _ts, _fc, name_rva, iat_rva = struct.unpack_from("<IIIII", mem, off)
                if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
                    break
                _patch_iat(read_cstr(mem, name_rva), ilt_rva if ilt_rva else iat_rva, iat_rva)
                off += 20

        # Delay-load imports (data directory 13, IMAGE_DELAYLOAD_DESCRIPTOR = 32 bytes)
        dimp_rva, dimp_sz = m["data_dirs"][13]
        if dimp_rva and dimp_sz:
            off = dimp_rva
            orig_base = m["orig_base"]
            while off + 32 <= len(mem):
                attrs, name_rva, _mod_h, iat_rva, int_rva, _biat, _uiat, _ts = struct.unpack_from("<IIIIIIII", mem, off)
                if name_rva == 0 and iat_rva == 0:
                    break
                if not (attrs & 1):
                    if name_rva >= orig_base and iat_rva >= orig_base and int_rva >= orig_base:
                        name_rva -= orig_base
                        iat_rva -= orig_base
                        int_rva -= orig_base
                    else:
                        off += 32
                        continue
                if int_rva and iat_rva:
                    _patch_iat(read_cstr(mem, name_rva), int_rva, iat_rva)
                off += 32

        img_path = os.path.join(out_dir, f"{m['name']}.img")
        with open(img_path, "wb") as f:
            f.write(mem)
        reloc_path = os.path.join(out_dir, f"{m['name']}.reloc.pe")
        with open(reloc_path, "wb") as f:
            f.write(m["reloc_raw"])

        roots = []
        if m["entry"]:
            roots.append(m["entry"])
        roots.extend(m["exports"].values())
        roots.extend(m["tls_cbs"])
        roots.extend(m["rel_code_roots"])
        if m["is_dll"] and m["entry"]:
            dll_inits.append({"name": m["name"], "entry": m["entry"], "hmodule": m["base"]})

        modules_out.append({
            "name": m["name"],
            "elf_path": os.path.abspath(reloc_path),
            "image_path": os.path.abspath(img_path),
            "is_main": m is loaded[0],
            "is_pe": True,
            "is_macho": False,
            "base": m["base"],
            "map_addr": m["base"],
            "vma_delta": m["vma_delta"],
            "mem_size": m["mem_size"],
            "entry": m["entry"],
            "exec_ranges": [[lo, hi] for lo, hi in m["exec_ranges"]],
            "tls": {"vaddr": 0, "filesz": 0, "memsz": 0, "tpoff": 0},
            "code_roots": sorted(set(roots)),
            "exports": m["exports"],
        })

    # Order DLL initializers topologically (imported guest DLLs run DllMain first).
    dll_by_key = {d["name"].lower(): d for d in dll_inits}
    ordered_dll_inits: List[dict] = []
    visited: Set[str] = set()

    def visit_dll(key: str) -> None:
        if key in visited:
            return
        visited.add(key)
        for dep in guest_deps.get(key, []):
            visit_dll(dep)
        if key in dll_by_key:
            ordered_dll_inits.append(dll_by_key[key])

    for m in loaded:
        visit_dll(m["name"].lower())

    layout = {
        "arch": "x86",
        "format": "pe32",
        "abi": "win32",
        "platform": "win32",
        "entry": entry_addr,
        "main_symbol": 0,
        "total_tls_size": 0,
        "data_import_base": DATA_IMPORT_BASE_32,
        "modules": modules_out,
        "imports": imports_out,
        "data_imports": [],
        "copy_relocs": [],
        "irelatives": [],
        "init_order": init_order,
        "dll_inits": ordered_dll_inits,
    }
    with open(os.path.join(out_dir, "layout.json"), "w") as f:
        json.dump(layout, f, indent=2)
    return layout


def _extract_i386_slice(raw: bytes) -> bytes:
    magic_be = struct.unpack_from(">I", raw, 0)[0]
    if magic_be == FAT_MAGIC:
        nfat = struct.unpack_from(">I", raw, 4)[0]
        for i in range(nfat):
            ct, _cst, off, sz, _al = struct.unpack_from(">IIIII", raw, 8 + i * 20)
            if ct == CPU_TYPE_I386:
                return raw[off : off + sz]
        raise ValueError("Fat Mach-O has no i386 slice")
    return raw


def prepare_macho32_modules(paths: List[str], out_dir: str) -> dict:
    """Prepare a 32-bit macOS Mach-O i386 executable (or fat binary with i386 slice)."""
    os.makedirs(out_dir, exist_ok=True)
    path = paths[0]
    with open(path, "rb") as f:
        raw = _extract_i386_slice(f.read())

    magic, cputype, _cpusub, _filetype, ncmds, _sizeofcmds, _flags = struct.unpack_from("<IIIIIII", raw, 0)
    if magic != MH_MAGIC or cputype != CPU_TYPE_I386:
        raise ValueError(f"{path}: expected Mach-O 32-bit i386, got magic=0x{magic:x} cpu={cputype}")

    segments = []
    sections = []
    symtab_info = None
    dysymtab_info = None
    entry_addr = 0
    entry_fileoff = None

    pos = 28
    for _ in range(ncmds):
        if pos + 8 > len(raw):
            break
        cmd, cmdsize = struct.unpack_from("<II", raw, pos)
        if cmdsize < 8 or pos + cmdsize > len(raw):
            break
        if cmd == LC_SEGMENT:
            segname_b, vmaddr, vmsize, fileoff, filesize, _mp, _ip, nsects, _fl = struct.unpack_from(
                "<16sIIIIIIII", raw, pos + 8
            )
            segname = segname_b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if segname != "__PAGEZERO" and vmsize > 0:
                segments.append((segname, vmaddr, vmsize, fileoff, filesize))
            spos = pos + 56
            for _s in range(nsects):
                sn_b, gn_b, saddr, ssz, soff, _al, _ro, _nr, sflags, res1, res2 = struct.unpack_from(
                    "<16s16sIIIIIIIII", raw, spos
                )
                sn = sn_b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                gn = gn_b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                sections.append({
                    "sect": sn, "seg": gn, "addr": saddr, "size": ssz,
                    "offset": soff, "flags": sflags, "res1": res1, "res2": res2,
                })
                spos += 68
        elif cmd == LC_SYMTAB:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", raw, pos + 8)
            symtab_info = (symoff, nsyms, stroff, strsize)
        elif cmd == LC_DYSYMTAB:
            # indirectsymoff is at offset +56 in dysymtab_command
            indirectsymoff, nindirectsyms = struct.unpack_from("<II", raw, pos + 56)
            dysymtab_info = (indirectsymoff, nindirectsyms)
        elif cmd == LC_MAIN:
            entry_fileoff = struct.unpack_from("<Q", raw, pos + 8)[0]
        elif cmd == LC_UNIXTHREAD:
            # flavor=1 (i386_THREAD_STATE), count=16 -> eip is register #10 (+16 + 10*4 = +56)
            if cmdsize >= 60:
                entry_addr = struct.unpack_from("<I", raw, pos + 56)[0]
        pos += cmdsize

    if not segments:
        raise ValueError(f"{path}: Mach-O has no loadable segments")

    min_va = min(s[1] for s in segments) & ~0x3FFF
    max_va = align_up(max(s[1] + s[2] for s in segments), 0x4000)
    mem_size = max_va - min_va
    mem = bytearray(mem_size)
    text_vmaddr = 0
    for segname, vmaddr, vmsize, fileoff, filesize in segments:
        if segname == "__TEXT":
            text_vmaddr = vmaddr
        if filesize > 0:
            n = min(filesize, len(raw) - fileoff, max_va - vmaddr)
            if n > 0:
                mem[vmaddr - min_va : vmaddr - min_va + n] = raw[fileoff : fileoff + n]

    if entry_fileoff is not None and not entry_addr:
        entry_addr = text_vmaddr + entry_fileoff

    # Parse nlist32 symbol table
    syms: List[Tuple[str, int, int, int]] = []
    exports: Dict[str, int] = {}
    main_sym = 0
    code_roots: List[int] = []
    if symtab_info:
        symoff, nsyms, stroff, strsize = symtab_info
        for i in range(nsyms):
            n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBHI", raw, symoff + i * 12)
            name = read_cstr(raw, stroff + n_strx) if n_strx < strsize else ""
            syms.append((name, n_type, n_sect, n_value))
            if (n_type & 0xE0) == 0 and (n_type & 0x0E) == 0x0E and n_value >= min_va and n_value < max_va:  # N_SECT
                clean = name[1:] if name.startswith("_") else name
                exports[clean] = n_value
                if clean == "main":
                    main_sym = n_value
                if n_sect == 1:
                    code_roots.append(n_value)

    # Resolve Mach-O indirect symbols (__la_symbol_ptr / __nl_symbol_ptr / __symbol_stub / __jump_table)
    thunk_cursor = THUNK_BASE_32
    imports_by_name: Dict[str, int] = {}
    imports_out: List[dict] = []

    def alloc_imp(sym: str) -> int:
        nonlocal thunk_cursor
        if sym not in imports_by_name:
            addr = thunk_cursor
            thunk_cursor += THUNK_STRIDE_32
            imports_by_name[sym] = addr
            imports_out.append({"name": sym, "dll": None, "addr": addr})
        return imports_by_name[sym]

    if dysymtab_info and syms:
        ind_off, nind = dysymtab_info
        for sec in sections:
            stype = sec["flags"] & 0xFF
            if stype in (6, 7):  # S_NON_LAZY_SYMBOL_POINTERS / S_LAZY_SYMBOL_POINTERS
                cnt = sec["size"] // 4
                for i in range(cnt):
                    idx = sec["res1"] + i
                    if idx < nind:
                        si = struct.unpack_from("<I", raw, ind_off + idx * 4)[0]
                        if si < len(syms):
                            taddr = alloc_imp(syms[si][0])
                            off = (sec["addr"] + i * 4) - min_va
                            if 0 <= off <= len(mem) - 4:
                                struct.pack_into("<I", mem, off, taddr & 0xFFFFFFFF)
            elif stype == 8 and sec["res2"] > 0:  # S_SYMBOL_STUBS (e.g. 5-byte jmp stubs)
                stride = sec["res2"]
                cnt = sec["size"] // stride
                for i in range(cnt):
                    idx = sec["res1"] + i
                    if idx < nind:
                        si = struct.unpack_from("<I", raw, ind_off + idx * 4)[0]
                        if si < len(syms):
                            stub_va = sec["addr"] + i * stride
                            imports_out.append({"name": syms[si][0], "dll": None, "addr": stub_va})

    if entry_addr:
        code_roots.append(entry_addr)
    if main_sym:
        code_roots.append(main_sym)

    mname = os.path.basename(path)
    img_path = os.path.join(out_dir, f"{mname}.img")
    with open(img_path, "wb") as f:
        f.write(mem)
    slice_path = os.path.join(out_dir, f"{mname}.i386.macho")
    with open(slice_path, "wb") as f:
        f.write(raw)

    exec_ranges = [
        [s["addr"], s["addr"] + s["size"]]
        for s in sections
        if s["size"] > 0 and (
            (s["flags"] & 0x80000400) != 0
            or s["sect"] in ("__text", "__stubs", "__stub_helper")
        )
    ]

    layout = {
        "arch": "x86",
        "format": "macho32",
        "abi": "macho32",
        "platform": "macho32",
        "entry": entry_addr,
        "main_symbol": main_sym,
        "total_tls_size": 0,
        "data_import_base": DATA_IMPORT_BASE_32,
        "modules": [{
            "name": mname,
            "elf_path": os.path.abspath(slice_path),
            "image_path": os.path.abspath(img_path),
            "is_main": True,
            "is_pe": False,
            "is_macho": True,
            "base": min_va,
            "map_addr": min_va,
            "vma_delta": 0,
            "mem_size": mem_size,
            "entry": entry_addr,
            "exec_ranges": exec_ranges,
            "tls": {"vaddr": 0, "filesz": 0, "memsz": 0, "tpoff": 0},
            "code_roots": sorted(set(code_roots)),
            "exports": exports,
        }],
        "imports": imports_out,
        "data_imports": [],
        "copy_relocs": [],
        "irelatives": [],
        "init_order": [],
        "dll_inits": [],
    }
    with open(os.path.join(out_dir, "layout.json"), "w") as f:
        json.dump(layout, f, indent=2)
    return layout

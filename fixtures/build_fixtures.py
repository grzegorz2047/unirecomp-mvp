#!/usr/bin/env python3
"""Build clean-room UniRecomp MVP binary test fixtures (.gba, .pkg, .elf, folder)."""

import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
OUT = ROOT / "prebuilt"


def run(cmd):
    subprocess.run(cmd, check=True)


def extract_elf32_text(elf_path: Path) -> bytes:
    """Pure-Python ELF32 .text section extractor (no arm-none-eabi-objcopy needed)."""
    data = elf_path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        raise ValueError(f"{elf_path}: expected 32-bit little-endian ELF")
    e_shoff = struct.unpack_from("<I", data, 32)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 46)

    def read_shdr(idx: int):
        off = e_shoff + idx * e_shentsize
        return struct.unpack_from("<IIIIIIIIII", data, off)

    shstr_sh = read_shdr(e_shstrndx)
    shstr = data[shstr_sh[4] : shstr_sh[4] + shstr_sh[5]]

    for i in range(e_shnum):
        sh = read_shdr(i)
        name_off = sh[0]
        name_end = shstr.index(b"\x00", name_off)
        name = shstr[name_off:name_end].decode("ascii", errors="replace")
        if name == ".text":
            sh_offset, sh_size = sh[4], sh[5]
            return data[sh_offset : sh_offset + sh_size]
    raise ValueError(f"{elf_path}: .text section not found")


def make_gba_rom(code: bytes, title: str, game_code: str, maker_code: str) -> bytes:
    """Wrap clean-room ARM code into a valid GBA ROM header (zeroed Nintendo logo)."""
    if len(title) > 12 or len(game_code) != 4 or len(maker_code) != 2:
        raise ValueError("Invalid GBA header metadata length")
    header = bytearray(0xC0)
    # ARM branch at 0x00 to 0xC0: offset = (0xC0 - (0x00 + 8)) >> 2 = 0x2E
    b_instr = 0xEA000000 | (((0xC0 - 8) >> 2) & 0x00FFFFFF)
    struct.pack_into("<I", header, 0x00, b_instr)
    # 0x04..0x9F deliberately left zeroed (no copyrighted logo bytes)
    header[0xA0 : 0xA0 + len(title)] = title.encode("ascii")
    header[0xAC:0xB0] = game_code.encode("ascii")
    header[0xB0:0xB2] = maker_code.encode("ascii")
    header[0xB2] = 0x96  # Fixed GBA value
    header[0xBC] = 0x00  # Version

    chk = 0
    for b in header[0xA0:0xBD]:
        chk = (chk - b) & 0xFF
    header[0xBD] = (chk - 0x19) & 0xFF

    rom = bytearray(header)
    rom.extend(code)
    # Pad to 4 KB boundary for neatness
    rem = len(rom) % 4096
    if rem:
        rom.extend(b"\x00" * (4096 - rem))
    return bytes(rom)


def make_param_sfo(entries: dict) -> bytes:
    """Build a valid little-endian \\0PSF (param.sfo) table."""
    # Format types: 0x0204 = UTF-8 string (null-terminated), 0x0404 = uint32
    keys = sorted(entries.keys())
    key_blob = bytearray()
    data_blob = bytearray()
    index_rows = []

    for k in keys:
        v = entries[k]
        key_off = len(key_blob)
        key_blob.extend(k.encode("utf-8") + b"\x00")
        data_off = len(data_blob)
        if isinstance(v, int):
            fmt = 0x0404
            raw = struct.pack("<I", v)
            used = 4
            total = 4
        else:
            fmt = 0x0204
            enc = str(v).encode("utf-8") + b"\x00"
            used = len(enc)
            total = (used + 3) & ~3
            raw = enc + b"\x00" * (total - used)
        data_blob.extend(raw)
        index_rows.append((key_off, fmt, used, total, data_off))

    # Align key table to 4 bytes
    while len(key_blob) % 4 != 0:
        key_blob.append(0)

    header_size = 20
    index_size = 16 * len(index_rows)
    key_table_offset = header_size + index_size
    data_table_offset = key_table_offset + len(key_blob)

    out = bytearray()
    out.extend(b"\x00PSF")
    out.extend(struct.pack("<IIII", 0x00000101, key_table_offset, data_table_offset, len(index_rows)))
    for key_off, fmt, used, total, data_off in index_rows:
        out.extend(struct.pack("<HHIII", key_off, fmt, used, total, data_off))
    out.extend(key_blob)
    out.extend(data_blob)
    return bytes(out)


def make_unencrypted_pkg(content_id: str, files: list) -> bytes:
    """Build an unencrypted PlayStation-style \\x7fCNT container with entries & name table."""
    # files: list of (entry_id, filename, payload_bytes)
    ENT_NAME_TABLE = 0x00000200
    name_table = bytearray(b"\x00")  # offset 0 = empty string
    entry_meta = []
    for entry_id, fname, payload in files:
        fn_off = len(name_table)
        name_table.extend(fname.encode("utf-8") + b"\x00")
        entry_meta.append((entry_id, fn_off, payload))

    # Total entries = files + name table
    all_entries = [(ENT_NAME_TABLE, 0, bytes(name_table))] + entry_meta
    entry_count = len(all_entries)
    entry_table_offset = 0x2000
    header_size = 0x2000
    body_offset = entry_table_offset + entry_count * 32

    entry_table = bytearray()
    body = bytearray()
    cursor = body_offset
    for entry_id, fn_off, payload in all_entries:
        # 32-byte big-endian PKG entry descriptor:
        # u32 id, u32 filename_offset, u32 flags1 (0 = unencrypted), u32 flags2,
        # u32 offset, u32 size, u64 pad
        flags1 = 0x00000000
        flags2 = 0x00000000
        entry_table.extend(
            struct.pack(">IIIIIIQ", entry_id, fn_off, flags1, flags2, cursor, len(payload), 0)
        )
        body.extend(payload)
        pad = (16 - (len(payload) % 16)) % 16
        body.extend(b"\x00" * pad)
        cursor += len(payload) + pad

    header = bytearray(header_size)
    header[0:4] = b"\x7fCNT"
    # Standard big-endian CNT layout fields used by parser
    struct.pack_into(">I", header, 0x04, 0x00000001)  # pkg_type (homebrew/unencrypted)
    struct.pack_into(">I", header, 0x08, 0x00000000)  # pkg_0x08
    struct.pack_into(">I", header, 0x0C, 0x00000000)  # file_count (unused)
    struct.pack_into(">I", header, 0x10, entry_count)  # entry_count
    struct.pack_into(">I", header, 0x14, 0x00000000)  # sc_entry_count
    struct.pack_into(">H", header, 0x18, entry_count)  # entry_count_2
    struct.pack_into(">I", header, 0x18 + 0, (entry_count << 16) | 0x0000)
    struct.pack_into(">I", header, 0x18, entry_table_offset)  # table_offset at 0x18
    struct.pack_into(">I", header, 0x1C, len(entry_table))  # entry_data_size
    struct.pack_into(">Q", header, 0x20, body_offset)  # body_offset
    struct.pack_into(">Q", header, 0x28, len(body))  # body_size
    cid_bytes = content_id.encode("ascii")[:36]
    header[0x40 : 0x40 + len(cid_bytes)] = cid_bytes
    struct.pack_into(">I", header, 0x74, 0x00000000)  # content_flags (unencrypted)

    return bytes(header) + bytes(entry_table) + bytes(body)


def patch_elf_osabi(elf_path: Path, osabi: int) -> bytes:
    b = bytearray(elf_path.read_bytes())
    if b[:4] != b"\x7fELF":
        raise ValueError(f"{elf_path}: not an ELF file")
    b[7] = osabi
    return bytes(b)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    folder_out = OUT / "demo_folder"
    assets_out = folder_out / "assets"
    assets_out.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        # 1. GBA Mode 3 demo
        mode3_o = tmp / "demo_mode3.o"
        run(["clang", "--target=armv4t-none-eabi", "-c", str(SRC / "demo_mode3.s"), "-o", str(mode3_o)])
        mode3_code = extract_elf32_text(mode3_o)
        mode3_rom = make_gba_rom(mode3_code, "UNIRMODE3", "UR01", "UR")
        (OUT / "demo_mode3.gba").write_bytes(mode3_rom)

        # 2. GBA trap demo (for AI review & shim synthesis)
        trap_o = tmp / "demo_trap.o"
        run(["clang", "--target=armv4t-none-eabi", "-c", str(SRC / "demo_trap.s"), "-o", str(trap_o)])
        trap_code = extract_elf32_text(trap_o)
        trap_rom = make_gba_rom(trap_code, "UNIRTRAP", "UR02", "UR")
        (OUT / "demo_trap.gba").write_bytes(trap_rom)

        # 2b. GBA ARMv4T crt0 + Thumb + Mode 0 + OBJ + LZ77 + IRQ demo
        crt0_o = tmp / "demo_crt0_thumb.o"
        run(["clang", "--target=armv4t-none-eabi", "-c", str(SRC / "demo_crt0_thumb.s"), "-o", str(crt0_o)])
        crt0_code = extract_elf32_text(crt0_o)
        crt0_rom = make_gba_rom(crt0_code, "UNIRCRT0", "UR03", "UR")
        (OUT / "demo_crt0_thumb.gba").write_bytes(crt0_rom)

        # 3. Unencrypted homebrew PKG with param.sfo + Orbis-ABI x86-64 eboot.bin
        eboot_o = tmp / "demo_orbis_eboot.o"
        eboot_elf = tmp / "eboot.bin"
        run(["clang", "--target=x86_64-unknown-linux-gnu", "-c", str(SRC / "demo_orbis_eboot.s"), "-o", str(eboot_o)])
        run(["ld", "-nostdlib", "-static", "-Ttext=0x400000", str(eboot_o), "-o", str(eboot_elf)])
        eboot_bytes = patch_elf_osabi(eboot_elf, 9)  # ELFOSABI_FREEBSD / Orbis convention

        sfo_bytes = make_param_sfo(
            {
                "APP_TYPE": 1,
                "APP_VER": "01.00",
                "CATEGORY": "gd",
                "CONTENT_ID": "IV0000-UNIR00001_00-UNIRECOMPMVPDEMO",
                "TITLE": "UniRecomp Homebrew Demo",
                "TITLE_ID": "UNIR00001",
                "VERSION": "01.00",
            }
        )
        pkg_bytes = make_unencrypted_pkg(
            "IV0000-UNIR00001_00-UNIRECOMPMVPDEMO",
            [
                (0x00001000, "param.sfo", sfo_bytes),
                (0x00001200, "eboot.bin", eboot_bytes),
            ],
        )
        (OUT / "demo_homebrew.pkg").write_bytes(pkg_bytes)

        # 4. Linux-ELF folder bundle
        payload_o = tmp / "demo_linux_payload.o"
        payload_elf = folder_out / "payload.elf"
        run(["clang", "--target=x86_64-unknown-linux-gnu", "-c", str(SRC / "demo_linux_payload.s"), "-o", str(payload_o)])
        run(["ld", "-nostdlib", "-static", "-Ttext=0x400000", str(payload_o), "-o", str(payload_elf)])

        manifest = {
            "name": "UniRecomp Demo Folder Bundle",
            "version": "0.1.0",
            "entrypoint": "payload.elf",
            "abi": "linux-sysv",
            "description": "Clean-room folder bundle exercising directory detection, VFS mounting, and x86-64 UniIR lifting.",
        }
        (folder_out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        (assets_out / "info.txt").write_text("Clean-room sample asset mounted inside UniRecomp VFS.\n", encoding="utf-8")

    print("Built fixtures successfully in", OUT)
    for p in sorted(OUT.rglob("*")):
        if p.is_file():
            print(f"  {p.relative_to(OUT)}: {p.stat().st_size} bytes")


if __name__ == "__main__":
    main()

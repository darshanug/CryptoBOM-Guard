#!/usr/bin/env python3
"""Generate the binary fixtures used for the example scanner outputs.

Writes `md5-init.elf` (a minimal ELF64 with a `.symtab` entry named `MD5_Init`)
and `oci-image.tar` (an OCI image archive with a gzip-compressed layer) into the
output directory (default: `examples/fixtures` next to this script).
"""
from __future__ import annotations

import gzip
import io
import struct
import sys
import tarfile
from pathlib import Path


def align8(value: int) -> int:
    return (value + 7) & ~7


def build_elf64_with_symbol(symbol: str) -> bytes:
    """Mirror the Rust unit-test builder for a minimal ELF64 with one symbol."""
    strtab = b"\0" + symbol.encode("ascii") + b"\0"
    shstrtab = b"\0.strtab\0.symtab\0.shstrtab\0"
    strtab_off = 64
    shstrtab_off = strtab_off + len(strtab)
    symtab_off = align8(shstrtab_off + len(shstrtab))

    symtab = bytearray(24)  # STN_UNDEF
    symtab += struct.pack("<I", 1)  # st_name -> strtab[1]
    symtab += bytes([0x12, 0])  # STB_GLOBAL | STT_FUNC, st_other
    symtab += struct.pack("<H", 1)  # st_shndx
    symtab += struct.pack("<Q", 0)  # st_value
    symtab += struct.pack("<Q", len(symbol))  # st_size

    shoff = align8(symtab_off + len(symtab))
    elf = bytearray(shoff + 4 * 64)

    elf[0:4] = b"\x7fELF"
    elf[4] = 2  # ELFCLASS64
    elf[5] = 1  # ELFDATA2LSB
    elf[6] = 1  # EV_CURRENT
    struct.pack_into("<H", elf, 16, 2)  # ET_EXEC
    struct.pack_into("<H", elf, 18, 62)  # EM_X86_64
    struct.pack_into("<I", elf, 20, 1)  # e_version
    struct.pack_into("<Q", elf, 40, shoff)  # e_shoff
    struct.pack_into("<H", elf, 52, 64)  # e_ehsize
    struct.pack_into("<H", elf, 58, 64)  # e_shentsize
    struct.pack_into("<H", elf, 60, 4)  # e_shnum
    struct.pack_into("<H", elf, 62, 3)  # e_shstrndx

    elf[strtab_off : strtab_off + len(strtab)] = strtab
    elf[shstrtab_off : shstrtab_off + len(shstrtab)] = shstrtab
    elf[symtab_off : symtab_off + len(symtab)] = symtab

    def section_header(
        name: int,
        kind: int,
        offset: int,
        size: int,
        link: int,
        info: int,
        align: int,
        entsize: int,
    ) -> bytes:
        header = bytearray(64)
        struct.pack_into("<I", header, 0, name)
        struct.pack_into("<I", header, 4, kind)
        struct.pack_into("<Q", header, 24, offset)
        struct.pack_into("<Q", header, 32, size)
        struct.pack_into("<I", header, 40, link)
        struct.pack_into("<I", header, 44, info)
        struct.pack_into("<Q", header, 48, align)
        struct.pack_into("<Q", header, 56, entsize)
        return bytes(header)

    sections = [
        bytes(64),
        section_header(1, 3, strtab_off, len(strtab), 0, 0, 1, 0),  # .strtab
        section_header(9, 2, symtab_off, len(symtab), 1, 1, 8, 24),  # .symtab
        section_header(17, 3, shstrtab_off, len(shstrtab), 0, 0, 1, 0),  # .shstrtab
    ]
    for index, section in enumerate(sections):
        start = shoff + index * 64
        elf[start : start + 64] = section
    return bytes(elf)


def build_tar(entries: list[tuple[str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def build_oci_archive(layers: list[tuple[str, bytes | None]]) -> bytes:
    """Mirror the CLI test helper `build_oci_archive` (index -> manifest -> blobs)."""
    manifest_hex = "f" * 64
    config_hex = "0" * 64
    layers_json = ",".join(
        '{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip",'
        f'"digest":"sha256:{layer_hex}","size":{0 if blob is None else len(blob)}}}'
        for layer_hex, blob in layers
    )
    manifest = (
        '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",'
        f'"config":{{"mediaType":"application/vnd.oci.image.config.v1+json",'
        f'"digest":"sha256:{config_hex}","size":2}},"layers":[{layers_json}]}}'
    )
    index = (
        '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json",'
        f'"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json",'
        f'"digest":"sha256:{manifest_hex}","size":{len(manifest)}}}]}}'
    )
    entries: list[tuple[str, bytes]] = [
        ("index.json", index.encode("utf-8")),
        (f"blobs/sha256/{manifest_hex}", manifest.encode("utf-8")),
    ]
    for layer_hex, blob in layers:
        if blob is not None:
            entries.append((f"blobs/sha256/{layer_hex}", blob))
    return build_tar(entries)


def main(argv: list[str]) -> int:
    out_dir = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent / "fixtures"
    out_dir.mkdir(parents=True, exist_ok=True)

    elf = build_elf64_with_symbol("MD5_Init")
    (out_dir / "md5-init.elf").write_bytes(elf)

    layer_hex = "0123456789ab" + "0" * (64 - len("0123456789ab"))
    layer_payload = bytes([0xFF] * 8) + bytes.fromhex("637c777bf26b6fc5") + bytes([0x00] * 8)
    layer_tar = build_tar([("usr/lib/liba.so", layer_payload)])
    layer_gz = gzip.compress(layer_tar, mtime=0)
    oci = build_oci_archive([(layer_hex, layer_gz)])
    (out_dir / "oci-image.tar").write_bytes(oci)

    print(out_dir / "md5-init.elf")
    print(out_dir / "oci-image.tar")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

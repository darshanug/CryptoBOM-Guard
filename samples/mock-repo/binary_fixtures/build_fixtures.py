#!/usr/bin/env python3
"""Deterministically build the mock-repo binary and container fixtures.

Writes the following files into the output directory (default: the directory
containing this script):

- weak_service.elf: non-executable ELF64 relocatable object defining the
  symbols MD5_Init, SHA1_Init, EVP_des_cbc and RSA_generate_key, plus the byte
  constants for the AES S-box, SHA-1 H0 and an RSA OID.
- stripped_service.elf: the same byte constants with no symbol table.
- weak_image_classic.tar: classic docker-save style archive with
  layer_a/layer.tar containing weak_service.elf.
- weak_image_oci.tar: OCI image layout archive with one gzip-compressed layer
  containing weak_service.elf.

Only the Python standard library is used. Timestamps are fixed to 0, archive
entries are sorted by name, and no randomness is used, so repeated runs are
byte-identical.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import struct
import sys
import tarfile
from pathlib import Path

FIXED_MTIME = 0
FIXED_MODE = 0o644
FIXED_UID = 0
FIXED_GID = 0

# Patterns defined by binary-scanner/signatures.json.
AES_SBOX = bytes.fromhex("637c777bf26b6fc5")
SHA1_H0 = bytes.fromhex("67452301")
RSA_OID = bytes.fromhex("2a864886f70d010101")
CONSTANTS = AES_SBOX + SHA1_H0 + RSA_OID
SYMBOLS = ("MD5_Init", "SHA1_Init", "EVP_des_cbc", "RSA_generate_key")

ELF_TYPE_REL = 1  # ET_REL: non-executable relocatable object, no program headers
ELF_MACHINE_X86_64 = 62
SECTION_NULL = 0
SECTION_PROGBITS = 1
SECTION_SYMTAB = 2
SECTION_STRTAB = 3


def _align8(value: int) -> int:
    return (value + 7) & ~7


def _section_header(
    name: int,
    kind: int,
    flags: int,
    offset: int,
    size: int,
    link: int,
    info: int,
    align: int,
    entsize: int,
) -> bytes:
    return struct.pack(
        "<IIQQQQIIQQ",
        name,
        kind,
        flags,
        0,  # sh_addr
        offset,
        size,
        link,
        info,
        align,
        entsize,
    )


def _string_table(names: list[str]) -> tuple[bytes, dict[str, int]]:
    table = bytearray(b"\0")
    offsets: dict[str, int] = {}
    for name in names:
        offsets[name] = len(table)
        table += name.encode("ascii") + b"\0"
    return bytes(table), offsets


def build_elf(include_symbols: bool) -> bytes:
    """Build a minimal little-endian ELF64 object with a .rodata constants block."""
    rodata = CONSTANTS
    name_offsets: list[int] = []
    if include_symbols:
        strtab = bytearray(b"\0")
        for symbol in SYMBOLS:
            name_offsets.append(len(strtab))
            strtab += symbol.encode("ascii") + b"\0"
        symtab = bytearray(24)  # STN_UNDEF
        for name_offset, symbol in zip(name_offsets, SYMBOLS):
            symtab += struct.pack(
                "<IBBHQQ",
                name_offset,
                0x12,  # STB_GLOBAL | STT_FUNC
                0,  # st_other
                1,  # st_shndx: .rodata (section 1)
                0,  # st_value
                len(symbol),
            )

    section_names = [".rodata"]
    if include_symbols:
        section_names.extend([".strtab", ".symtab"])
    section_names.append(".shstrtab")
    shstrtab, shstr_offsets = _string_table(section_names)

    offsets: dict[str, int] = {".rodata": 64}
    cursor = offsets[".rodata"] + len(rodata)
    if include_symbols:
        cursor = _align8(cursor)
        offsets[".strtab"] = cursor
        cursor += len(strtab)
        cursor = _align8(cursor)
        offsets[".symtab"] = cursor
        cursor += len(symtab)
    offsets[".shstrtab"] = cursor
    cursor += len(shstrtab)
    shoff = _align8(cursor)

    sections: list[bytes] = [bytes(64)]  # section 0: SHT_NULL
    sections.append(
        _section_header(
            shstr_offsets[".rodata"],
            SECTION_PROGBITS,
            0x2,  # SHF_ALLOC
            offsets[".rodata"],
            len(rodata),
            0,
            0,
            8,
            0,
        )
    )
    if include_symbols:
        strtab_index = len(sections)
        sections.append(
            _section_header(
                shstr_offsets[".strtab"],
                SECTION_STRTAB,
                0,
                offsets[".strtab"],
                len(strtab),
                0,
                0,
                1,
                0,
            )
        )
        sections.append(
            _section_header(
                shstr_offsets[".symtab"],
                SECTION_SYMTAB,
                0,
                offsets[".symtab"],
                len(symtab),
                strtab_index,
                1,  # one local symbol before the four global symbols
                8,
                24,
            )
        )
    shstrtab_index = len(sections)
    sections.append(
        _section_header(
            shstr_offsets[".shstrtab"],
            SECTION_STRTAB,
            0,
            offsets[".shstrtab"],
            len(shstrtab),
            0,
            0,
            1,
            0,
        )
    )

    ident = bytearray(16)
    ident[0:4] = b"\x7fELF"
    ident[4] = 2  # ELFCLASS64
    ident[5] = 1  # ELFDATA2LSB
    ident[6] = 1  # EV_CURRENT
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        bytes(ident),
        ELF_TYPE_REL,
        ELF_MACHINE_X86_64,
        1,  # e_version
        0,  # e_entry
        0,  # e_phoff
        shoff,
        0,  # e_flags
        64,  # e_ehsize
        0,  # e_phentsize
        0,  # e_phnum
        64,  # e_shentsize
        len(sections),
        shstrtab_index,
    )

    elf = bytearray(shoff + len(sections) * 64)
    elf[0:64] = header
    elf[offsets[".rodata"] : offsets[".rodata"] + len(rodata)] = rodata
    if include_symbols:
        elf[offsets[".strtab"] : offsets[".strtab"] + len(strtab)] = strtab
        elf[offsets[".symtab"] : offsets[".symtab"] + len(symtab)] = symtab
    elf[offsets[".shstrtab"] : offsets[".shstrtab"] + len(shstrtab)] = shstrtab
    for index, section in enumerate(sections):
        start = shoff + index * 64
        elf[start : start + 64] = section
    return bytes(elf)


def build_tar(entries: list[tuple[str, bytes]]) -> bytes:
    """Build a deterministic GNU tar archive with entries sorted by path."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for name, data in sorted(entries, key=lambda item: item[0]):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = FIXED_MODE
            info.uid = FIXED_UID
            info.gid = FIXED_GID
            info.uname = ""
            info.gname = ""
            info.mtime = FIXED_MTIME
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _compact_json(document: object) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_oci_archive(layer_tar: bytes) -> bytes:
    """Build an OCI image layout archive with one deterministic gzip layer."""
    config_blob = _compact_json(
        {
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {
                "type": "layers",
                "diff_ids": [
                    "sha256:" + hashlib.sha256(layer_tar).hexdigest()
                ],
            },
        }
    )
    layer_blob = gzip.compress(layer_tar, compresslevel=9, mtime=FIXED_MTIME)
    manifest = _compact_json(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": "sha256:" + hashlib.sha256(config_blob).hexdigest(),
                "size": len(config_blob),
            },
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": "sha256:" + hashlib.sha256(layer_blob).hexdigest(),
                    "size": len(layer_blob),
                }
            ],
        }
    )
    index = _compact_json(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "sha256:" + hashlib.sha256(manifest).hexdigest(),
                    "size": len(manifest),
                }
            ],
        }
    )
    entries = [
        ("blobs/sha256/" + hashlib.sha256(config_blob).hexdigest(), config_blob),
        ("blobs/sha256/" + hashlib.sha256(layer_blob).hexdigest(), layer_blob),
        ("blobs/sha256/" + hashlib.sha256(manifest).hexdigest(), manifest),
        ("index.json", index),
        ("oci-layout", _compact_json({"imageLayoutVersion": "1.0.0"})),
    ]
    return build_tar(entries)


def build_fixtures(out_dir: Path) -> list[Path]:
    weak_elf = build_elf(include_symbols=True)
    stripped_elf = build_elf(include_symbols=False)
    classic_layer = build_tar([("weak_service.elf", weak_elf)])
    classic_archive = build_tar([("layer_a/layer.tar", classic_layer)])
    oci_archive = build_oci_archive(build_tar([("weak_service.elf", weak_elf)]))

    fixtures = {
        "weak_service.elf": weak_elf,
        "stripped_service.elf": stripped_elf,
        "weak_image_classic.tar": classic_archive,
        "weak_image_oci.tar": oci_archive,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, data in fixtures.items():
        path = out_dir / name
        path.write_bytes(data)
        written.append(path)
    return written


def main(argv: list[str]) -> int:
    out_dir = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent
    for path in build_fixtures(out_dir):
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

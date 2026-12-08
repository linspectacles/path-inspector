"""Shared bounded ELF header interpretation for Path Inspector.

This module interprets supplied bytes only; source acquisition and identity
verification remain the responsibilities of the Integrity and Hex callers.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct

ELF_TYPE = {0: "None", 1: "Relocatable", 2: "Executable", 3: "Shared Object", 4: "Core"}
ELF_MACHINE = {
    0: "None", 3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM",
    62: "x86-64", 183: "AArch64", 243: "RISC-V", 258: "LoongArch",
}

# Elf32_Shdr and Elf64_Shdr minimum record sizes and defined sentinel values.
PN_XNUM = 0xffff
SHN_XINDEX = 0xffff
SHN_LORESERVE = 0xff00


@dataclass(frozen=True)
class ELFHeader:
    # "not_elf", "invalid", "needs_section_zero", or "valid". Only valid
    # headers supply interpreted fields. The intermediate status stays internal.
    status: str
    reason: str = ""
    elf_class: int | None = None
    byte_order: str = ""
    object_type: str = ""
    architecture: str = ""
    osabi: int | None = None
    endian_prefix: str = ""
    program_header_offset: int = 0
    program_header_entry_size: int = 0
    program_header_count: int = 0
    section_zero_offset: int = 0
    section_zero_entry_size: int = 0


def parse_elf_header(blob: bytes, *, file_size: int | None = None,
                     section_zero: bytes | None = None) -> ELFHeader:
    """Validate ELF32/ELF64 headers and declared header-table bounds.

    If extended numbering requires section-header entry zero, return a bounded
    ``needs_section_zero`` request. The caller fetches only 40 or 64 bytes
    from its already-open, verified source and calls this function again with
    ``section_zero``. No file I/O or Qt dependency is introduced here.

    This validates headers/tables, not segment or section payload contents.
    """
    magic = b"\x7fELF"
    if blob[:4] != magic:
        if blob and len(blob) < len(magic) and magic.startswith(blob):
            return ELFHeader("invalid", "Incomplete ELF magic")
        return ELFHeader("not_elf")
    if len(blob) < 16:
        return ELFHeader("invalid", "Incomplete ELF identification")
    cls, data, ident_version = blob[4], blob[5], blob[6]
    if cls not in (1, 2):
        return ELFHeader("invalid", f"Unsupported ELF class {cls}")
    if data not in (1, 2):
        return ELFHeader("invalid", f"Unsupported ELF byte order {data}")
    if ident_version != 1:
        return ELFHeader("invalid", f"Unsupported ELF identification version {ident_version}")
    header_size = 52 if cls == 1 else 64
    section_size = 40 if cls == 1 else 64
    program_size = 32 if cls == 1 else 56
    if len(blob) < header_size:
        return ELFHeader("invalid", f"Incomplete ELF{'32' if cls == 1 else '64'} header")
    if file_size is not None and file_size < header_size:
        return ELFHeader("invalid", "Declared ELF header exceeds file size")
    prefix = "<" if data == 1 else ">"
    e_version = struct.unpack_from(prefix + "I", blob, 20)[0]
    if e_version != 1:
        return ELFHeader("invalid", f"Unsupported ELF object version {e_version}")
    obj_type, machine = struct.unpack_from(prefix + "HH", blob, 16)
    if cls == 1:
        phoff, shoff = struct.unpack_from(prefix + "II", blob, 28)
        ehsize, phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(prefix + "HHHHHH", blob, 40)
    else:
        phoff, shoff = struct.unpack_from(prefix + "QQ", blob, 32)
        ehsize, phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(prefix + "HHHHHH", blob, 52)
    if ehsize != header_size:
        return ELFHeader("invalid", f"Invalid ELF header size {ehsize}; expected {header_size}")

    # SHN_LORESERVE marks reserved direct encodings. Large section counts
    # use e_shnum=0 and section-zero sh_size; large section-name indexes use
    # e_shstrndx=SHN_XINDEX and section-zero sh_link. These checks must run
    # on the original 16-bit header fields, before extended values resolve.
    if SHN_LORESERVE <= shnum:
        return ELFHeader("invalid", "Reserved direct section-header count; use extended numbering")
    if SHN_LORESERVE <= shstrndx < SHN_XINDEX:
        return ELFHeader("invalid", "Reserved direct section-name index; use extended numbering")

    # With no section table e_shnum=0 means no sections. With e_shoff!=0 it
    # denotes extended numbering, whose true count is in section zero.
    has_sections = shoff != 0
    if shnum and not has_sections:
        return ELFHeader("invalid", "Section-header count without a section table")
    if shstrndx not in (0, SHN_XINDEX) and not has_sections:
        return ELFHeader("invalid", "Section-name index without a section table")
    if shstrndx == SHN_XINDEX and not has_sections:
        return ELFHeader("invalid", "Extended section-name index without a section table")
    if has_sections:
        if shoff < header_size or shentsize < section_size:
            return ELFHeader("invalid", "Invalid section-header table layout")
        if file_size is not None and shoff + shentsize > file_size:
            return ELFHeader("invalid", "Section-header entry zero exceeds file size")

    needs_zero = (has_sections and shnum == 0) or phnum == PN_XNUM or shstrndx == SHN_XINDEX
    if needs_zero:
        if not has_sections:
            return ELFHeader("invalid", "Extended numbering requires section-header entry zero")
        if section_zero is None:
            return ELFHeader("needs_section_zero", "Extended ELF numbering",
                             section_zero_offset=shoff, section_zero_entry_size=section_size)
        if len(section_zero) < section_size:
            return ELFHeader("invalid", "Incomplete section-header entry zero")
        if cls == 1:
            zero_size, zero_link, zero_info = struct.unpack_from(prefix + "III", section_zero, 20)
        else:
            zero_size = struct.unpack_from(prefix + "Q", section_zero, 32)[0]
            zero_link, zero_info = struct.unpack_from(prefix + "II", section_zero, 40)
        if shnum == 0:
            shnum = zero_size
            if shnum < SHN_LORESERVE:
                return ELFHeader("invalid", "Invalid extended section-header count")
        if phnum == PN_XNUM:
            phnum = zero_info
            if phnum < PN_XNUM:
                return ELFHeader("invalid", "Invalid extended program-header count")
        if shstrndx == SHN_XINDEX:
            shstrndx = zero_link
            if shstrndx < SHN_LORESERVE:
                return ELFHeader("invalid", "Invalid extended section-name index")

    if has_sections:
        if shnum == 0:
            return ELFHeader("invalid", "Empty section-header table")
        if file_size is not None and shoff + shentsize * shnum > file_size:
            return ELFHeader("invalid", "Section-header table exceeds file size")
        if shstrndx and shstrndx >= shnum:
            return ELFHeader("invalid", "Section-name index exceeds section count")

    if phnum:
        if phoff < header_size or phentsize < program_size:
            return ELFHeader("invalid", "Invalid program-header table layout")
        if file_size is not None and phoff + phentsize * phnum > file_size:
            return ELFHeader("invalid", "Program-header table exceeds file size")
    return ELFHeader(
        "valid", elf_class=cls,
        byte_order="Little endian" if data == 1 else "Big endian",
        object_type=ELF_TYPE.get(obj_type, f"ELF type {obj_type}"),
        architecture=ELF_MACHINE.get(machine, f"Machine {machine}"),
        osabi=blob[7], endian_prefix=prefix,
        program_header_offset=phoff, program_header_entry_size=phentsize,
        program_header_count=phnum,
    )

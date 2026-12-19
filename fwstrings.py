#!/usr/bin/env python3
"""fwstrings - zero-dependency firmware triage.

Features
--------
* ASCII / UTF-16LE / UTF-16BE string extraction with file offsets
* Block entropy map normalized to the expected entropy of uniform data
* Container detection with header validation (ELF, PE, Mach-O, uImage, DTB, ...)
* Embedded signature carving from one shared signature table
* CPU architecture heuristics for raw images (ARM, AArch64, MIPS, x86,
  PowerPC, RISC-V)
* Human-readable report, JSON, and plain-text strings output

The architecture detector is heuristic by design: it reports a score and the
evidence it used, not a guarantee. For ELF/PE/Mach-O/uImage the answer comes
from the format header when that header is structurally valid (`status=ok`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import mmap
import os
import re
import shutil
import stat
import struct
import sys
import tempfile
import zlib
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import (
    Callable,
    Dict,
    Iterator,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
    TypedDict,
    cast,
)

VERSION = "1.2.1"

DEFAULT_MIN_LEN = 4
MAX_MIN_LEN = 65536
DEFAULT_BLOCK_SIZE = 4096
MIN_BLOCK_SIZE = 16
MAX_ENTROPY_BLOCKS = 65536
DEFAULT_MAX_STRINGS = 5000
DEFAULT_STRINGS_LIMIT = 40
DEFAULT_MAP_WIDTH = 72
DEFAULT_MAP_ROWS = 40
MAX_MAP_ROWS = 200
DEFAULT_CARVE_LIMIT = 8
MAX_FAT_ARCH = 30
TAR_MAGIC_OFFSET = 257
# RFC 1952 OS ids plus 19 used by newer zlib builds on macOS.
GZIP_OS_CODES = frozenset(range(14)) | {19, 255}
ARCH_WINDOWS = 16
UTF16_RUN_LIMIT = 1024
UTF16_REALIGN_MIN_PREFIX = 2

ENCODINGS = ("ascii", "utf16le", "utf16be")
DEFAULT_ENCODINGS = ("ascii", "utf16le")
UTF16_ENCODINGS = ("utf16le", "utf16be")


# ---------------------------------------------------------------------------
# JSON shapes
# ---------------------------------------------------------------------------

class FormatDict(TypedDict):
    kind: str
    label: str
    bits: Optional[int]
    endian: Optional[str]
    arch: Optional[str]
    detail: str
    status: str


class StringHit(TypedDict):
    offset: int
    text: str


class ArchCandidateDict(TypedDict):
    name: str
    score: int
    confidence: str
    evidence: List[str]


class ArchDict(TypedDict):
    best: Optional[ArchCandidateDict]
    candidates: List[ArchCandidateDict]
    note: Optional[str]


class EmbeddedHit(TypedDict):
    offset: int
    type: str


EntropyBlock = TypedDict(
    "EntropyBlock",
    {
        "offset": int,
        "size": int,
        "entropy": float,
        "class": str,
        "partial": bool,
    },
)


class EntropySummary(TypedDict):
    mean: float
    max: float
    max_offset: int
    high_pct: float
    blocks: List[EntropyBlock]
    block_size: int
    requested_block_size: int
    block_size_adjusted: bool
    complete_blocks: int
    partial_blocks: int
    partial_included: bool


class Report(TypedDict):
    tool: str
    version: str
    file: str
    size: int
    sha256: str
    format: FormatDict
    arch: ArchDict
    strings: Dict[str, List[StringHit]]
    strings_truncated: Dict[str, bool]
    truncated: bool
    entropy: EntropySummary
    embedded: List[EmbeddedHit]
    embedded_truncated: bool


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _words(data: bytes, count: int, endian: str) -> List[int]:
    """Read up to *count* 32-bit words from the start of *data*."""
    n = min(count, len(data) // 4)
    if n <= 0:
        return []
    return list(struct.unpack_from(endian + ("I" * n), data, 0))


def _hex(value: int) -> str:
    return "0x%08x" % value


def _unique(items: Sequence[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


@dataclass
class FormatInfo:
    kind: str
    label: str
    bits: Optional[int] = None
    endian: Optional[str] = None
    arch: Optional[str] = None
    detail: str = ""
    status: str = "ok"

    def to_dict(self) -> FormatDict:
        return {
            "kind": self.kind,
            "label": self.label,
            "bits": self.bits,
            "endian": self.endian,
            "arch": self.arch,
            "detail": self.detail,
            "status": self.status,
        }


# ---------------------------------------------------------------------------
# Container / format detection
# ---------------------------------------------------------------------------

ELF_MACHINES = {
    0x03: "x86",
    0x08: "MIPS",
    0x14: "PowerPC",
    0x15: "PowerPC64",
    0x28: "ARM",
    0x2A: "SuperH",
    0x32: "IA-64",
    0x3E: "x86-64",
    0x53: "AVR",
    0x5E: "Xtensa",
    0x69: "MSP430",
    0xB7: "AArch64",
    0xF3: "RISC-V",
}
ELF_BITS = {1: 32, 2: 64}
ELF_ENDIAN = {1: "little", 2: "big"}
ELF_HEADER_SIZES = {1: 52, 2: 64}

PE_MACHINES = {
    0x014C: "x86",
    0x8664: "x86-64",
    0x01C0: "ARM",
    0x01C4: "ARMv7 (Thumb-2)",
    0x0200: "IA-64",
    0x5032: "RISC-V 32",
    0x5064: "RISC-V 64",
    0xAA64: "ARM64",
}
PE_OPT_MAGIC_BITS = {0x10B: 32, 0x20B: 64}

MACHO_MAGICS = {
    b"\xce\xfa\xed\xfe": ("32-bit little-endian", "little", 32),
    b"\xcf\xfa\xed\xfe": ("64-bit little-endian", "little", 64),
    b"\xfe\xed\xfa\xce": ("32-bit big-endian", "big", 32),
    b"\xfe\xed\xfa\xcf": ("64-bit big-endian", "big", 64),
}

MACHO_CPUS = {
    7: "x86",
    0x01000007: "x86-64",
    12: "ARM",
    0x0100000C: "ARM64",
    18: "PowerPC",
    0x01000012: "PowerPC64",
}

UIMAGE_ARCH = {
    2: "ARM",
    3: "x86",
    5: "MIPS",
    7: "PowerPC",
    22: "ARM64",
    24: "x86-64",
    26: "RISC-V",
}

UIMAGE_COMP = {
    0: "none",
    1: "gzip",
    2: "bzip2",
    3: "lzma",
    4: "lzo",
    5: "lz4",
    6: "zstd",
}


@dataclass(frozen=True)
class SignatureMatch:
    status: str = "ok"
    detail: str = ""
    arch: Optional[str] = None
    bits: Optional[int] = None
    endian: Optional[str] = None
    label_suffix: str = ""


Validator = Callable[[bytes, int], Optional[SignatureMatch]]


def _parse_elf_header(
    data: bytes, fmt: str, bits: int, ei_version: int
) -> Tuple[Optional[int], List[str], bool]:
    """Return (e_machine, issues, truncated) for an ELF header."""
    header_size = ELF_HEADER_SIZES[1 if bits == 32 else 2]
    issues: List[str] = []
    truncated = len(data) < header_size
    if ei_version != 1:
        issues.append("EI_VERSION=%d" % ei_version)
    if truncated:
        issues.append("header truncated (%d < %d bytes)" % (len(data), header_size))
    machine: Optional[int] = None
    if len(data) >= 20:
        machine = struct.unpack_from(fmt + "H", data, 18)[0]
    else:
        truncated = True
        issues.append("e_machine unavailable")
    if len(data) >= 24:
        e_version = struct.unpack_from(fmt + "I", data, 20)[0]
        if e_version != 1:
            issues.append("e_version=%d" % e_version)
    else:
        truncated = True
        issues.append("e_version unavailable")
    if len(data) >= header_size:
        ehsize_offset = 40 if bits == 32 else 52
        e_ehsize = struct.unpack_from(fmt + "H", data, ehsize_offset)[0]
        if e_ehsize != header_size:
            issues.append("e_ehsize=%d (expected %d)" % (e_ehsize, header_size))
    return machine, issues, truncated


def _detect_elf(data: bytes) -> Optional[FormatInfo]:
    if len(data) < 4 or data[:4] != b"\x7fELF":
        return None
    if len(data) < 16:
        return FormatInfo(
            "elf",
            "ELF executable",
            detail="ELF identification truncated (%d < 16 bytes)" % len(data),
            status="truncated",
        )
    ei_class, ei_data, ei_version = data[4], data[5], data[6]
    bits = ELF_BITS.get(ei_class)
    endian = ELF_ENDIAN.get(ei_data)
    if bits is None or endian is None:
        return FormatInfo(
            "elf",
            "ELF executable",
            detail="invalid EI_CLASS=%d or EI_DATA=%d" % (ei_class, ei_data),
            status="suspect",
        )
    fmt = "<" if endian == "little" else ">"
    machine, issues, truncated = _parse_elf_header(data, fmt, bits, ei_version)
    arch = ELF_MACHINES.get(machine) if machine is not None else None
    label = "ELF %d-bit %s-endian" % (bits, endian)
    if arch:
        label += ", " + arch
    parts: List[str] = []
    if machine is not None:
        parts.append("e_machine=0x%04x" % machine)
    parts.extend(issues)
    status = "truncated" if truncated else ("suspect" if issues else "ok")
    return FormatInfo("elf", label, bits, endian, arch, "; ".join(parts), status)


def _detect_pe(data: bytes) -> Optional[FormatInfo]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 4 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        return None
    label = "PE executable"
    if e_lfanew + 24 > len(data):
        return FormatInfo(
            "pe",
            label,
            endian="little",
            detail="COFF file header truncated",
            status="truncated",
        )
    machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
    arch = PE_MACHINES.get(machine)
    optional_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt_offset = e_lfanew + 24
    issues: List[str] = []
    bits: Optional[int] = None
    truncated = False
    suspect = False
    if optional_size < 2:
        suspect = True
        issues.append("missing optional header (SizeOfOptionalHeader=%d)" % optional_size)
    elif opt_offset + optional_size > len(data):
        truncated = True
        issues.append(
            "optional header truncated (declared %d bytes, %d available)"
            % (optional_size, max(0, len(data) - opt_offset))
        )
    else:
        opt_magic = struct.unpack_from("<H", data, opt_offset)[0]
        bits = PE_OPT_MAGIC_BITS.get(opt_magic)
        if bits is None:
            suspect = True
            issues.append("unknown optional header magic=0x%04x" % opt_magic)
        else:
            expected_bits = 64 if machine in (0x8664, 0x0200, 0xAA64, 0x5064) else 32
            if bits != expected_bits:
                suspect = True
                issues.append(
                    "optional header magic=0x%04x (%d-bit) inconsistent with machine=0x%04x"
                    % (opt_magic, bits, machine)
                )
    label += " (%d-bit)" % bits if bits else ""
    if arch:
        label += ", " + arch
    parts = ["machine=0x%04x" % machine]
    parts.extend(issues)
    status = "truncated" if truncated else ("suspect" if suspect else "ok")
    return FormatInfo("pe", label, bits, "little", arch, "; ".join(parts), status)


def _macho_cpu_name(cpu: int) -> str:
    return MACHO_CPUS.get(cpu, "cpu 0x%x" % cpu)


def _detect_macho_thin(data: bytes) -> Optional[FormatInfo]:
    magic = data[:4]
    if magic not in MACHO_MAGICS:
        return None
    desc, endian, bits = MACHO_MAGICS[magic]
    fmt = "<" if endian == "little" else ">"
    header_size = 28 if bits == 32 else 32
    issues: List[str] = []
    truncated = len(data) < header_size
    if truncated:
        issues.append("header truncated (%d < %d bytes)" % (len(data), header_size))
    arch: Optional[str] = None
    detail = ""
    if len(data) >= 8:
        cpu = struct.unpack_from(fmt + "I", data, 4)[0]
        arch = MACHO_CPUS.get(cpu)
        detail = "cputype=0x%x" % cpu
    if issues:
        detail = (detail + "; " if detail else "") + "; ".join(issues)
    label = "Mach-O " + desc
    if arch:
        label += ", " + arch
    return FormatInfo(
        "macho",
        label,
        bits,
        endian,
        arch,
        detail,
        "truncated" if truncated else "ok",
    )


def _detect_macho_fat(data: bytes, magic: bytes) -> Optional[FormatInfo]:
    big_endian = magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
    endian = "big" if big_endian else "little"
    fmt = ">" if big_endian else "<"
    is_fat64 = magic in (b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")
    entry_size = 32 if is_fat64 else 20
    label = "Mach-O universal (fat64) binary" if is_fat64 else "Mach-O universal (fat) binary"
    if len(data) < 8:
        return FormatInfo(
            "macho-fat", label, endian=endian,
            detail="fat header truncated", status="truncated",
        )
    nfat = struct.unpack_from(fmt + "I", data, 4)[0]
    if nfat == 0 or nfat > MAX_FAT_ARCH:
        # Java class files share CAFEBABE: bytes 4..8 are minor/major version
        # (major >= 45), which lands far above MAX_FAT_ARCH.
        return None
    table_end = 8 + nfat * entry_size
    if table_end > len(data):
        return FormatInfo(
            "macho-fat", label, endian=endian,
            detail="nfat_arch=%d, architecture table truncated" % nfat,
            status="truncated",
        )
    names: List[str] = []
    cpus: List[str] = []
    issues: List[str] = []
    for index in range(nfat):
        base = 8 + index * entry_size
        if is_fat64:
            cpu, _sub, offset, size, _align, _reserved = struct.unpack_from(
                fmt + "IIQQII", data, base
            )
        else:
            cpu, _sub, offset, size, _align = struct.unpack_from(
                fmt + "IIIII", data, base
            )
        cpus.append("0x%x" % cpu)
        names.append(_macho_cpu_name(cpu))
        if offset + size > len(data):
            issues.append(
                "slice %d (%s) out of bounds: offset=%d size=%d"
                % (index, names[-1], offset, size)
            )
    arch = ", ".join(_unique(names))
    label += ", " + arch
    detail = "nfat_arch=%d, cputypes=%s" % (nfat, ",".join(cpus))
    if issues:
        detail += "; " + "; ".join(issues)
    return FormatInfo(
        "macho-fat", label, None, endian, arch, detail,
        "truncated" if issues else "ok",
    )


def _detect_macho(data: bytes) -> Optional[FormatInfo]:
    if len(data) < 4:
        return None
    if data[:4] in MACHO_MAGICS:
        return _detect_macho_thin(data)
    if data[:4] in (
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbf",
        b"\xbf\xba\xfe\xca",
    ):
        return _detect_macho_fat(data, data[:4])
    return None


def _gzip_optional_end(
    data: bytes, start: int, flags: int
) -> Tuple[Optional[int], Optional[SignatureMatch]]:
    idx = start
    if flags & 0x04:
        if idx + 2 > len(data):
            return None, SignatureMatch("truncated", "gzip FEXTRA length truncated")
        extra_len = data[idx] | (data[idx + 1] << 8)
        idx += 2
        if idx + extra_len > len(data):
            return None, SignatureMatch("truncated", "gzip FEXTRA truncated")
        idx += extra_len
    for flag, label in ((0x08, "FNAME"), (0x10, "FCOMMENT")):
        if not flags & flag:
            continue
        limit = min(len(data), idx + 65536)
        end = data.find(b"\x00", idx, limit)
        if end < 0:
            if limit < len(data):
                return None, SignatureMatch("suspect", "gzip %s too long" % label)
            return None, SignatureMatch("truncated", "gzip %s missing NUL" % label)
        idx = end + 1
    if flags & 0x02:
        if idx + 2 > len(data):
            return None, SignatureMatch("truncated", "gzip FHCRC truncated")
        idx += 2
    return idx, None


def _validate_gzip(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 3] != b"\x1f\x8b\x08":
        return None
    if pos + 4 > len(data):
        return SignatureMatch("truncated", "gzip header truncated")
    flags = data[pos + 3]
    if flags & 0xE0:
        return None
    if pos + 10 > len(data):
        return SignatureMatch("truncated", "gzip fixed header truncated")
    # XFL is 0, 2 or 4; OS is a known gzip/zlib OS id.
    if data[pos + 8] not in (0, 2, 4):
        return None
    if data[pos + 9] not in GZIP_OS_CODES:
        return None
    end, problem = _gzip_optional_end(data, pos + 10, flags)
    if problem is not None:
        return problem
    if end is None or end >= len(data):
        return SignatureMatch("truncated", "gzip deflate stream missing")
    if (data[end] >> 1) & 0x03 == 3:
        return None
    return SignatureMatch("ok")


def _validate_xz(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 6] != b"\xfd7zXZ\x00":
        return None
    if pos + 12 > len(data):
        return SignatureMatch("truncated", "xz stream header truncated")
    flags = data[pos + 6:pos + 8]
    if flags[0] != 0 or flags[1] & 0xF0 or (flags[1] & 0x0F) not in (0, 1, 4, 10):
        return None
    stored_crc = struct.unpack_from("<I", data, pos + 8)[0]
    if (zlib.crc32(flags) & 0xFFFFFFFF) != stored_crc:
        return None
    return SignatureMatch("ok", "stream header CRC ok")


def _zstd_dict_id_size(flag: int) -> int:
    return (0, 1, 2, 4)[flag]


def _zstd_header_prefix(
    data: bytes, pos: int, desc: int
) -> Optional[int]:
    if desc & 0x18:
        return None
    idx = pos + 5
    single_segment = bool(desc & 0x20)
    if not single_segment:
        if idx >= len(data) or data[idx] >> 3 > 21:
            return None
        idx += 1
    fcs_flag = desc >> 6
    if single_segment:
        fcs_size = (1, 2, 4, 8)[fcs_flag]
    else:
        fcs_size = (0, 2, 4, 8)[fcs_flag]
    return idx + _zstd_dict_id_size(desc & 0x03) + fcs_size


def _validate_zstd(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 4] != b"\x28\xb5\x2f\xfd":
        return None
    if pos + 5 > len(data):
        return SignatureMatch("truncated", "zstd frame header truncated")
    desc = data[pos + 4]
    block_pos = _zstd_header_prefix(data, pos, desc)
    if block_pos is None:
        return None
    if block_pos + 3 > len(data):
        return SignatureMatch("truncated", "zstd block header truncated")
    block_header = int.from_bytes(data[block_pos:block_pos + 3], "little")
    if (block_header >> 1) & 0x03 == 3:
        return None
    if block_header >> 3 > 128 * 1024:
        return None
    return SignatureMatch("ok", "frame header valid")


def _validate_lz4(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 4] != b"\x04\x22\x4d\x18":
        return None
    if pos + 6 > len(data):
        return SignatureMatch("truncated", "LZ4 frame descriptor truncated")
    flg = data[pos + 4]
    bd = data[pos + 5]
    if (flg >> 6) != 1 or flg & 0x02:
        return None
    if bd & 0x8F or (bd >> 4) not in (4, 5, 6, 7):
        return None
    optional = (8 if flg & 0x08 else 0) + (4 if flg & 0x01 else 0)
    if pos + 7 + optional > len(data):
        return SignatureMatch("truncated", "LZ4 frame header truncated")
    return SignatureMatch("ok", "frame descriptor valid")


def _validate_bzip2(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 3] != b"BZh":
        return None
    if pos + 4 > len(data):
        return SignatureMatch("truncated", "bzip2 level byte missing")
    if data[pos + 3:pos + 4] not in b"123456789":
        return None
    if pos + 10 > len(data):
        return SignatureMatch("truncated", "bzip2 block header truncated")
    marker = data[pos + 4:pos + 10]
    if marker == b"1AY&SY":
        return SignatureMatch("ok")
    if marker == b"\x17rE8P\x90":
        if pos + 14 > len(data):
            return SignatureMatch("truncated", "bzip2 stream footer truncated")
        return SignatureMatch("ok", "empty stream")
    return None


def _validate_jpeg(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 3] != b"\xff\xd8\xff":
        return None
    if pos + 4 > len(data):
        return SignatureMatch("truncated", "JPEG marker truncated")
    marker = data[pos + 3]
    if not (0xE0 <= marker <= 0xEF or marker in (0xDB, 0xFE)):
        return None
    if pos + 6 > len(data):
        return SignatureMatch("truncated", "JPEG segment length truncated")
    length = (data[pos + 4] << 8) | data[pos + 5]
    if length < 2:
        return None
    segment_end = pos + 4 + length
    if segment_end > len(data):
        return SignatureMatch("truncated", "JPEG segment truncated")
    if segment_end + 2 > len(data):
        return SignatureMatch("truncated", "JPEG next marker truncated")
    if data[segment_end] != 0xFF or data[segment_end + 1] == 0x00:
        return None
    return SignatureMatch("ok", "marker 0x%02x segment %d" % (marker, length))


def _validate_zip(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 4] != b"PK\x03\x04":
        return None
    if pos + 10 > len(data):
        return SignatureMatch("truncated", "ZIP local header truncated")
    version = struct.unpack_from("<H", data, pos + 4)[0]
    if version < 10 or version > 63:
        return None
    return SignatureMatch("ok")


def _validate_7z(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 6] != b"7z\xbc\xaf\x27\x1c":
        return None
    if pos + 32 > len(data):
        return SignatureMatch("truncated", "7-Zip signature header truncated")
    if data[pos + 6] != 0 or data[pos + 7] > 9:
        return None
    return SignatureMatch("ok", "7z version 0.%d" % data[pos + 7])


def _validate_rar(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 6] != b"Rar!\x1a\x07":
        return None
    if pos + 7 > len(data):
        return SignatureMatch("truncated", "RAR marker truncated")
    marker = data[pos + 6]
    if marker == 0:
        if pos + 20 > len(data):
            return SignatureMatch("truncated", "RAR4 archive header truncated")
        return SignatureMatch("ok", "RAR4 marker")
    if marker != 1:
        return None
    if pos + 8 > len(data):
        return SignatureMatch("truncated", "RAR5 marker truncated")
    if data[pos + 7] != 0:
        return None
    if pos + 16 > len(data):
        return SignatureMatch("truncated", "RAR5 archive header truncated")
    return SignatureMatch("ok", "RAR5 marker")


def _validate_png(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 8] != b"\x89PNG\r\n\x1a\n":
        return None
    if pos + 33 > len(data):
        return SignatureMatch("truncated", "PNG IHDR chunk truncated")
    length = struct.unpack_from(">I", data, pos + 8)[0]
    if length != 13 or data[pos + 12:pos + 16] != b"IHDR":
        return None
    return SignatureMatch("ok", "IHDR chunk present")


PDF_VERSIONS: Tuple[bytes, ...] = tuple(
    b"1.%d" % digit for digit in range(8)
) + (b"2.0",)


def _validate_pdf(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 5] != b"%PDF-":
        return None
    if pos + 8 > len(data):
        return SignatureMatch("truncated", "PDF version truncated")
    version = data[pos + 5:pos + 8]
    if version not in PDF_VERSIONS:
        return None
    idx = pos + 8
    spaces = 0
    while idx < len(data) and data[idx] in (0x20, 0x09) and spaces < 8:
        idx += 1
        spaces += 1
    if idx >= len(data):
        return SignatureMatch("truncated", "PDF header line terminator missing")
    if data[idx] not in (0x0A, 0x0D):
        return None
    return SignatureMatch("ok", "PDF version %s" % version.decode("ascii"))


def _validate_sqlite(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 16] != b"SQLite format 3\x00":
        return None
    if pos + 100 > len(data):
        return SignatureMatch("truncated", "SQLite header truncated")
    raw = struct.unpack_from(">H", data, pos + 16)[0]
    page_size = 65536 if raw == 1 else raw
    if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
        return None
    return SignatureMatch("ok", "page size %d" % page_size)


def _validate_squashfs(data: bytes, pos: int) -> Optional[SignatureMatch]:
    magic = data[pos:pos + 4]
    if magic == b"hsqs":
        endian = "<"
    elif magic == b"sqsh":
        endian = ">"
    else:
        return None
    if pos + 32 > len(data):
        return None
    block_size = struct.unpack_from(endian + "I", data, pos + 12)[0]
    block_log = struct.unpack_from(endian + "H", data, pos + 22)[0]
    major = struct.unpack_from(endian + "H", data, pos + 28)[0]
    if major != 4 or block_log > 32 or block_size != 1 << block_log:
        return None
    return SignatureMatch("ok", "SquashFS 4, block size %d" % block_size)


def _validate_cramfs(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 4] != b"\x45\x3d\xcd\x28":
        return None
    if pos + 32 > len(data):
        return SignatureMatch("truncated", "CramFS superblock truncated")
    if data[pos + 16:pos + 32] != b"Compressed ROMFS":
        return None
    return SignatureMatch("ok", "CramFS signature present")


def _validate_ubi(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 4] != b"UBI#":
        return None
    if pos + 5 > len(data):
        return SignatureMatch("truncated", "UBI EC header truncated")
    if data[pos + 4] != 1:
        return None
    return SignatureMatch("ok", "UBI EC version 1")


def _validate_android(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 8] != b"ANDROID!":
        return None
    if pos + 40 > len(data):
        return None
    page_size = struct.unpack_from("<I", data, pos + 36)[0]
    if (
        2048 <= page_size <= 131072
        and page_size & (page_size - 1) == 0
    ):
        return SignatureMatch("ok", "page size %d" % page_size)
    if pos + 44 <= len(data):
        header_version = struct.unpack_from("<I", data, pos + 40)[0]
        if header_version in (3, 4):
            return SignatureMatch("ok", "header version %d" % header_version)
    return None


def _validate_trx(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 4] != b"HDR0":
        return None
    if pos + 16 > len(data):
        return None
    flag_version = struct.unpack_from("<I", data, pos + 12)[0]
    version = flag_version >> 16
    if flag_version in (1, 2):
        version = flag_version
    if version not in (1, 2):
        return None
    return SignatureMatch("ok", "TRX version %d" % version)


def _validate_iso9660(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 5] != b"CD001":
        return None
    if pos < 1 or pos + 6 > len(data):
        return SignatureMatch("truncated", "ISO 9660 volume descriptor truncated")
    if data[pos - 1] != 1 or data[pos + 5] != 1:
        return None
    return SignatureMatch("ok", "primary volume descriptor")


def _validate_tar(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if pos < TAR_MAGIC_OFFSET or data[pos:pos + 5] != b"ustar":
        return None
    header_start = pos - TAR_MAGIC_OFFSET
    available = len(data) - header_start
    if available < 512:
        return SignatureMatch(
            "truncated", "tar header truncated (%d < 512 bytes)" % available
        )
    header = data[header_start:header_start + 512]
    if header[TAR_MAGIC_OFFSET:TAR_MAGIC_OFFSET + 8] not in (
        b"ustar\x0000",
        b"ustar  \x00",
    ):
        return None
    checksum_field = header[148:156].strip(b"\x00 ")
    if not checksum_field or any(
        byte < 0x30 or byte > 0x37 for byte in checksum_field
    ):
        return None
    check_header = bytearray(header)
    check_header[148:156] = b"        "
    if sum(check_header) != int(checksum_field, 8):
        return None
    return SignatureMatch("ok", "header checksum ok")


def _uimage_payload_crc_ok(
    data: bytes, pos: int, payload: int, expected: int
) -> bool:
    with memoryview(data) as view:
        actual = zlib.crc32(view[pos + 64:pos + 64 + payload]) & 0xFFFFFFFF
    return actual == expected


def _validate_uimage(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 4] != b"\x27\x05\x19\x56":
        return None
    available = len(data) - pos
    if available < 64:
        return SignatureMatch("truncated", "uImage header truncated (%d < 64 bytes)" % available)
    hcrc = struct.unpack_from(">I", data, pos + 4)[0]
    payload = struct.unpack_from(">I", data, pos + 12)[0]
    dcrc = struct.unpack_from(">I", data, pos + 24)[0]
    os_id = data[pos + 28]
    arch_id = data[pos + 29]
    comp_id = data[pos + 31]
    arch = UIMAGE_ARCH.get(arch_id)
    comp = UIMAGE_COMP.get(comp_id, "id %d" % comp_id)
    suffix = ""
    if arch:
        suffix += ", " + arch
    if comp != "none":
        suffix += ", " + comp
    issues: List[str] = []
    status = "ok"
    if 64 + payload > available:
        status = "truncated"
        issues.append("payload=%d exceeds available %d bytes" % (payload, available - 64))
    elif not _uimage_payload_crc_ok(data, pos, payload, dcrc):
        status = "suspect"
        issues.append("data CRC mismatch")
    header = bytearray(data[pos:pos + 64])
    header[4:8] = b"\x00\x00\x00\x00"
    calc_hcrc = zlib.crc32(header) & 0xFFFFFFFF
    if calc_hcrc != hcrc:
        if status == "ok":
            status = "suspect"
        issues.append("header CRC mismatch (0x%08x != 0x%08x)" % (calc_hcrc, hcrc))
    detail = "payload=%d bytes, os=%d, arch=%d, comp=%d" % (payload, os_id, arch_id, comp_id)
    if issues:
        detail += "; " + "; ".join(issues)
    return SignatureMatch(
        status=status,
        detail=detail,
        arch=arch,
        endian="big",
        label_suffix=suffix,
    )


def _validate_dtb(data: bytes, pos: int) -> Optional[SignatureMatch]:
    if data[pos:pos + 4] != b"\xd0\x0d\xfe\xed":
        return None
    available = len(data) - pos
    if available < 8:
        return SignatureMatch("truncated", "DTB header truncated (%d < 8 bytes)" % available)
    total = struct.unpack_from(">I", data, pos + 4)[0]
    if total < 0x28:
        return SignatureMatch("suspect", "totalsize=%d smaller than header (40)" % total)
    if total > available:
        return SignatureMatch("truncated", "totalsize=%d exceeds available %d bytes" % (total, available))
    return SignatureMatch("ok", "totalsize=%d" % total, endian="big")


@dataclass(frozen=True)
class Signature:
    magic: bytes
    kind: str
    label: str
    carve_name: str
    magic_offset: int = 0
    validate: Optional[Validator] = None


# Single source of truth for generic container signatures, used both by
# detect_format() and carve_signatures().
SIGNATURES: Tuple[Signature, ...] = (
    Signature(b"\x1f\x8b\x08", "gzip", "gzip compressed data", "gzip", validate=_validate_gzip),
    Signature(b"\xfd7zXZ\x00", "xz", "XZ compressed data", "xz", validate=_validate_xz),
    Signature(b"\x28\xb5\x2f\xfd", "zstd", "Zstandard compressed data", "zstd", validate=_validate_zstd),
    Signature(b"\x04\x22\x4d\x18", "lz4", "LZ4 frame", "lz4", validate=_validate_lz4),
    Signature(b"PK\x03\x04", "zip", "ZIP archive", "ZIP", validate=_validate_zip),
    Signature(b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive", "7-Zip", validate=_validate_7z),
    Signature(b"Rar!\x1a\x07", "rar", "RAR archive", "RAR", validate=_validate_rar),
    Signature(b"\x89PNG\r\n\x1a\n", "png", "PNG image", "PNG", validate=_validate_png),
    Signature(b"\xff\xd8\xff", "jpeg", "JPEG image", "JPEG", validate=_validate_jpeg),
    Signature(b"%PDF-", "pdf", "PDF document", "PDF", validate=_validate_pdf),
    Signature(
        b"SQLite format 3\x00",
        "sqlite",
        "SQLite database",
        "SQLite database",
        validate=_validate_sqlite,
    ),
    Signature(b"BZh", "bzip2", "bzip2 compressed data", "bzip2", validate=_validate_bzip2),
    Signature(b"hsqs", "squashfs", "SquashFS (little-endian)", "squashfs (LE)", validate=_validate_squashfs),
    Signature(b"sqsh", "squashfs", "SquashFS (big-endian)", "squashfs (BE)", validate=_validate_squashfs),
    Signature(b"\x45\x3d\xcd\x28", "cramfs", "CramFS (little-endian)", "cramfs", validate=_validate_cramfs),
    Signature(b"UBI#", "ubi", "UBI image", "UBI", validate=_validate_ubi),
    Signature(b"ANDROID!", "android-boot", "Android boot image", "Android boot image", validate=_validate_android),
    Signature(b"\x27\x05\x19\x56", "uimage", "U-Boot uImage", "uImage", validate=_validate_uimage),
    Signature(b"\xd0\x0d\xfe\xed", "dtb", "Flattened device tree (DTB)", "DTB", validate=_validate_dtb),
    Signature(b"HDR0", "trx", "TRX firmware", "TRX firmware", validate=_validate_trx),
    Signature(
        b"ustar",
        "tar",
        "POSIX tar archive",
        "tar",
        magic_offset=TAR_MAGIC_OFFSET,
        validate=_validate_tar,
    ),
    Signature(
        b"CD001",
        "iso9660",
        "ISO 9660 image",
        "ISO 9660",
        magic_offset=0x8001,
        validate=_validate_iso9660,
    ),
)


def _signature_match_at(sig: Signature, data: bytes, pos: int) -> Optional[SignatureMatch]:
    if sig.validate is None:
        return SignatureMatch("ok")
    return sig.validate(data, pos)


def detect_format(data: bytes) -> FormatInfo:
    """Identify the container at offset 0."""
    for detector in (_detect_elf, _detect_pe, _detect_macho):
        info = detector(data)
        if info is not None:
            return info
    for sig in SIGNATURES:
        pos = sig.magic_offset
        if len(data) < pos + len(sig.magic):
            continue
        if data[pos:pos + len(sig.magic)] != sig.magic:
            continue
        match = _signature_match_at(sig, data, pos)
        if match is None:
            continue
        return FormatInfo(
            kind=sig.kind,
            label=sig.label + match.label_suffix,
            bits=match.bits,
            endian=match.endian,
            arch=match.arch,
            detail=match.detail,
            status=match.status,
        )
    return FormatInfo("raw", "raw binary (no known container header)")


def _carve_one(
    data: bytes, sig: Signature, limit: int
) -> Tuple[List[EmbeddedHit], bool]:
    hits: List[EmbeddedHit] = []
    search_from = 0
    while True:
        found = data.find(sig.magic, search_from)
        if found < 0:
            break
        search_from = found + 1
        container_offset = found - sig.magic_offset
        if container_offset <= 0:
            continue
        match = _signature_match_at(sig, data, found)
        if match is None or match.status != "ok":
            continue
        if len(hits) >= limit:
            return hits, True
        hits.append({"offset": container_offset, "type": sig.carve_name})
    return hits, False


def carve_signatures_detailed(
    data: bytes, limit_per_type: int = DEFAULT_CARVE_LIMIT
) -> Tuple[List[EmbeddedHit], bool]:
    hits: List[EmbeddedHit] = []
    truncated = False
    for sig in SIGNATURES:
        found, cut = _carve_one(data, sig, limit_per_type)
        hits.extend(found)
        truncated = truncated or cut
    hits.sort(key=lambda hit: (hit["offset"], hit["type"]))
    return hits, truncated


def carve_signatures(data: bytes, limit_per_type: int = DEFAULT_CARVE_LIMIT) -> List[EmbeddedHit]:
    hits, _truncated = carve_signatures_detailed(data, limit_per_type)
    return hits


# ---------------------------------------------------------------------------
# CPU architecture heuristics
# ---------------------------------------------------------------------------

BEST_MIN_SCORE = 4
WEAK_ONLY_CAP = 2
MEDIUM_SCORE = 5
HIGH_SCORE = 8
ARCH_WINDOW = 4096
ARM_VECTOR_WORDS = 16
CORTEX_SP_MIN = 0x10000000
CORTEX_SP_MAX = 0x3FFFFFF8
CORTEX_HANDLER_RANGE = 0x00100000
CORTEX_MIN_HANDLERS = 4
THUMB_MIN_PATTERN_HITS = 4

THUMB_PUSH_PATTERNS = (
    b"\x00\xb5", b"\x10\xb5", b"\x30\xb5", b"\x70\xb5", b"\xf0\xb5", b"\x2d\xe9",
)
THUMB_POP_PATTERNS = (
    b"\x00\xbd", b"\x10\xbd", b"\x30\xbd", b"\x70\xbd", b"\xb0\xbd", b"\xf0\xbd",
)


@dataclass
class Candidate:
    name: str
    score: int = 0
    evidence: List[str] = field(default_factory=list)
    types: Set[str] = field(default_factory=set)
    weak_only: bool = True
    structural: bool = False
    windows: int = 0
    widths: Set[int] = field(default_factory=set)


class _CandidateBook:
    def __init__(self) -> None:
        self._items: Dict[str, Candidate] = {}

    def add(
        self,
        name: str,
        points: int,
        type_key: str,
        evidence: str,
        *,
        weak: bool = False,
        structural: bool = False,
        bits: Optional[int] = None,
    ) -> None:
        if points <= 0:
            return
        cand = self._items.get(name)
        if cand is None:
            cand = Candidate(name)
            self._items[name] = cand
        cand.score += points
        cand.types.add(type_key)
        if not weak:
            cand.weak_only = False
        if structural:
            cand.structural = True
        if bits is not None:
            cand.widths.add(bits)
        if evidence not in cand.evidence:
            cand.evidence.append(evidence)

    def merge(self, other: "_CandidateBook") -> None:
        for name, source in other._items.items():
            target = self._items.get(name)
            if target is None:
                target = Candidate(
                    name,
                    score=source.score,
                    evidence=list(source.evidence),
                    types=set(source.types),
                    weak_only=source.weak_only,
                    structural=source.structural,
                    windows=1,
                    widths=set(source.widths),
                )
                self._items[name] = target
                continue
            target.score = max(target.score, source.score)
            target.windows += 1
            target.weak_only = target.weak_only and source.weak_only
            target.structural = target.structural or source.structural
            target.types.update(source.types)
            target.widths.update(source.widths)
            for evidence in source.evidence:
                if evidence not in target.evidence:
                    target.evidence.append(evidence)

    def finalize(self, min_windows: int = 1) -> List[ArchCandidateDict]:
        ranked: List[Tuple[int, int, str, ArchCandidateDict]] = []
        for cand in self._items.values():
            if (
                cand.windows
                and cand.windows < min_windows
                and not cand.structural
            ):
                continue
            score = cand.score
            if cand.weak_only or (len(cand.types) < 2 and not cand.structural):
                score = min(score, WEAK_ONLY_CAP)
            distinct = len(cand.types)
            if distinct >= 2 and score >= HIGH_SCORE:
                confidence = "high"
            elif distinct >= 2 and score >= MEDIUM_SCORE:
                confidence = "medium"
            else:
                confidence = "low"
            display_name = self._display_name(cand)
            entry: ArchCandidateDict = {
                "name": display_name,
                "score": score,
                "confidence": confidence,
                "evidence": cand.evidence[:6],
            }
            priority = (
                0
                if cand.structural and score >= BEST_MIN_SCORE
                else 1
            )
            ranked.append((priority, -score, display_name, entry))
        ranked.sort(key=lambda item: (item[0], item[1], item[2]))
        return [item[3] for item in ranked]

    @staticmethod
    def _display_name(cand: Candidate) -> str:
        if cand.name != "x86 / x86-64":
            return cand.name
        if cand.widths == {64}:
            return "x86-64"
        if cand.widths == {32}:
            return "x86"
        return cand.name


@dataclass(frozen=True)
class WordRule:
    arch: str
    label: str
    endian: str
    mask: int
    values: Tuple[int, ...]
    points: int
    max_hits: int = 1
    min_hits: int = 1
    weak: bool = False
    scope_words: Optional[int] = None
    structural: bool = False


WORD_RULES: Tuple[WordRule, ...] = (
    # ARM: only AL-condition B/BL (dense in a vector table) and ldr pc.
    WordRule(
        "ARM", "ARM B/BL (cond=AL)", "<", 0xFF000000,
        (0xEA000000, 0xEB000000), 4,
        min_hits=4, scope_words=ARM_VECTOR_WORDS, structural=True,
    ),
    WordRule(
        "ARM", "ldr pc,[pc,#imm]", "<", 0xFFFFF000,
        (0xE59FF000,), 2, max_hits=2, scope_words=ARM_VECTOR_WORDS,
        structural=True,
    ),
    # AArch64 (little-endian; big-endian AArch64 is not scanned).
    WordRule("AArch64", "stp x29,x30,[sp,#-16]!", "<", 0xFFFFFFFF, (0xA9BF7BFD,), 3),
    WordRule("AArch64", "stp x29,x30,[sp,#-32]!", "<", 0xFFFFFFFF, (0xA9BE7BFD,), 3),
    WordRule("AArch64", "mov x29,sp", "<", 0xFFFFFFFF, (0x910003FD,), 2),
    WordRule("AArch64", "nop", "<", 0xFFFFFFFF, (0xD503201F,), 1, weak=True),
    WordRule("AArch64", "ret", "<", 0xFFFFFFFF, (0xD65F03C0,), 1, weak=True),
    # PowerPC (big-endian).
    WordRule("PowerPC (big-endian)", "stwu r1", ">", 0xFFFF0000, (0x94210000,), 3),
    WordRule("PowerPC (big-endian)", "mflr r0", ">", 0xFFFFFFFF, (0x7C0802A6,), 2),
    WordRule("PowerPC (big-endian)", "blr", ">", 0xFFFFFFFF, (0x4E800020,), 1, weak=True),
    # RISC-V (little-endian): addi sp,sp,imm / sw ra,imm(sp) / ret / nop.
    WordRule(
        "RISC-V (little-endian)", "addi sp,sp,imm", "<", 0x000FFFFF,
        (0x00010113,), 3,
    ),
    WordRule(
        "RISC-V (little-endian)", "sw ra,imm(sp)", "<", 0x01FFF07F,
        (0x00112023,), 1,
    ),
    WordRule("RISC-V (little-endian)", "ret", "<", 0xFFFFFFFF, (0x00008067,), 1, weak=True),
    WordRule("RISC-V (little-endian)", "nop", "<", 0xFFFFFFFF, (0x00000013,), 1, weak=True),
)


@dataclass(frozen=True)
class ByteRule:
    pattern: bytes
    points: int
    label: str
    bits: Optional[int]
    weak: bool = False
    max_hits: int = 1
    structural: bool = False


X86_RULES: Tuple[ByteRule, ...] = (
    ByteRule(b"\x55\x8b\xec", 4, "push ebp; mov ebp,esp (32-bit)", 32),
    ByteRule(b"\x8b\xff\x55\x8b\xec", 4, "MSVC frame prologue (32-bit)", 32),
    ByteRule(b"\x55\x48\x89\xe5", 4, "push rbp; mov rbp,rsp (64-bit)", 64),
    ByteRule(b"\x48\x83\xec", 1, "sub rsp,imm (64-bit)", 64, max_hits=2),
    ByteRule(b"\x48\x89\x5c\x24", 1, "mov [rsp+..],rbx (64-bit)", 64, max_hits=2),
    ByteRule(b"\x0f\x1f\x84\x00", 2, "multi-byte nop", None),
    ByteRule(b"\xcc\xcc\xcc", 2, "int3 padding", None, weak=True),
)


def _window_words(window: bytes, endian: str, limit: Optional[int]) -> List[int]:
    count = len(window) // 4
    if limit is not None:
        count = min(count, limit)
    if count <= 0:
        return []
    return list(struct.unpack_from(endian + ("I" * count), window, 0))


_NON_PADDING = re.compile(rb"[^\x00\xff]")
_PADDING_CHUNK = 65536


def _content_bounds(data: bytes) -> Optional[Tuple[int, int]]:
    first = _NON_PADDING.search(data)
    if first is None:
        return None
    start = first.start() & ~3
    end = len(data)
    while end > start:
        chunk_start = max(start, end - _PADDING_CHUNK)
        stripped = data[chunk_start:end].rstrip(b"\x00\xff")
        if stripped:
            end = chunk_start + len(stripped)
            break
        end = chunk_start
    # Keep at least one full window so short code followed by zero padding
    # (vector tables, x86 prologues ending in 0x00) is still inspected.
    end = max(end, min(len(data), start + ARCH_WINDOW))
    if end <= start:
        return None
    return start, end


def _code_windows(data: bytes) -> List[bytes]:
    """Return up to ARCH_WINDOWS evenly spaced 4 KiB windows over content."""
    bounds = _content_bounds(data)
    if bounds is None:
        return []
    start, end = bounds
    if end - start <= ARCH_WINDOW:
        return [data[start:end]]
    last_start = (end - ARCH_WINDOW) & ~3
    if last_start <= start:
        return [data[start:start + ARCH_WINDOW]]
    span = last_start - start
    count = min(ARCH_WINDOWS, span // 4 + 1)
    starts: List[int] = []
    for index in range(count):
        pos = start + index * span // (count - 1)
        pos = max(start, pos & ~3)
        if index == count - 1:
            pos = last_start
        if not starts or starts[-1] != pos:
            starts.append(pos)
    return [data[pos:pos + ARCH_WINDOW] for pos in starts]


def _window_book(window: bytes) -> _CandidateBook:
    book = _CandidateBook()
    words_le = _window_words(window, "<", None)
    words_be = _window_words(window, ">", None)
    _cortex_m_rules(words_le, book)
    _scan_word_rules(words_le, words_be, book)
    _mips_rules(words_le, words_be, book)
    _thumb_rules(window, book)
    _x86_rules(window, book)
    return book


def _cortex_m_rules(words: List[int], book: _CandidateBook) -> None:
    if len(words) < ARM_VECTOR_WORDS:
        return
    sp, reset = words[0], words[1]
    if not (CORTEX_SP_MIN <= sp <= CORTEX_SP_MAX) or sp % 8 != 0:
        return
    if not (reset & 1):
        return
    handlers = words[2:ARM_VECTOR_WORDS]
    good = sum(
        1
        for value in handlers
        if value == 0 or ((value & 1) and abs(value - reset) <= CORTEX_HANDLER_RANGE)
    )
    if good < CORTEX_MIN_HANDLERS:
        return
    book.add(
        "ARM Cortex-M",
        2,
        "sp",
        "RAM stack pointer: SP=%s (multiple of 8)" % _hex(sp),
        structural=True,
    )
    book.add(
        "ARM Cortex-M",
        4,
        "handlers",
        "Thumb reset vector %s, %d/14 zero or nearby odd handler entries"
        % (_hex(reset), good),
        structural=True,
    )


def _scan_word_rules(
    words_le: List[int], words_be: List[int], book: _CandidateBook
) -> None:
    for rule in WORD_RULES:
        words = words_le if rule.endian == "<" else words_be
        if rule.scope_words is not None:
            words = words[:rule.scope_words]
        hits = sum(1 for word in words if (word & rule.mask) in rule.values)
        if hits < rule.min_hits:
            continue
        counted = min(hits, rule.max_hits)
        evidence = "%s (%d hit%s)" % (rule.label, hits, "" if hits == 1 else "s")
        book.add(
            rule.arch,
            rule.points * counted,
            rule.label,
            evidence,
            weak=rule.weak,
            structural=rule.structural,
        )


def _mips_scan(words: List[int], endian_label: str, book: _CandidateBook) -> None:
    name = "MIPS (%s-endian)" % endian_label
    addiu = [index for index, word in enumerate(words) if (word & 0xFFFF0000) == 0x27BD0000]
    if not addiu:
        return
    book.add(
        name, 3, "addiu sp",
        "%d MIPS addiu sp,sp,imm opcode(s)" % len(addiu),
    )
    nearby: Set[int] = set()
    for index in addiu:
        nearby.update(range(max(0, index - 2), min(len(words), index + 9)))
    sw = sum(1 for index in nearby if (words[index] & 0xFFFF0000) == 0xAFBF0000)
    lui = sum(1 for index in nearby if (words[index] & 0xFFFF0000) == 0x3C1C0000)
    jr = sum(1 for index in nearby if words[index] == 0x03E00008)
    if sw:
        book.add(name, 1, "sw ra", "%d MIPS sw ra near stack setup" % sw)
    if lui:
        book.add(name, 1, "lui gp", "%d MIPS lui gp near stack setup" % lui)
    if jr:
        book.add(name, 1, "jr ra", "%d MIPS jr ra near stack setup" % jr, weak=True)


def _mips_rules(
    words_le: List[int], words_be: List[int], book: _CandidateBook
) -> None:
    _mips_scan(words_le, "little", book)
    _mips_scan(words_be, "big", book)


def _thumb_rules(window: bytes, book: _CandidateBook) -> None:
    pushes = sum(window.count(pattern) for pattern in THUMB_PUSH_PATTERNS)
    if pushes >= THUMB_MIN_PATTERN_HITS:
        book.add(
            "ARM", 2, "thumb_push",
            "Thumb push prologue patterns (%d hits)" % pushes,
        )
    pops = sum(window.count(pattern) for pattern in THUMB_POP_PATTERNS)
    if pops >= THUMB_MIN_PATTERN_HITS:
        book.add(
            "ARM", 2, "thumb_pop",
            "Thumb pop/return patterns (%d hits)" % pops,
        )


def _x86_rules(window: bytes, book: _CandidateBook) -> None:
    found: List[Tuple[ByteRule, int]] = []
    for rule in X86_RULES:
        hits = window.count(rule.pattern)
        if hits <= 0:
            continue
        found.append((rule, hits))
    if not found:
        return
    for rule, hits in found:
        counted = min(hits, rule.max_hits)
        evidence = "%s (%d hit%s)" % (rule.label, hits, "" if hits == 1 else "s")
        book.add(
            "x86 / x86-64",
            rule.points * counted,
            rule.label,
            evidence,
            weak=rule.weak,
            structural=rule.structural,
            bits=rule.bits,
        )


def _arch_heuristics(data: bytes) -> List[ArchCandidateDict]:
    """Return scored architecture candidates for a raw image."""
    windows = _code_windows(data)
    if not windows:
        return []
    if len(windows) == 1:
        return _window_book(windows[0]).finalize()
    aggregate = _CandidateBook()
    for window in windows:
        aggregate.merge(_window_book(window))
    return aggregate.finalize(min_windows=2)


def detect_arch(data: bytes, fmt: FormatInfo) -> ArchDict:
    """Return the best CPU guess plus all heuristic candidates."""
    if fmt.arch:
        if fmt.status == "ok":
            confidence = "high (format header)"
        else:
            confidence = "low (header inconsistent)"
        note = None if fmt.status == "ok" else "format header status: %s" % fmt.status
        return {
            "best": {
                "name": fmt.arch,
                "score": 10,
                "confidence": confidence,
                "evidence": ["%s header: %s" % (fmt.kind.upper(), fmt.detail or fmt.label)],
            },
            "candidates": [],
            "note": note,
        }
    if fmt.kind != "raw":
        note = "not attempted for %s container" % fmt.kind
        if fmt.status != "ok":
            note += " (header %s)" % fmt.status
        return {"best": None, "candidates": [], "note": note}
    candidates = _arch_heuristics(data)
    best = None
    if candidates and candidates[0]["score"] >= BEST_MIN_SCORE:
        best = candidates[0]
    return {"best": best, "candidates": candidates, "note": None}


# ---------------------------------------------------------------------------
# Strings
# ---------------------------------------------------------------------------

@dataclass
class StringExtraction:
    strings: Dict[str, List[StringHit]]
    truncated: Dict[str, bool]


def _string_pattern(name: str, min_len: int) -> bytes:
    if name == "ascii":
        return rb"[\x20-\x7e]{%d,}" % min_len
    upper = max(min_len, UTF16_RUN_LIMIT)
    if name == "utf16le":
        return rb"(?:[\x20-\x7e]\x00){%d,%d}" % (min_len, upper)
    if name == "utf16be":
        return rb"(?:\x00[\x20-\x7e]){%d,%d}" % (min_len, upper)
    raise ValueError("unknown encoding: %s" % name)


def _utf16_pair_char(data: bytes, name: str, pos: int) -> Optional[str]:
    if pos + 2 > len(data):
        return None
    if name == "utf16le":
        if data[pos + 1] == 0 and 0x20 <= data[pos] <= 0x7E:
            return chr(data[pos])
        return None
    if data[pos] == 0 and 0x20 <= data[pos + 1] <= 0x7E:
        return chr(data[pos + 1])
    return None


def _decode_utf16_match(raw: bytes, name: str) -> str:
    if name == "utf16le":
        return raw[0::2].decode("ascii")
    return raw[1::2].decode("ascii")


def _extend_utf16_tail(
    data: bytes, name: str, end: int, parts: List[str]
) -> int:
    tail: List[str] = []
    while end + 2 <= len(data):
        char = _utf16_pair_char(data, name, end)
        if char is None:
            break
        tail.append(char)
        end += 2
    if tail:
        parts.append("".join(tail))
    return end


def _iter_string_matches(
    pattern: "re.Pattern[bytes]", data: bytes, name: str, min_len: int
) -> Iterator[Tuple[int, str]]:
    if name == "ascii":
        for match in pattern.finditer(data):
            yield match.start(), match.group().decode("ascii")
        return
    # The UTF-16 pattern has a bounded repetition count to keep regex stack
    # memory flat; adjacent chunks of a longer run are stitched back together.
    start = -1
    end = 0
    parts: List[str] = []
    for match in pattern.finditer(data):
        match_start, match_end = match.span()
        if start >= 0 and match_start == end:
            parts.append(_decode_utf16_match(match.group(), name))
        else:
            if start >= 0:
                end = _extend_utf16_tail(data, name, end, parts)
                yield start, "".join(parts)
            start = match_start
            parts = [_decode_utf16_match(match.group(), name)]
        end = match_end
    if start < 0:
        return
    _extend_utf16_tail(data, name, end, parts)
    yield start, "".join(parts)


def _utf16le_trim(
    data: bytes, start: int, text: str, min_len: int
) -> Optional[Tuple[int, str, bool]]:
    """Realign a misaligned UTF-16LE match that swallowed the last ASCII byte.

    Aligned matches are trusted as UTF-16: printable ASCII immediately before
    an even-aligned match is common (for example b"ABCD" + UTF-16LE "hello")
    and must not be trimmed.

    Returns (start, text, trimmed), or None when the realigned text would be
    shorter than min_len (the hit must be dropped).
    """
    if (
        start <= 0
        or not (start & 1)
        or not (0x20 <= data[start - 1] <= 0x7E)
    ):
        return start, text, False
    run_start = start - 1
    while run_start > 0 and 0x20 <= data[run_start - 1] <= 0x7E:
        run_start -= 1
    run_len = start - run_start
    if run_len < UTF16_REALIGN_MIN_PREFIX:
        return start, text, False
    trimmed_text = text[1:]
    if len(trimmed_text) < min_len:
        return None
    return start + 2, trimmed_text, True


def _normalize_match(
    data: bytes,
    name: str,
    start: int,
    text: str,
    min_len: int,
    any_offset: bool,
) -> Optional[Tuple[int, str]]:
    """Apply the UTF-16LE realignment and offset-alignment filters."""
    trimmed = False
    if name == "utf16le" and not any_offset:
        trim_result = _utf16le_trim(data, start, text, min_len)
        if trim_result is None:
            return None
        start, text, trimmed = trim_result
    # UTF-16 on odd byte offsets is skipped by default unless the match was
    # realigned from a preceding ASCII string or any_offset was requested.
    if name in UTF16_ENCODINGS and not any_offset and not trimmed and (start & 1):
        return None
    return start, text


def _collect_strings(
    data: bytes,
    name: str,
    pattern: "re.Pattern[bytes]",
    min_len: int,
    max_strings: int,
    unique: bool,
    any_offset: bool,
) -> Tuple[List[StringHit], bool]:
    hits: List[StringHit] = []
    seen: Set[str] = set()
    for start, text in _iter_string_matches(pattern, data, name, min_len):
        normalized = _normalize_match(
            data, name, start, text, min_len, any_offset
        )
        if normalized is None:
            continue
        start, text = normalized
        if unique and text in seen:
            continue
        if len(hits) >= max_strings:
            return hits, True
        hits.append({"offset": start, "text": text})
        if unique:
            seen.add(text)
    return hits, False


def extract_strings_detailed(
    data: bytes,
    min_len: int,
    encodings: Sequence[str],
    max_strings: int,
    *,
    unique: bool = False,
    any_offset: bool = False,
) -> StringExtraction:
    if min_len < 1 or min_len > MAX_MIN_LEN:
        raise ValueError("min_len must be between 1 and %d" % MAX_MIN_LEN)
    if max_strings < 1:
        raise ValueError("max_strings must be at least 1")
    result: Dict[str, List[StringHit]] = {}
    truncated_map: Dict[str, bool] = {}
    for name in encodings:
        pattern_bytes = _string_pattern(name, min_len)
        try:
            pattern = re.compile(pattern_bytes)
        except (re.error, OverflowError) as exc:
            raise ValueError("invalid string pattern for %s: %s" % (name, exc))
        hits, truncated = _collect_strings(
            data, name, pattern, min_len, max_strings, unique, any_offset
        )
        result[name] = hits
        truncated_map[name] = truncated
    return StringExtraction(result, truncated_map)


def extract_strings(
    data: bytes,
    min_len: int,
    encodings: Sequence[str],
    max_strings: int,
    *,
    unique: bool = False,
    any_offset: bool = False,
) -> Dict[str, List[StringHit]]:
    extraction = extract_strings_detailed(
        data, min_len, encodings, max_strings, unique=unique, any_offset=any_offset
    )
    return extraction.strings


def dedupe_strings(hits: List[StringHit]) -> List[StringHit]:
    seen: Set[str] = set()
    out: List[StringHit] = []
    for hit in hits:
        text = hit["text"]
        if text in seen:
            continue
        seen.add(text)
        out.append(hit)
    return out


# ---------------------------------------------------------------------------
# Entropy
# ---------------------------------------------------------------------------

# Nominal thresholds for full 8-bit entropy (value, class name, map char).
ENTROPY_LEVELS: Tuple[Tuple[float, str, str], ...] = (
    (7.5, "high", "@"),
    (6.5, "dense", "#"),
    (5.0, "mixed", "+"),
    (3.0, "low", "."),
)
HIGH_ENTROPY_NOMINAL = 7.5

# Exact expected Shannon entropy of uniformly random bytes for calibration
# block sizes (computed from the binomial marginal of each byte category);
# above 4096 bytes the closed-form bias approximation is accurate enough.
_UNIFORM_ENTROPY_TABLE: Dict[int, float] = {
    1: 0.000000,
    2: 0.996094,
    3: 1.577156,
    4: 1.988300,
    5: 2.306341,
    6: 2.565494,
    7: 2.784012,
    8: 2.972789,
    9: 3.138852,
    10: 3.286999,
    11: 3.420652,
    12: 3.542340,
    13: 3.653979,
    14: 3.757063,
    15: 3.852774,
    16: 3.942065,
    32: 4.881787,
    64: 5.765717,
    128: 6.550083,
    256: 7.174966,
    512: 7.590438,
    1024: 7.808757,
    2048: 7.907966,
    4096: 7.954589,
}
_UNIFORM_ENTROPY_KEYS: Tuple[int, ...] = tuple(sorted(_UNIFORM_ENTROPY_TABLE))


def expected_uniform_entropy(block_size: int) -> float:
    """Expected Shannon entropy of uniformly random bytes in a block."""
    if block_size <= 0:
        return 0.0
    keys = _UNIFORM_ENTROPY_KEYS
    for index in range(len(keys) - 1):
        low, high = keys[index], keys[index + 1]
        if block_size <= high:
            frac = (block_size - low) / float(high - low)
            return (
                _UNIFORM_ENTROPY_TABLE[low]
                + frac * (_UNIFORM_ENTROPY_TABLE[high] - _UNIFORM_ENTROPY_TABLE[low])
            )
    return 8.0 - 255.0 / (2.0 * block_size * math.log(2.0))


def _entropy_scale(block_size: int) -> float:
    return expected_uniform_entropy(block_size) / 8.0


def entropy_class(value: float, block_size: int = DEFAULT_BLOCK_SIZE) -> str:
    scale = _entropy_scale(block_size)
    if scale <= 0.0:
        return "sparse"
    for nominal, name, _char in ENTROPY_LEVELS:
        if value >= nominal * scale:
            return name
    return "sparse"


def entropy_char(value: float, block_size: int = DEFAULT_BLOCK_SIZE) -> str:
    scale = _entropy_scale(block_size)
    if scale <= 0.0:
        return " "
    for nominal, _name, char in ENTROPY_LEVELS:
        if value >= nominal * scale:
            return char
    return " "


def entropy_high_threshold(block_size: int) -> float:
    return HIGH_ENTROPY_NOMINAL * _entropy_scale(block_size)


def shannon_entropy(block: bytes) -> float:
    if not block:
        return 0.0
    counts = Counter(block)
    total = len(block)
    value = -sum((count / total) * math.log2(count / total) for count in counts.values())
    return 0.0 if value == 0.0 else value


def effective_block_size(size: int, requested: int) -> int:
    """Raise the entropy block size so the number of blocks stays bounded."""
    if size <= 0 or requested <= 0:
        return requested
    if (size + requested - 1) // requested <= MAX_ENTROPY_BLOCKS:
        return requested
    needed = (size + MAX_ENTROPY_BLOCKS - 1) // MAX_ENTROPY_BLOCKS
    needed = max(needed, MIN_BLOCK_SIZE)
    return ((needed + MIN_BLOCK_SIZE - 1) // MIN_BLOCK_SIZE) * MIN_BLOCK_SIZE


def entropy_blocks(data: bytes, block_size: int) -> List[EntropyBlock]:
    blocks: List[EntropyBlock] = []
    for offset in range(0, len(data), block_size):
        chunk = data[offset:offset + block_size]
        size = len(chunk)
        value = round(shannon_entropy(chunk), 4)
        partial = size < block_size
        blocks.append(
            {
                "offset": offset,
                "size": size,
                "entropy": value,
                "class": entropy_class(value, size),
                "partial": partial,
            }
        )
    return blocks


def entropy_summary(
    blocks: List[EntropyBlock],
    block_size: int = DEFAULT_BLOCK_SIZE,
    requested_block_size: Optional[int] = None,
) -> EntropySummary:
    complete = [block for block in blocks if not block["partial"]]
    stats_blocks = complete or [block for block in blocks if block["partial"]]
    partial_included = not complete and bool(stats_blocks)
    if stats_blocks:
        values = [block["entropy"] for block in stats_blocks]
        max_value = max(values)
        max_block = stats_blocks[values.index(max_value)]
        high_count = sum(
            1
            for block in stats_blocks
            if entropy_high_threshold(block["size"]) > 0.0
            and block["entropy"] >= entropy_high_threshold(block["size"])
        )
        mean = round(sum(values) / len(values), 4)
        max_offset = max_block["offset"]
        high_pct = round(100.0 * high_count / len(values), 2)
    else:
        max_value = 0.0
        max_offset = 0
        mean = 0.0
        high_pct = 0.0
    requested = block_size if requested_block_size is None else requested_block_size
    return {
        "mean": mean,
        "max": max_value,
        "max_offset": max_offset,
        "high_pct": high_pct,
        "blocks": blocks,
        "block_size": block_size,
        "requested_block_size": requested,
        "block_size_adjusted": block_size != requested,
        "complete_blocks": len(complete),
        "partial_blocks": len(blocks) - len(complete),
        "partial_included": partial_included,
    }


# ---------------------------------------------------------------------------
# Report assembly
# ---------------------------------------------------------------------------

def build_report(
    path: str, data: bytes, args: argparse.Namespace, encodings: Sequence[str]
) -> Report:
    fmt = detect_format(data)
    arch = detect_arch(data, fmt)

    extraction = extract_strings_detailed(
        data,
        int(args.min_len),
        encodings,
        int(args.max_strings),
        unique=bool(args.unique),
        any_offset=bool(getattr(args, "utf16_any_offset", False)),
    )

    requested_block_size = int(args.block_size)
    block_size = effective_block_size(len(data), requested_block_size)
    blocks = entropy_blocks(data, block_size)
    entropy = entropy_summary(blocks, block_size, requested_block_size)
    embedded, embedded_truncated = carve_signatures_detailed(data)

    return {
        "tool": "fwstrings",
        "version": VERSION,
        "file": os.path.abspath(path),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "format": fmt.to_dict(),
        "arch": arch,
        "strings": extraction.strings,
        "strings_truncated": extraction.truncated,
        "truncated": any(extraction.truncated.values()),
        "entropy": entropy,
        "embedded": embedded,
        "embedded_truncated": embedded_truncated,
    }


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

_RESET = "\x1b[0m"
_MAP_COLORS: Dict[str, str] = {"@": "31", "#": "35", "+": "33", ".": "2", " ": "2"}


def paint(text: str, code: Optional[str], color: bool) -> str:
    if not color or code is None:
        return text
    return "\x1b[%sm%s%s" % (code, text, _RESET)


def enable_ansi() -> bool:
    if sys.platform != "win32":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)) == 0:
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except (AttributeError, OSError, ValueError):
        return False


def _colored_map_char(value: float, block_size: int, color: bool) -> str:
    char = entropy_char(value, block_size)
    return paint(char, _MAP_COLORS.get(char), color)


def render_map(
    blocks: List[EntropyBlock],
    width: int,
    block_size: int,
    color: bool,
    max_rows: int = DEFAULT_MAP_ROWS,
) -> List[str]:
    complete = [block for block in blocks if not block["partial"]]
    map_blocks = complete or [block for block in blocks if block["partial"]]
    if not map_blocks:
        return []
    max_rows = max(1, max_rows)
    rows = min((len(map_blocks) + width - 1) // width, max_rows)
    capacity = rows * width
    values: List[Tuple[int, float, int]] = []
    if len(map_blocks) > capacity:
        per_cell = (len(map_blocks) + capacity - 1) // capacity
        for index in range(0, len(map_blocks), per_cell):
            group = map_blocks[index:index + per_cell]
            best = max(group, key=lambda block: block["entropy"])
            values.append(
                (group[0]["offset"], best["entropy"], group[0]["size"] or block_size)
            )
    else:
        values = [
            (block["offset"], block["entropy"], block["size"] or block_size)
            for block in map_blocks
        ]
    lines: List[str] = []
    for row_start in range(0, len(values), width):
        chunk = values[row_start:row_start + width]
        chars = "".join(
            _colored_map_char(value, cell_size, color)
            for _offset, value, cell_size in chunk
        )
        lines.append(
            "  %s  %s" % (paint("0x%08x" % chunk[0][0], "2", color), chars)
        )
    return lines


def _flatten_strings(strings: Dict[str, List[StringHit]]) -> List[Tuple[str, StringHit]]:
    flat: List[Tuple[str, StringHit]] = []
    for name in ENCODINGS:
        for hit in strings.get(name, []):
            flat.append((name, hit))
    flat.sort(key=lambda item: item[1]["offset"])
    return flat


def _render_header(report: Report, display_path: str, color: bool) -> List[str]:
    fmt = report["format"]
    lines = [
        paint("File      : ", "1", color) + display_path,
        paint("Size      : ", "1", color) + "{:,} bytes".format(report["size"]),
        paint("SHA-256   : ", "1", color) + report["sha256"],
        paint("Format    : ", "1", color) + fmt["label"],
    ]
    if fmt["status"] != "ok":
        lines[-1] += paint("  [%s]" % fmt["status"], "31", color)
        if fmt["detail"]:
            lines.append(paint("            %s" % fmt["detail"], "2", color))
    return lines


def _render_arch(report: Report, color: bool) -> List[str]:
    lines: List[str] = []
    arch = report["arch"]
    best = arch["best"]
    if best:
        lines.append(
            paint("CPU guess : ", "1", color)
            + "%s  (score %d, %s)" % (best["name"], best["score"], best["confidence"])
        )
        for evidence in best["evidence"][:4]:
            lines.append("            - " + evidence)
    else:
        lines.append(paint("CPU guess : ", "1", color) + "unknown (no strong signature)")
    others = [
        item for item in arch["candidates"]
        if best is None or item["name"] != best["name"]
    ]
    if others:
        lines.append(
            paint("            other candidates: ", "2", color)
            + ", ".join("%s %d" % (item["name"], item["score"]) for item in others[:4])
        )
    if arch["note"]:
        lines.append(paint("            note: " + arch["note"], "2", color))
    return lines


def _render_entropy(
    entropy: EntropySummary, map_width: int, map_rows: int, color: bool
) -> List[str]:
    lines = [
        paint("Entropy   : ", "1", color)
        + "mean %.2f / 8.00, max %.2f @ 0x%08x"
        % (entropy["mean"], entropy["max"], entropy["max_offset"]),
        "            high-entropy blocks: %.1f%% (block size %d)"
        % (entropy["high_pct"], entropy["block_size"]),
    ]
    if entropy["block_size_adjusted"]:
        lines.append(
            paint(
                "            block size auto-adjusted from %d to %d (cap %d blocks)"
                % (
                    entropy["requested_block_size"],
                    entropy["block_size"],
                    MAX_ENTROPY_BLOCKS,
                ),
                "33",
                color,
            )
        )
    if entropy["partial_blocks"]:
        if entropy["partial_included"]:
            lines.append(
                paint(
                    "            no complete blocks: statistics use the partial block",
                    "2",
                    color,
                )
            )
        else:
            lines.append(
                paint(
                    "            partial trailing block excluded from statistics",
                    "2",
                    color,
                )
            )
    complete = [block for block in entropy["blocks"] if not block["partial"]]
    map_blocks = complete or [
        block for block in entropy["blocks"] if block["partial"]
    ]
    if map_blocks:
        natural_rows = (len(map_blocks) + map_width - 1) // map_width
        if natural_rows > map_rows:
            lines.append(
                paint(
                    "  map downsampled to at most %d rows (each char = max of a "
                    "block group; full blocks in --json):" % map_rows,
                    "2",
                    color,
                )
            )
        else:
            lines.append(
                paint(
                    "  map (@ high, # dense, + mixed, . low, space sparse):",
                    "2",
                    color,
                )
            )
        lines.extend(
            render_map(
                entropy["blocks"], map_width, entropy["block_size"], color, map_rows
            )
        )
    return lines


def _render_embedded(
    embedded: List[EmbeddedHit], truncated: bool, color: bool
) -> List[str]:
    if not embedded:
        return [paint("Embedded signatures: none", "1", color)]
    suffix = ", truncated" if truncated else ""
    lines = [
        paint("Embedded signatures (%d%s):" % (len(embedded), suffix), "1", color)
    ]
    for hit in embedded[:20]:
        lines.append("  0x%08x  %s" % (hit["offset"], hit["type"]))
    if len(embedded) > 20:
        lines.append(paint("  ... %d more" % (len(embedded) - 20), "2", color))
    if truncated:
        lines.append(
            paint(
                "  per-type carve limit reached (embedded_truncated=true in --json)",
                "2",
                color,
            )
        )
    return lines


def _render_strings(report: Report, args: argparse.Namespace, color: bool) -> List[str]:
    strings = report["strings"]
    total = sum(len(hits) for hits in strings.values())
    suffix = "min length %d, unique=%s" % (
        args.min_len,
        "yes" if args.unique else "no",
    )
    if any(report["strings_truncated"].values()):
        header = "%d+ (truncated, see --max-strings); %s" % (total, suffix)
    else:
        header = "%d found (%s)" % (total, suffix)
    lines = [paint("Strings   : ", "1", color) + header]
    flat = _flatten_strings(strings)
    shown = flat[: int(args.strings_limit)]
    for name, hit in shown:
        text = hit["text"]
        if len(text) > 96:
            text = text[:95] + "..."
        lines.append("  0x%08x  %-7s %s" % (hit["offset"], name, text))
    if len(flat) > len(shown):
        lines.append(
            paint(
                "  ... %d more (use --strings-limit or --txt)" % (len(flat) - len(shown)),
                "2",
                color,
            )
        )
    if not flat:
        lines.append(paint("  no strings matched the filters", "2", color))
    return lines


def render_report(report: Report, args: argparse.Namespace, color: bool = True) -> str:
    lines: List[str] = [
        paint("fwstrings %s" % VERSION, "1", color),
        paint("=" * 58, "2", color),
        "",
    ]
    lines.extend(
        _render_header(report, str(getattr(args, "file", report["file"])), color)
    )
    lines.append("")
    lines.extend(_render_arch(report, color))
    lines.append("")
    lines.extend(
        _render_entropy(
            report["entropy"],
            int(args.map_width),
            int(getattr(args, "map_rows", DEFAULT_MAP_ROWS)),
            color,
        )
    )
    lines.append("")
    lines.extend(
        _render_embedded(report["embedded"], report["embedded_truncated"], color)
    )
    lines.append("")
    lines.extend(_render_strings(report, args, color))
    lines.append("")
    return "\n".join(lines)


def render_txt(report: Report) -> str:
    lines = [
        "# fwstrings %s strings report" % VERSION,
        "# file: %s" % report["file"],
        "# sha256: %s" % report["sha256"],
        "# format: %s" % report["format"]["label"],
    ]
    for name, hit in _flatten_strings(report["strings"]):
        lines.append("0x%08x  %-7s %s" % (hit["offset"], name, hit["text"]))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_encodings(value: str) -> List[str]:
    names = [part.strip().lower() for part in value.split(",") if part.strip()]
    if not names:
        raise ValueError("no encodings selected")
    bad = [name for name in names if name not in ENCODINGS]
    if bad:
        raise ValueError("unknown encoding(s): %s" % ", ".join(bad))
    return [name for name in ENCODINGS if name in names]


def _int_validator(minimum: int, maximum: Optional[int] = None) -> Callable[[str], int]:
    def parse(value: str) -> int:
        try:
            number = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError("invalid integer value: %r" % value)
        too_small = number < minimum
        too_large = maximum is not None and number > maximum
        if too_small or too_large:
            if maximum is None:
                raise argparse.ArgumentTypeError("must be at least %d" % minimum)
            raise argparse.ArgumentTypeError(
                "must be between %d and %d" % (minimum, maximum)
            )
        return number

    return parse


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="backslashreplace")
            except (OSError, ValueError):
                pass


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="fwstrings",
        description=(
            "Zero-dependency firmware triage: strings, entropy map, "
            "container signatures, CPU heuristics."
        ),
    )
    parser.add_argument("file", help="firmware image or binary to inspect")
    parser.add_argument(
        "--min-len",
        type=_int_validator(1, MAX_MIN_LEN),
        default=DEFAULT_MIN_LEN,
        metavar="N",
        help="minimum string length, 1..65536 (default: 4)",
    )
    parser.add_argument(
        "--encodings",
        default=",".join(DEFAULT_ENCODINGS),
        help="comma-separated: ascii,utf16le,utf16be (default: ascii,utf16le)",
    )
    parser.add_argument(
        "--unique",
        action="store_true",
        help="deduplicate strings, keeping the first offset",
    )
    parser.add_argument(
        "--utf16-any-offset",
        action="store_true",
        help=(
            "accept UTF-16 strings at any byte offset (default: even offsets "
            "only, plus realigned ASCII-prefixed strings)"
        ),
    )
    parser.add_argument(
        "--max-strings",
        type=_int_validator(1),
        default=DEFAULT_MAX_STRINGS,
        metavar="N",
        help="max strings per encoding (default: 5000)",
    )
    parser.add_argument(
        "--strings-limit",
        type=_int_validator(0),
        default=DEFAULT_STRINGS_LIMIT,
        metavar="N",
        help="strings shown in the console report (default: 40)",
    )
    parser.add_argument(
        "--block-size",
        type=_int_validator(MIN_BLOCK_SIZE),
        default=DEFAULT_BLOCK_SIZE,
        metavar="N",
        help=(
            "entropy block size in bytes, min 16 (default: 4096); auto-raised "
            "to cap blocks at 65536"
        ),
    )
    parser.add_argument(
        "--map-width",
        type=_int_validator(1),
        default=DEFAULT_MAP_WIDTH,
        metavar="N",
        help="entropy map characters per row (default: 72)",
    )
    parser.add_argument(
        "--map-rows",
        type=_int_validator(1, MAX_MAP_ROWS),
        default=DEFAULT_MAP_ROWS,
        metavar="N",
        help=(
            "max entropy map rows on the console, 1..%d (default: %d); "
            "more blocks are aggregated by max entropy" % (MAX_MAP_ROWS, DEFAULT_MAP_ROWS)
        ),
    )
    parser.add_argument(
        "--json",
        metavar="PATH",
        help="write JSON report to PATH ('-' for stdout)",
    )
    parser.add_argument(
        "--txt",
        metavar="PATH",
        help="write strings to PATH ('-' for stdout)",
    )
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    parser.add_argument("--quiet", action="store_true", help="suppress the console report")
    parser.add_argument("--version", action="version", version="%(prog)s " + VERSION)
    return parser.parse_args(argv)


def _fail(message: str) -> int:
    print("fwstrings: error: %s" % message, file=sys.stderr)
    return 2


def _same_output_path(first: str, second: str) -> bool:
    if os.path.normcase(os.path.realpath(first)) == os.path.normcase(
        os.path.realpath(second)
    ):
        return True
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def _validate_output_paths(args: argparse.Namespace) -> Optional[str]:
    json_path: Optional[str] = args.json
    txt_path: Optional[str] = args.txt
    input_path = str(args.file)
    if json_path == "-" and txt_path == "-":
        return "--json - and --txt - cannot share stdout"
    if (
        json_path
        and txt_path
        and json_path != "-"
        and txt_path != "-"
        and _same_output_path(json_path, txt_path)
    ):
        return "--json and --txt must not point to the same file"
    for option, path in (("--json", json_path), ("--txt", txt_path)):
        if path and path != "-" and _same_output_path(path, input_path):
            return "%s output must not overwrite the input file" % option
    return None


def _resolve_output_target(
    path: str,
) -> Tuple[Optional[str], Optional[os.stat_result], Optional[str]]:
    """Return (resolved_path, existing_stat, error); None path means direct write."""
    try:
        existing = os.stat(path)
    except FileNotFoundError:
        existing = None
    except OSError as exc:
        return None, None, str(exc)
    if existing is not None:
        if stat.S_ISDIR(existing.st_mode):
            return None, None, "output path is a directory: %s" % path
        if not stat.S_ISREG(existing.st_mode):
            return None, existing, None
    return os.path.realpath(path), existing, None


def _default_file_mode() -> int:
    mask = os.umask(0)
    os.umask(mask)
    return 0o666 & ~mask


def _write_temp_file(
    path: str, content: str, existing: Optional[os.stat_result]
) -> Tuple[Optional[str], Optional[str]]:
    directory = os.path.dirname(os.path.abspath(path))
    temp_path: Optional[str] = None
    try:
        fd, temp_path = tempfile.mkstemp(
            prefix=".fwstrings-", suffix=".tmp", dir=directory
        )
        with os.fdopen(
            fd, "w", encoding="utf-8", errors="backslashreplace", newline="\n"
        ) as handle:
            handle.write(content)
        if existing is not None:
            shutil.copymode(path, temp_path)
        else:
            os.chmod(temp_path, _default_file_mode())
    except (OSError, UnicodeError) as exc:
        if temp_path is not None:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
        return None, str(exc)
    return temp_path, None


def _queue_output(
    path: str,
    content: str,
    prepared: List[Tuple[str, str]],
    direct: List[Tuple[str, str]],
) -> Optional[str]:
    resolved, existing, error = _resolve_output_target(path)
    if error is not None:
        return error
    if resolved is None:
        direct.append((path, content))
        return None
    temp_path, write_error = _write_temp_file(resolved, content, existing)
    if write_error is not None:
        return write_error
    if temp_path is None:
        return "failed to prepare output: %s" % path
    prepared.append((temp_path, resolved))
    return None


def _stage_outputs(
    args: argparse.Namespace,
    report: Report,
    prepared: List[Tuple[str, str]],
    direct: List[Tuple[str, str]],
    stdout_parts: List[str],
) -> Optional[str]:
    if args.txt:
        content = render_txt(report)
        if args.txt == "-":
            stdout_parts.append(content)
        else:
            error = _queue_output(str(args.txt), content, prepared, direct)
            if error is not None:
                return error
    if args.json:
        content = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
        if args.json == "-":
            stdout_parts.append(content)
        else:
            error = _queue_output(str(args.json), content, prepared, direct)
            if error is not None:
                return error
    return None


def _write_direct_output(path: str, content: str) -> Optional[str]:
    try:
        with open(
            path, "w", encoding="utf-8", errors="backslashreplace", newline="\n"
        ) as handle:
            handle.write(content)
    except (OSError, UnicodeError) as exc:
        return str(exc)
    return None


def _write_outputs(args: argparse.Namespace, report: Report) -> Optional[str]:
    stdout_parts: List[str] = []
    prepared: List[Tuple[str, str]] = []
    direct: List[Tuple[str, str]] = []
    try:
        error = _stage_outputs(args, report, prepared, direct, stdout_parts)
        if error is not None:
            return error
        # All regular files are written next to their targets first, so a
        # failure on the second output cannot leave the first one partially
        # updated. Devices, FIFOs and other non-regular targets are written
        # through directly instead of being replaced.
        for temp_path, target in prepared:
            try:
                os.replace(temp_path, target)
            except OSError as exc:
                return str(exc)
        for path, content in direct:
            error = _write_direct_output(path, content)
            if error is not None:
                return error
        for part in stdout_parts:
            sys.stdout.write(part)
        return None
    finally:
        for temp_path, _target in prepared:
            try:
                os.unlink(temp_path)
            except OSError:
                pass


@contextmanager
def _open_input(path: str) -> Iterator[bytes]:
    """Read-only mmap for regular non-empty files, bytes fallback otherwise."""
    with open(path, "rb") as handle:
        info = os.fstat(handle.fileno())
        if info.st_size == 0 or not stat.S_ISREG(info.st_mode):
            yield handle.read()
            return
        try:
            mapped = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
        except (OSError, ValueError):
            yield handle.read()
            return
        try:
            # mmap supports the read-only bytes protocol used by detectors,
            # validators, regex search and hashing without copying the file.
            yield cast(bytes, mapped)
        finally:
            mapped.close()


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_stdio()
    args = parse_args(sys.argv[1:] if argv is None else argv)
    error = _validate_output_paths(args)
    if error is not None:
        return _fail(error)
    json_path: Optional[str] = args.json
    txt_path: Optional[str] = args.txt
    try:
        encodings = parse_encodings(str(args.encodings))
    except ValueError as exc:
        return _fail(str(exc))
    try:
        with _open_input(str(args.file)) as data:
            report = build_report(str(args.file), data, args, encodings)
    except (OSError, ValueError) as exc:
        return _fail(str(exc))
    color = (
        not bool(args.no_color)
        and sys.stdout.isatty()
        and "NO_COLOR" not in os.environ
        and enable_ansi()
    )
    try:
        error = _write_outputs(args, report)
    except (OSError, UnicodeError) as exc:
        return _fail(str(exc))
    if error is not None:
        return _fail(error)
    if not args.quiet and json_path != "-" and txt_path != "-":
        sys.stdout.write(render_report(report, args, color) + "\n")
    return 0


def cli() -> None:
    sys.exit(main())


if __name__ == "__main__":
    cli()

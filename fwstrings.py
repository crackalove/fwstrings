#!/usr/bin/env python3
"""fwstrings - zero-dependency firmware triage.

Features
--------
* ASCII / UTF-16LE / UTF-16BE string extraction with file offsets
* Shannon entropy map with compressed/encrypted block highlighting
* Container detection (ELF, PE, Mach-O, uImage, SquashFS, DTB, ...)
* Embedded signature carving (gzip, xz, zstd, ZIP, uImage, ...)
* CPU architecture heuristics for raw images (ARM, AArch64, MIPS, x86,
  PowerPC, RISC-V)
* Human-readable report, JSON, and plain-text strings output

The architecture detector is heuristic by design: it reports a score and the
evidence it used, not a guarantee. For ELF/PE/Mach-O/uImage the answer comes
from the format header and is authoritative.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import struct
import sys
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

VERSION = "1.0.0"

DEFAULT_MIN_LEN = 4
DEFAULT_BLOCK_SIZE = 4096
DEFAULT_MAX_STRINGS = 5000
DEFAULT_STRINGS_LIMIT = 40
DEFAULT_MAP_WIDTH = 72
DEFAULT_CARVE_LIMIT = 8
MAX_MAP_ROWS = 40

ENTROPY_HIGH = 7.5
ENTROPY_DENSE = 6.5
ENTROPY_MIXED = 5.0
ENTROPY_LOW = 3.0

ENCODINGS = ("ascii", "utf16le", "utf16be")
DEFAULT_ENCODINGS = ("ascii", "utf16le")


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


@dataclass
class FormatInfo:
    kind: str
    label: str
    bits: Optional[int] = None
    endian: Optional[str] = None
    arch: Optional[str] = None
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "label": self.label,
            "bits": self.bits,
            "endian": self.endian,
            "arch": self.arch,
            "detail": self.detail,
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
    0xB7: "AArch64",
    0xF3: "RISC-V",
}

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

# (magic, human label, kind)
CONTAINER_MAGICS = [
    (b"\x1f\x8b\x08", "gzip compressed data", "gzip"),
    (b"\xfd7zXZ\x00", "XZ compressed data", "xz"),
    (b"\x28\xb5\x2f\xfd", "Zstandard compressed data", "zstd"),
    (b"\x04\x22\x4d\x18", "LZ4 frame", "lz4"),
    (b"PK\x03\x04", "ZIP archive", "zip"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "7z"),
    (b"Rar!\x1a\x07", "RAR archive", "rar"),
    (b"\x89PNG\r\n\x1a\n", "PNG image", "png"),
    (b"\xff\xd8\xff", "JPEG image", "jpeg"),
    (b"%PDF-", "PDF document", "pdf"),
    (b"SQLite format 3\x00", "SQLite database", "sqlite"),
]


def _detect_elf(data: bytes) -> Optional[FormatInfo]:
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return None
    ei_class, ei_data = data[4], data[5]
    bits = {1: 32, 2: 64}.get(ei_class)
    endian = {1: "little", 2: "big"}.get(ei_data)
    if bits is None or endian is None:
        return None
    fmt = "<" if endian == "little" else ">"
    machine = struct.unpack_from(fmt + "H", data, 18)[0]
    arch = ELF_MACHINES.get(machine)
    label = "ELF %d-bit %s-endian" % (bits, endian)
    if arch:
        label += ", " + arch
    return FormatInfo(
        kind="elf",
        label=label,
        bits=bits,
        endian=endian,
        arch=arch,
        detail="e_machine=0x%04x" % machine,
    )


def _detect_pe(data: bytes) -> Optional[FormatInfo]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 6 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        return None
    machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
    arch = PE_MACHINES.get(machine)
    bits = 64 if machine in (0x8664, 0x0200, 0xAA64, 0x5064) else 32
    label = "PE executable"
    if arch:
        label += ", " + arch
    return FormatInfo(
        kind="pe",
        label=label,
        bits=bits,
        endian="little",
        arch=arch,
        detail="machine=0x%04x" % machine,
    )


def _detect_macho(data: bytes) -> Optional[FormatInfo]:
    if len(data) < 4:
        return None
    magic = data[:4]
    if magic in MACHO_MAGICS:
        desc, endian, bits = MACHO_MAGICS[magic]
        arch = None
        detail = ""
        if len(data) >= 8:
            cpu = struct.unpack_from(("<" if endian == "little" else ">") + "I", data, 4)[0]
            arch = MACHO_CPUS.get(cpu)
            detail = "cputype=0x%x" % cpu
        label = "Mach-O " + desc
        if arch:
            label += ", " + arch
        return FormatInfo("macho", label, bits, endian, arch, detail)
    if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
        return FormatInfo("macho-fat", "Mach-O universal (fat) binary")
    return None


def _detect_uimage(data: bytes) -> Optional[FormatInfo]:
    if len(data) < 4 or data[:4] != b"\x27\x05\x19\x56":
        return None
    if len(data) < 64:
        return FormatInfo("uimage", "U-Boot uImage (truncated header)")
    payload = struct.unpack_from(">I", data, 12)[0]
    os_id = data[28]
    arch_id = data[29]
    comp_id = data[31]
    arch = UIMAGE_ARCH.get(arch_id)
    comp = UIMAGE_COMP.get(comp_id, "id %d" % comp_id)
    label = "U-Boot uImage"
    if arch:
        label += ", " + arch
    if comp != "none":
        label += ", " + comp
    detail = "payload=%d bytes, os=%d, arch=%d, comp=%d" % (payload, os_id, arch_id, comp_id)
    return FormatInfo("uimage", label, None, "big", arch, detail)


def _detect_dtb(data: bytes) -> Optional[FormatInfo]:
    if len(data) < 8 or data[:4] != b"\xd0\x0d\xfe\xed":
        return None
    total = struct.unpack_from(">I", data, 4)[0]
    return FormatInfo("dtb", "Flattened device tree (DTB)", None, "big", None, "totalsize=%d" % total)


def _detect_squashfs(data: bytes) -> Optional[FormatInfo]:
    if len(data) < 4:
        return None
    if data[:4] == b"hsqs":
        return FormatInfo("squashfs", "SquashFS (little-endian)", None, "little")
    if data[:4] == b"sqsh":
        return FormatInfo("squashfs", "SquashFS (big-endian)", None, "big")
    return None


def detect_format(data: bytes) -> FormatInfo:
    """Identify the container at offset 0."""
    for detector in (_detect_elf, _detect_pe, _detect_macho, _detect_uimage, _detect_dtb, _detect_squashfs):
        info = detector(data)
        if info is not None:
            return info

    if data[:4] == b"\x45\x3d\xcd\x28":
        return FormatInfo("cramfs", "CramFS (little-endian)", None, "little")
    if data[:4] == b"UBI#":
        return FormatInfo("ubi", "UBI image")
    if data[:8] == b"ANDROID!":
        return FormatInfo("android-boot", "Android boot image")
    if len(data) >= 4 and data[:3] == b"BZh" and data[3:4] in b"123456789":
        return FormatInfo("bzip2", "bzip2 compressed data")
    for magic, label, kind in CONTAINER_MAGICS:
        if data.startswith(magic):
            return FormatInfo(kind, label)
    if len(data) >= 262 and data[257:262] == b"ustar":
        return FormatInfo("tar", "POSIX tar archive")
    if len(data) >= 0x8006 and data[0x8001:0x8006] == b"CD001":
        return FormatInfo("iso9660", "ISO 9660 image")
    return FormatInfo("raw", "raw binary (no known container header)")


# ---------------------------------------------------------------------------
# CPU architecture heuristics
# ---------------------------------------------------------------------------

def _confidence(score: int) -> str:
    if score >= 8:
        return "high"
    if score >= 5:
        return "medium"
    return "low"


def _arch_heuristics(data: bytes) -> List[dict]:
    """Return scored architecture candidates for a raw image."""
    cands: Dict[str, dict] = {}

    def add(name: str, points: int, evidence: str) -> None:
        if points <= 0:
            return
        entry = cands.setdefault(name, {"name": name, "score": 0, "evidence": []})
        entry["score"] += points
        if evidence and evidence not in entry["evidence"]:
            entry["evidence"].append(evidence)

    head = data[:1024]
    words_le = _words(data, 256, "<")
    words_be = _words(data, 256, ">")

    # --- ARM / Cortex-M ---------------------------------------------------
    branches = sum(1 for w in words_le[:16] if (w & 0x0E000000) == 0x0A000000)
    if branches:
        add("ARM", min(branches, 4), "%d ARM branch opcode(s) in vector area" % branches)

    if len(words_le) >= 2:
        sp, reset = words_le[0], words_le[1]
        ram_sp = (0x20000000 <= sp <= 0x20100000) or (0x10000000 <= sp <= 0x10100000)
        flash_reset = (0x08000000 <= reset <= 0x08200000) or (0x00000000 <= reset <= 0x00200000)
        if ram_sp and (sp % 8 == 0) and (reset & 1) and flash_reset:
            add(
                "ARM Cortex-M",
                6,
                "vector table: SP=%s, reset=%s" % (_hex(sp), _hex(reset)),
            )

    thumb_hits = sum(head.count(p) for p in (b"\x00\xb5", b"\x10\xb5", b"\x2d\xe9", b"\xf0\xb5", b"\x70\xb5"))
    if thumb_hits:
        add("ARM", min(thumb_hits, 3), "%d Thumb prologue pattern(s)" % thumb_hits)

    # --- AArch64 ----------------------------------------------------------
    a64_known = {
        0xA9BF7BFD: "stp x29,x30,[sp,#-16]!",
        0xA9BE7BFD: "stp x29,x30,[sp,#-32]!",
        0xD503201F: "nop",
        0xD65F03C0: "ret",
        0x910003FD: "mov x29,sp",
    }
    a64_hits = [a64_known[w] for w in words_le[:64] if w in a64_known]
    if a64_hits:
        sample = ", ".join(sorted(set(a64_hits))[:3])
        add("AArch64", min(len(a64_hits) * 2, 6), "%d AArch64 opcode(s): %s" % (len(a64_hits), sample))

    # --- MIPS -------------------------------------------------------------
    for endian, label in (("<", "little"), (">", "big")):
        words = _words(data, 64, endian)
        score = 0
        seen = []
        for w in words:
            if (w & 0xFFFF0000) == 0x27BD0000:
                score += 2
                seen.append("addiu sp")
            elif (w & 0xFFFF0000) == 0xAFBF0000:
                score += 1
                seen.append("sw ra")
            elif (w & 0xFFFF0000) == 0x3C1C0000:
                score += 1
                seen.append("lui gp")
            elif w == 0x03E00008:
                score += 1
                seen.append("jr ra")
        if score:
            add(
                "MIPS (%s-endian)" % label,
                min(score, 6),
                "%d MIPS prologue opcode(s): %s" % (len(seen), ", ".join(sorted(set(seen)))),
            )

    # --- x86 / x86-64 -----------------------------------------------------
    x86_patterns = [
        (b"\x55\x8b\xec", 3, "push ebp; mov ebp,esp"),
        (b"\x55\x48\x89\xe5", 3, "push rbp; mov rbp,rsp"),
        (b"\x8b\xff\x55\x8b\xec", 3, "MSVC frame prologue"),
        (b"\x48\x83\xec", 1, "sub rsp,imm"),
        (b"\x48\x89\x5c\x24", 1, "mov [rsp+..],rbx"),
        (b"\x0f\x1f\x84\x00", 1, "multi-byte nop"),
        (b"\xcc\xcc\xcc", 1, "int3 padding"),
    ]
    x86_score = 0
    x86_seen = []
    for pattern, points, desc in x86_patterns:
        hits = head.count(pattern)
        if hits:
            x86_score += points * min(hits, 2)
            x86_seen.append(desc)
    if x86_score:
        add("x86 / x86-64", min(x86_score, 6), "x86 patterns: " + ", ".join(x86_seen))

    # --- PowerPC ----------------------------------------------------------
    ppc_score = 0
    ppc_seen = []
    for w in words_be[:64]:
        if (w & 0xFFFF0000) == 0x94210000:
            ppc_score += 2
            ppc_seen.append("stwu r1")
        elif w == 0x7C0802A6:
            ppc_score += 1
            ppc_seen.append("mflr r0")
        elif (w & 0xFFFF0000) == 0x93E10000:
            ppc_score += 1
            ppc_seen.append("stw r31")
        elif w == 0x4E800020:
            ppc_score += 1
            ppc_seen.append("blr")
    if ppc_score:
        add(
            "PowerPC (big-endian)",
            min(ppc_score, 6),
            "%d PowerPC opcode(s): %s" % (len(ppc_seen), ", ".join(sorted(set(ppc_seen)))),
        )

    # --- RISC-V -----------------------------------------------------------
    rv_score = 0
    rv_seen = []
    for w in words_le[:64]:
        if (
            (w & 0x7F) == 0x13
            and ((w >> 12) & 0x7) == 0
            and ((w >> 7) & 0x1F) == 2
            and ((w >> 15) & 0x1F) == 2
        ):
            rv_score += 2
            rv_seen.append("addi sp,sp,imm")
        elif w == 0x00112023:
            rv_score += 1
            rv_seen.append("sw ra,12(sp)")
        elif w == 0x00008067:
            rv_score += 1
            rv_seen.append("ret")
        elif w == 0x00000013:
            rv_score += 1
            rv_seen.append("nop")
    if rv_score:
        add(
            "RISC-V (little-endian)",
            min(rv_score, 6),
            "%d RISC-V opcode(s): %s" % (len(rv_seen), ", ".join(sorted(set(rv_seen)))),
        )

    ordered = sorted(cands.values(), key=lambda c: (-c["score"], c["name"]))
    for entry in ordered:
        entry["confidence"] = _confidence(entry["score"])
        entry["evidence"] = entry["evidence"][:6]
    return ordered


def detect_arch(data: bytes, fmt: FormatInfo) -> dict:
    """Return the best CPU guess plus all heuristic candidates."""
    if fmt.arch:
        return {
            "best": {
                "name": fmt.arch,
                "score": 10,
                "confidence": "high (format header)",
                "evidence": ["%s header: %s" % (fmt.kind.upper(), fmt.detail or fmt.label)],
            },
            "candidates": [],
        }
    if fmt.kind != "raw":
        return {
            "best": None,
            "candidates": [],
            "note": "not attempted for %s container" % fmt.kind,
        }

    candidates = _arch_heuristics(data)
    best = None
    if candidates and candidates[0]["score"] >= 3:
        best = candidates[0]
    return {"best": best, "candidates": candidates}


# ---------------------------------------------------------------------------
# Strings
# ---------------------------------------------------------------------------

def extract_strings(data: bytes, min_len: int, encodings: Sequence[str], max_strings: int) -> Dict[str, List[dict]]:
    result: Dict[str, List[dict]] = {}
    specs = {
        "ascii": (rb"[\x20-\x7e]{%d,}" % min_len, "ascii"),
        "utf16le": (rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, "utf-16le"),
        "utf16be": (rb"(?:\x00[\x20-\x7e]){%d,}" % min_len, "utf-16be"),
    }
    for name in encodings:
        pattern, codec = specs[name]
        hits: List[dict] = []
        for match in re.finditer(pattern, data):
            start = match.start()
            text = match.group().decode(codec)
            # A UTF-16LE run can swallow the last printable byte of a
            # preceding null-terminated ASCII string (``...d\0p\0r\0``).
            # Trim it when the ASCII run in front looks like a real string.
            if name == "utf16le" and start > 0 and 0x20 <= data[start - 1] <= 0x7E:
                run_end = start - 1
                run_start = run_end
                while run_start > 0 and 0x20 <= data[run_start - 1] <= 0x7E:
                    run_start -= 1
                if run_end - run_start + 1 >= min_len:
                    start += 2
                    text = text[1:]
                    if len(text) < min_len:
                        continue
            hits.append({"offset": start, "text": text})
            if len(hits) >= max_strings:
                break
        result[name] = hits
    return result


def dedupe_strings(hits: List[dict]) -> List[dict]:
    seen = set()
    out = []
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

def shannon_entropy(block: bytes) -> float:
    if not block:
        return 0.0
    counts = Counter(block)
    total = len(block)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def entropy_class(value: float) -> str:
    if value >= ENTROPY_HIGH:
        return "high"
    if value >= ENTROPY_DENSE:
        return "dense"
    if value >= ENTROPY_MIXED:
        return "mixed"
    if value >= ENTROPY_LOW:
        return "low"
    return "sparse"


def entropy_blocks(data: bytes, block_size: int) -> List[dict]:
    blocks = []
    for offset in range(0, len(data), block_size):
        chunk = data[offset:offset + block_size]
        value = shannon_entropy(chunk)
        blocks.append(
            {
                "offset": offset,
                "size": len(chunk),
                "entropy": round(value, 4),
                "class": entropy_class(value),
            }
        )
    return blocks


def entropy_summary(blocks: List[dict]) -> dict:
    if not blocks:
        return {
            "mean": 0.0,
            "max": 0.0,
            "max_offset": 0,
            "high_pct": 0.0,
            "blocks": [],
        }
    values = [block["entropy"] for block in blocks]
    max_value = max(values)
    max_block = blocks[values.index(max_value)]
    high_count = sum(1 for value in values if value >= ENTROPY_HIGH)
    return {
        "mean": round(sum(values) / len(values), 4),
        "max": max_value,
        "max_offset": max_block["offset"],
        "high_pct": round(100.0 * high_count / len(values), 2),
        "blocks": blocks,
    }


# ---------------------------------------------------------------------------
# Embedded signature carving
# ---------------------------------------------------------------------------

CARVE_MAGICS = [
    (b"\x1f\x8b\x08", "gzip"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"\x04\x22\x4d\x18", "lz4"),
    (b"hsqs", "squashfs (LE)"),
    (b"sqsh", "squashfs (BE)"),
    (b"\x45\x3d\xcd\x28", "cramfs"),
    (b"UBI#", "UBI"),
    (b"\x27\x05\x19\x56", "uImage"),
    (b"\xd0\x0d\xfe\xed", "DTB"),
    (b"ANDROID!", "Android boot image"),
    (b"HDR0", "TRX firmware"),
    (b"PK\x03\x04", "ZIP"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"%PDF-", "PDF"),
    (b"SQLite format 3\x00", "SQLite database"),
]


def carve_signatures(data: bytes, limit_per_type: int = DEFAULT_CARVE_LIMIT) -> List[dict]:
    hits = []
    for magic, name in CARVE_MAGICS:
        start = 0
        count = 0
        while count < limit_per_type:
            offset = data.find(magic, start)
            if offset < 0:
                break
            if offset > 0:
                hits.append({"offset": offset, "type": name})
                count += 1
            start = offset + 1
    hits.sort(key=lambda hit: (hit["offset"], hit["type"]))
    return hits


# ---------------------------------------------------------------------------
# Report assembly
# ---------------------------------------------------------------------------

def build_report(path: str, data: bytes, args: argparse.Namespace, encodings: Sequence[str]) -> dict:
    fmt = detect_format(data)
    arch = detect_arch(data, fmt)

    strings = extract_strings(data, args.min_len, encodings, args.max_strings)
    if args.unique:
        strings = {name: dedupe_strings(hits) for name, hits in strings.items()}

    blocks = entropy_blocks(data, args.block_size)
    entropy = entropy_summary(blocks)

    return {
        "tool": "fwstrings",
        "version": VERSION,
        "file": os.path.abspath(path),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "format": fmt.to_dict(),
        "arch": arch,
        "strings": strings,
        "entropy": entropy,
        "embedded": carve_signatures(data),
    }


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

_COLOR = False
_RESET = "\x1b[0m"


def paint(text: str, code: str) -> str:
    if not _COLOR:
        return text
    return "\x1b[%sm%s%s" % (code, text, _RESET)


def enable_ansi() -> bool:
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)) == 0:
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def entropy_char(value: float) -> str:
    if value >= ENTROPY_HIGH:
        return "@"
    if value >= ENTROPY_DENSE:
        return "#"
    if value >= ENTROPY_MIXED:
        return "+"
    if value >= ENTROPY_LOW:
        return "."
    return " "


def _colored_map_char(value: float) -> str:
    char = entropy_char(value)
    code = {"@": "31", "#": "35", "+": "33", ".": "2", " ": "2"}.get(char)
    return paint(char, code) if code else char


def render_map(blocks: List[dict], width: int) -> List[str]:
    lines = []
    rows = (len(blocks) + width - 1) // width
    for row in range(min(rows, MAX_MAP_ROWS)):
        chunk = blocks[row * width:(row + 1) * width]
        chars = "".join(_colored_map_char(block["entropy"]) for block in chunk)
        lines.append("  %s  %s" % (paint("0x%08x" % chunk[0]["offset"], "2"), chars))
    if rows > MAX_MAP_ROWS:
        lines.append(
            "  %s"
            % paint(
                "... %d more row(s), use --json for all blocks" % (rows - MAX_MAP_ROWS),
                "2",
            )
        )
    return lines


def _flatten_strings(strings: Dict[str, List[dict]]) -> List[Tuple[str, dict]]:
    flat: List[Tuple[str, dict]] = []
    for name in ENCODINGS:
        for hit in strings.get(name, []):
            flat.append((name, hit))
    flat.sort(key=lambda item: item[1]["offset"])
    return flat


def render_report(report: dict, args: argparse.Namespace) -> str:
    lines: List[str] = []
    lines.append(paint("fwstrings %s" % VERSION, "1"))
    lines.append(paint("=" * 58, "2"))
    lines.append("")
    lines.append(paint("File      : ", "1") + report["file"])
    lines.append(paint("Size      : ", "1") + "{:,} bytes".format(report["size"]))
    lines.append(paint("SHA-256   : ", "1") + report["sha256"])
    lines.append(paint("Format    : ", "1") + report["format"]["label"])

    best = report["arch"].get("best")
    if best:
        lines.append(
            paint("CPU guess : ", "1")
            + "%s  (score %d, %s)" % (best["name"], best["score"], best["confidence"])
        )
        for evidence in best.get("evidence", [])[:4]:
            lines.append("            - " + evidence)
    else:
        lines.append(paint("CPU guess : ", "1") + "unknown (no strong signature)")

    candidates = report["arch"].get("candidates") or []
    others = [item for item in candidates if best is None or item["name"] != best["name"]]
    if others:
        lines.append(
            paint("            other candidates: ", "2")
            + ", ".join("%s %d" % (item["name"], item["score"]) for item in others[:4])
        )
    note = report["arch"].get("note")
    if note:
        lines.append(paint("            note: " + note, "2"))

    entropy = report["entropy"]
    lines.append("")
    lines.append(
        paint("Entropy   : ", "1")
        + "mean %.2f / 8.00, max %.2f @ 0x%08x"
        % (entropy["mean"], entropy["max"], entropy["max_offset"])
    )
    lines.append(
        "            high-entropy blocks: %.1f%% (block size %d)"
        % (entropy["high_pct"], args.block_size)
    )
    if entropy["blocks"]:
        lines.append(
            paint(
                "  map (@ high, # dense, + mixed, . low, space sparse):",
                "2",
            )
        )
        lines.extend(render_map(entropy["blocks"], args.map_width))

    embedded = report["embedded"]
    lines.append("")
    if embedded:
        lines.append(paint("Embedded signatures (%d):" % len(embedded), "1"))
        for hit in embedded[:20]:
            lines.append("  0x%08x  %s" % (hit["offset"], hit["type"]))
        if len(embedded) > 20:
            lines.append(paint("  ... %d more" % (len(embedded) - 20), "2"))
    else:
        lines.append(paint("Embedded signatures: none", "1"))

    strings = report["strings"]
    total = sum(len(hits) for hits in strings.values())
    lines.append("")
    lines.append(
        paint("Strings   : ", "1")
        + "%d found (min length %d, unique=%s)"
        % (total, args.min_len, "yes" if args.unique else "no")
    )
    flat = _flatten_strings(strings)
    shown = flat[:args.strings_limit]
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
            )
        )
    if not flat:
        lines.append(paint("  no strings matched the filters", "2"))
    lines.append("")
    return "\n".join(lines)


def render_txt(report: dict) -> str:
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
        type=int,
        default=DEFAULT_MIN_LEN,
        metavar="N",
        help="minimum string length (default: 4)",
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
        "--max-strings",
        type=int,
        default=DEFAULT_MAX_STRINGS,
        metavar="N",
        help="max strings per encoding (default: 5000)",
    )
    parser.add_argument(
        "--strings-limit",
        type=int,
        default=DEFAULT_STRINGS_LIMIT,
        metavar="N",
        help="strings shown in the console report (default: 40)",
    )
    parser.add_argument(
        "--block-size",
        type=int,
        default=DEFAULT_BLOCK_SIZE,
        metavar="N",
        help="entropy block size in bytes (default: 4096)",
    )
    parser.add_argument(
        "--map-width",
        type=int,
        default=DEFAULT_MAP_WIDTH,
        metavar="N",
        help="entropy map characters per row (default: 72)",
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


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)

    if args.min_len < 1:
        return _fail("--min-len must be at least 1")
    if args.max_strings < 1:
        return _fail("--max-strings must be at least 1")
    if args.strings_limit < 0:
        return _fail("--strings-limit must be zero or greater")
    if args.block_size < 16:
        return _fail("--block-size must be at least 16")
    if args.map_width < 1:
        return _fail("--map-width must be at least 1")
    if args.json == "-" and args.txt == "-":
        return _fail("--json - and --txt - cannot share stdout")

    try:
        encodings = parse_encodings(args.encodings)
    except ValueError as exc:
        return _fail(str(exc))

    try:
        with open(args.file, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        return _fail(str(exc))

    global _COLOR
    _COLOR = (
        not args.no_color
        and sys.stdout.isatty()
        and "NO_COLOR" not in os.environ
        and enable_ansi()
    )

    report = build_report(args.file, data, args, encodings)

    json_stdout = args.json == "-"
    txt_stdout = args.txt == "-"

    if args.txt:
        content = render_txt(report)
        if txt_stdout:
            sys.stdout.write(content)
        else:
            try:
                with open(args.txt, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(content)
            except OSError as exc:
                return _fail(str(exc))

    if args.json:
        content = json.dumps(report, indent=2, ensure_ascii=json_stdout) + "\n"
        if json_stdout:
            sys.stdout.write(content)
        else:
            try:
                with open(args.json, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(content)
            except OSError as exc:
                return _fail(str(exc))

    if not args.quiet and not json_stdout and not txt_stdout:
        sys.stdout.write(render_report(report, args) + "\n")
    return 0


def cli() -> None:
    sys.exit(main())


if __name__ == "__main__":
    cli()

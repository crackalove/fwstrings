import bz2
import gzip
import hashlib
import io
import json
import lzma
import math
import os
import random
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import tracemalloc
import unittest
import zipfile
import zlib
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

try:
    import sqlite3
except ImportError:  # pragma: no cover - minimal Python builds without sqlite3
    sqlite3 = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import fwstrings  # noqa: E402

SCRIPT = ROOT / "fwstrings.py"


def make_elf(
    machine=0x28,
    *,
    bits=32,
    endian="little",
    ei_version=1,
    e_version=1,
    ehsize=None,
):
    header_size = 64 if bits == 64 else 52
    header = bytearray(header_size)
    header[0:4] = b"\x7fELF"
    header[4] = 2 if bits == 64 else 1
    header[5] = 2 if endian == "big" else 1
    header[6] = ei_version
    fmt = ">" if endian == "big" else "<"
    struct.pack_into(fmt + "H", header, 16, 2)  # e_type
    struct.pack_into(fmt + "H", header, 18, machine)
    struct.pack_into(fmt + "I", header, 20, e_version)
    ehsize_offset = 52 if bits == 64 else 40
    struct.pack_into(fmt + "H", header, ehsize_offset, header_size if ehsize is None else ehsize)
    return bytes(header)


def make_pe(machine=0x8664, *, magic=None, opt_size=0xF0, size=0x200):
    if magic is None:
        magic = 0x20B if machine in (0x8664, 0x0200, 0xAA64, 0x5064) else 0x10B
    data = bytearray(max(size, 0x9A))
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, machine)
    struct.pack_into("<H", data, 0x94, opt_size)
    struct.pack_into("<H", data, 0x98, magic)
    return bytes(data[:size])


def make_uimage(
    payload=b"payload data",
    *,
    arch=2,
    comp=0,
    bad_hcrc=False,
    bad_dcrc=False,
    payload_cut=0,
):
    header = bytearray(64)
    struct.pack_into(">I", header, 0, 0x27051956)
    struct.pack_into(">I", header, 12, len(payload))
    struct.pack_into(">I", header, 16, 0x80008000)
    struct.pack_into(">I", header, 20, 0x80008000)
    dcrc = zlib.crc32(payload) & 0xFFFFFFFF
    if bad_dcrc:
        dcrc ^= 1
    struct.pack_into(">I", header, 24, dcrc)
    header[28] = 5  # Linux
    header[29] = arch
    header[30] = 2  # RAM disk
    header[31] = comp
    header[32:44] = b"fw 1.0\x00\x00\x00\x00\x00\x00"
    hcrc = zlib.crc32(header) & 0xFFFFFFFF
    if bad_hcrc:
        hcrc ^= 1
    struct.pack_into(">I", header, 4, hcrc)
    body = payload[:len(payload) - payload_cut] if payload_cut else payload
    return bytes(header) + body


def make_fat(cpus, *, endian=">"):
    magic = struct.pack(endian + "I", 0xCAFEBABE)
    header = bytearray(magic + struct.pack(endian + "I", len(cpus)))
    body = bytearray()
    offset = 8 + 20 * len(cpus)
    for cpu in cpus:
        header += struct.pack(endian + "IIIII", cpu, 0, offset, 16, 2)
        body += b"\x00" * 16
        offset += 16
    return bytes(header) + bytes(body)


def make_fat64(cpus, *, endian=">"):
    magic = struct.pack(endian + "I", 0xCAFEBABF)
    header = bytearray(magic + struct.pack(endian + "I", len(cpus)))
    body = bytearray()
    offset = 8 + 32 * len(cpus)
    for cpu in cpus:
        header += struct.pack(endian + "IIQQII", cpu, 0, offset, 16, 2, 0)
        body += b"\x00" * 16
        offset += 16
    return bytes(header) + bytes(body)


def make_cortex_m(sp=0x20005000, reset=0x080001C1, handlers=()):
    words = [sp, reset] + list(handlers)
    words += [0] * (16 - len(words))
    return struct.pack("<16I", *words[:16]) + b"\x00" * 64


def make_squashfs(endian="<", *, major=4, block_size=4096, block_log=12):
    header = bytearray(96)
    header[0:4] = b"hsqs" if endian == "<" else b"sqsh"
    struct.pack_into(endian + "I", header, 12, block_size)
    struct.pack_into(endian + "H", header, 22, block_log)
    struct.pack_into(endian + "H", header, 28, major)
    return bytes(header)


def make_cramfs():
    header = bytearray(32)
    header[0:4] = b"\x45\x3d\xcd\x28"
    header[16:32] = b"Compressed ROMFS"
    return bytes(header)


def make_ubi(version=1):
    return b"UBI#" + bytes([version]) + b"\x00" * 59


def make_android(page_size=2048):
    header = bytearray(64)
    header[0:8] = b"ANDROID!"
    struct.pack_into("<I", header, 36, page_size)
    return bytes(header)


def make_trx(version=1, *, length=32):
    header = bytearray(max(length, 16))
    header[0:4] = b"HDR0"
    struct.pack_into("<I", header, 12, version << 16)
    return bytes(header)


def make_png():
    header = bytearray(33)
    header[0:8] = b"\x89PNG\r\n\x1a\n"
    struct.pack_into(">I", header, 8, 13)
    header[12:16] = b"IHDR"
    return bytes(header)


def make_sqlite(page_size=4096):
    header = bytearray(100)
    header[0:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", header, 16, page_size)
    return bytes(header)


def make_zstd_frame():
    return b"\x28\xb5\x2f\xfd\x20\x04\x21\x00\x00"


def make_lz4_frame(*, content_size=False, dict_id=False):
    flg = 0x60 | (0x08 if content_size else 0) | (0x01 if dict_id else 0)
    optional = (b"\x00" * 8 if content_size else b"") + (
        b"\x00" * 4 if dict_id else b""
    )
    return b"\x04\x22\x4d\x18" + bytes([flg, 0x40]) + optional + b"\x00"


def make_7z():
    header = bytearray(32)
    header[0:6] = b"7z\xbc\xaf\x27\x1c"
    header[6] = 0
    header[7] = 4
    return bytes(header)


def make_rar4():
    return b"Rar!\x1a\x07\x00" + b"\x00" * 13


def make_rar5():
    return b"Rar!\x1a\x07\x01\x00" + b"\x00" * 8


def make_pdf(version=b"1.4"):
    return b"%PDF-" + version + b"\n"


def make_jpeg():
    app0_payload = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    app0 = b"\xff\xe0" + struct.pack(">H", len(app0_payload) + 2) + app0_payload
    return b"\xff\xd8" + app0 + b"\xff\xd9"


def make_gzip_with_fname(payload, filename=b"firmware.bin"):
    compressed = gzip.compress(payload, mtime=0)
    header = bytearray(compressed[:10])
    header[3] |= 0x08  # FNAME
    return bytes(header) + filename + b"\x00" + compressed[10:]


def make_args(**overrides):
    values = {
        "min_len": 4,
        "max_strings": 100,
        "unique": False,
        "block_size": 64,
        "map_width": 72,
        "map_rows": 40,
        "strings_limit": 40,
        "utf16_any_offset": False,
        "encodings": "ascii,utf16le",
        "json": None,
        "txt": None,
        "no_color": True,
        "quiet": False,
        "file": "sample.bin",
    }
    values.update(overrides)
    return Namespace(**values)


def run_cli(*args, env=None):
    merged = dict(os.environ)
    if env:
        merged.update(env)
    return subprocess.run(
        [sys.executable, str(SCRIPT)] + [str(arg) for arg in args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=merged,
        cwd=str(ROOT),
    )


class FormatTests(unittest.TestCase):
    def test_elf_arm(self):
        fmt = fwstrings.detect_format(make_elf(0x28))
        self.assertEqual(fmt.kind, "elf")
        self.assertEqual(fmt.arch, "ARM")
        self.assertEqual(fmt.bits, 32)
        self.assertEqual(fmt.endian, "little")
        self.assertEqual(fmt.status, "ok")

    def test_pe_x64(self):
        fmt = fwstrings.detect_format(make_pe(0x8664))
        self.assertEqual(fmt.kind, "pe")
        self.assertEqual(fmt.arch, "x86-64")
        self.assertEqual(fmt.bits, 64)
        self.assertEqual(fmt.status, "ok")

    def test_raw(self):
        fmt = fwstrings.detect_format(b"\x00" * 128)
        self.assertEqual(fmt.kind, "raw")

    def test_format_header_wins_for_arch(self):
        fmt = fwstrings.detect_format(make_elf(0xB7))
        arch = fwstrings.detect_arch(make_elf(0xB7), fmt)
        self.assertEqual(arch["best"]["name"], "AArch64")
        self.assertIn("format header", arch["best"]["confidence"])

    def test_embedded_elf_machines(self):
        for machine, arch in ((0x53, "AVR"), (0x5E, "Xtensa"), (0x69, "MSP430")):
            with self.subTest(machine=hex(machine)):
                data = make_elf(machine)
                fmt = fwstrings.detect_format(data)
                self.assertEqual(fmt.kind, "elf")
                self.assertEqual(fmt.status, "ok")
                self.assertEqual(fmt.arch, arch)
                self.assertEqual(
                    fwstrings.detect_arch(data, fmt)["best"]["confidence"],
                    "high (format header)",
                )

    def test_big_endian_elf32_and_elf64(self):
        fmt32 = fwstrings.detect_format(make_elf(0x08, bits=32, endian="big"))
        self.assertEqual(fmt32.status, "ok")
        self.assertEqual(fmt32.arch, "MIPS")
        self.assertEqual(fmt32.endian, "big")
        fmt64 = fwstrings.detect_format(make_elf(0x3E, bits=64, endian="big"))
        self.assertEqual(fmt64.status, "ok")
        self.assertEqual(fmt64.arch, "x86-64")
        self.assertEqual(fmt64.bits, 64)


class HeaderValidationTests(unittest.TestCase):
    def test_elf_inconsistent_fields_are_suspect(self):
        cases = {
            "EI_VERSION": make_elf(ei_version=0),
            "e_version": make_elf(e_version=2),
            "e_ehsize": make_elf(ehsize=0x30),
        }
        for needle, data in cases.items():
            with self.subTest(field=needle):
                fmt = fwstrings.detect_format(data)
                self.assertEqual(fmt.kind, "elf")
                self.assertEqual(fmt.status, "suspect")
                self.assertIn(needle, fmt.detail)
                self.assertEqual(fmt.arch, "ARM")
                arch = fwstrings.detect_arch(data, fmt)
                self.assertEqual(arch["best"]["name"], "ARM")
                self.assertEqual(arch["best"]["confidence"], "low (header inconsistent)")
                self.assertIn("suspect", arch["note"])

    def test_elf_truncated_header_is_reported(self):
        data = make_elf(0x28)[:30]
        fmt = fwstrings.detect_format(data)
        self.assertEqual(fmt.status, "truncated")
        self.assertEqual(fmt.arch, "ARM")
        arch = fwstrings.detect_arch(data, fmt)
        self.assertEqual(arch["best"]["confidence"], "low (header inconsistent)")
        self.assertIn("truncated", arch["note"])

    def test_elf_truncated_identification_has_no_arch(self):
        data = b"\x7fELF" + b"\x00" * 6
        fmt = fwstrings.detect_format(data)
        self.assertEqual(fmt.status, "truncated")
        self.assertIsNone(fmt.arch)
        arch = fwstrings.detect_arch(data, fmt)
        self.assertIsNone(arch["best"])
        self.assertIn("not attempted", arch["note"])

    def test_elf_invalid_class_and_data(self):
        data = b"\x7fELF\x09\x01\x01" + b"\x00" * 48
        fmt = fwstrings.detect_format(data)
        self.assertEqual(fmt.kind, "elf")
        self.assertEqual(fmt.status, "suspect")
        self.assertIsNone(fmt.arch)
        arch = fwstrings.detect_arch(data, fmt)
        self.assertIsNone(arch["best"])
        self.assertIn("suspect", arch["note"])

    def test_pe_optional_header_validation(self):
        fmt32 = fwstrings.detect_format(make_pe(0x14C))
        self.assertEqual(fmt32.status, "ok")
        self.assertEqual(fmt32.bits, 32)
        self.assertEqual(fmt32.arch, "x86")

        mismatch = make_pe(0x8664, magic=0x10B)
        fmt = fwstrings.detect_format(mismatch)
        self.assertEqual(fmt.status, "suspect")
        self.assertEqual(fmt.bits, 32)
        self.assertIn("inconsistent", fmt.detail)
        arch = fwstrings.detect_arch(mismatch, fmt)
        self.assertEqual(arch["best"]["confidence"], "low (header inconsistent)")

        missing = make_pe(0x8664, opt_size=0)
        fmt = fwstrings.detect_format(missing)
        self.assertEqual(fmt.status, "suspect")
        self.assertIsNone(fmt.bits)
        self.assertIn("missing optional header", fmt.detail)

        unknown = make_pe(0x8664, magic=0x999)
        fmt = fwstrings.detect_format(unknown)
        self.assertEqual(fmt.status, "suspect")
        self.assertIsNone(fmt.bits)
        self.assertIn("unknown optional header magic", fmt.detail)

    def test_pe_truncated_optional_header(self):
        data = make_pe(0x8664)[:0x99]
        fmt = fwstrings.detect_format(data)
        self.assertEqual(fmt.kind, "pe")
        self.assertEqual(fmt.status, "truncated")
        self.assertEqual(fmt.arch, "x86-64")
        self.assertIsNone(fmt.bits)
        arch = fwstrings.detect_arch(data, fmt)
        self.assertEqual(arch["best"]["confidence"], "low (header inconsistent)")
        self.assertIn("truncated", arch["note"])

    def test_pe_declared_optional_header_size_must_fit(self):
        full = make_pe(0x8664)
        self.assertGreater(len(full), 0x98 + 0xF0)
        data = full[:0x9A]  # COFF header plus only the 2 magic bytes
        self.assertEqual(len(data), 0x9A)
        fmt = fwstrings.detect_format(data)
        self.assertEqual(fmt.kind, "pe")
        self.assertEqual(fmt.status, "truncated")
        self.assertEqual(fmt.arch, "x86-64")
        self.assertIsNone(fmt.bits)
        self.assertIn("optional header truncated", fmt.detail)
        arch = fwstrings.detect_arch(data, fmt)
        self.assertEqual(arch["best"]["confidence"], "low (header inconsistent)")
        self.assertIn("truncated", arch["note"])

        one_byte_short = full[:0x98 + 0xF0 - 1]
        fmt = fwstrings.detect_format(one_byte_short)
        self.assertEqual(fmt.status, "truncated")
        self.assertIsNone(fmt.bits)

        exact_fit = full[:0x98 + 0xF0]
        fmt = fwstrings.detect_format(exact_fit)
        self.assertEqual(fmt.status, "ok")
        self.assertEqual(fmt.bits, 64)

    def test_uimage_arch_and_crc(self):
        for arch_id, name in ((2, "ARM"), (5, "MIPS"), (22, "ARM64"), (24, "x86-64")):
            with self.subTest(arch=name):
                data = make_uimage(arch=arch_id)
                fmt = fwstrings.detect_format(data)
                self.assertEqual(fmt.kind, "uimage")
                self.assertEqual(fmt.status, "ok")
                self.assertEqual(fmt.arch, name)
                self.assertEqual(fmt.endian, "big")
                arch = fwstrings.detect_arch(data, fmt)
                self.assertEqual(arch["best"]["name"], name)
                self.assertEqual(arch["best"]["confidence"], "high (format header)")

    def test_uimage_bad_checksums_and_payload_truncation(self):
        bad_hcrc = make_uimage(bad_hcrc=True)
        fmt = fwstrings.detect_format(bad_hcrc)
        self.assertEqual(fmt.status, "suspect")
        self.assertIn("header CRC mismatch", fmt.detail)
        self.assertEqual(
            fwstrings.detect_arch(bad_hcrc, fmt)["best"]["confidence"],
            "low (header inconsistent)",
        )

        bad_dcrc = make_uimage(bad_dcrc=True)
        fmt = fwstrings.detect_format(bad_dcrc)
        self.assertEqual(fmt.status, "suspect")
        self.assertIn("data CRC mismatch", fmt.detail)

        truncated = make_uimage(payload=b"0123456789", payload_cut=3)
        fmt = fwstrings.detect_format(truncated)
        self.assertEqual(fmt.status, "truncated")
        self.assertIn("exceeds available", fmt.detail)
        self.assertEqual(fmt.arch, "ARM")
        arch = fwstrings.detect_arch(truncated, fmt)
        self.assertEqual(arch["best"]["confidence"], "low (header inconsistent)")

        header_only = make_uimage()[:30]
        fmt = fwstrings.detect_format(header_only)
        self.assertEqual(fmt.status, "truncated")
        self.assertIsNone(fmt.arch)
        arch = fwstrings.detect_arch(header_only, fmt)
        self.assertIsNone(arch["best"])
        self.assertIn("not attempted", arch["note"])

        empty_good = make_uimage(payload=b"")
        fmt = fwstrings.detect_format(empty_good)
        self.assertEqual(fmt.kind, "uimage")
        self.assertEqual(fmt.status, "ok")
        empty_bad = make_uimage(payload=b"", bad_dcrc=True)
        fmt = fwstrings.detect_format(empty_bad)
        self.assertEqual(fmt.kind, "uimage")
        self.assertEqual(fmt.status, "suspect")
        self.assertIn("data CRC mismatch", fmt.detail)

    def test_dtb_totalsize_validation(self):
        good = b"\xd0\x0d\xfe\xed" + struct.pack(">I", 72) + b"\x00" * 64
        fmt = fwstrings.detect_format(good)
        self.assertEqual(fmt.kind, "dtb")
        self.assertEqual(fmt.status, "ok")
        self.assertEqual(fmt.endian, "big")
        self.assertIn("totalsize=72", fmt.detail)

        small = b"\xd0\x0d\xfe\xed" + struct.pack(">I", 20) + b"\x00" * 64
        fmt = fwstrings.detect_format(small)
        self.assertEqual(fmt.status, "suspect")
        self.assertIn("smaller than header", fmt.detail)

        truncated = b"\xd0\x0d\xfe\xed" + struct.pack(">I", 100) + b"\x00" * 10
        fmt = fwstrings.detect_format(truncated)
        self.assertEqual(fmt.status, "truncated")
        self.assertIn("exceeds available", fmt.detail)

    def test_header_status_in_report_and_console(self):
        data = make_elf(ehsize=0x30)
        args = make_args()
        report = fwstrings.build_report("bad.elf", data, args, ["ascii"])
        self.assertEqual(report["format"]["status"], "suspect")
        rendered = fwstrings.render_report(report, args, color=False)
        self.assertIn("[suspect]", rendered)
        self.assertIn("low (header inconsistent)", rendered)


class MachOTests(unittest.TestCase):
    def test_thin_macho_little_and_big_endian(self):
        arm64 = b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x0100000C) + b"\x00" * 24
        fmt = fwstrings.detect_format(arm64)
        self.assertEqual(fmt.kind, "macho")
        self.assertEqual(fmt.status, "ok")
        self.assertEqual(fmt.arch, "ARM64")
        self.assertEqual(fmt.bits, 64)
        self.assertEqual(fmt.endian, "little")

        ppc = b"\xfe\xed\xfa\xce" + struct.pack(">I", 18) + b"\x00" * 20
        fmt = fwstrings.detect_format(ppc)
        self.assertEqual(fmt.kind, "macho")
        self.assertEqual(fmt.status, "ok")
        self.assertEqual(fmt.arch, "PowerPC")
        self.assertEqual(fmt.bits, 32)
        self.assertEqual(fmt.endian, "big")

    def test_thin_macho_truncated_header(self):
        data = b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x0100000C)
        fmt = fwstrings.detect_format(data)
        self.assertEqual(fmt.kind, "macho")
        self.assertEqual(fmt.status, "truncated")
        arch = fwstrings.detect_arch(data, fmt)
        self.assertEqual(arch["best"]["confidence"], "low (header inconsistent)")

    def test_fat_macho_big_endian_lists_arches(self):
        data = make_fat([0x0100000C, 0x01000007])
        fmt = fwstrings.detect_format(data)
        self.assertEqual(fmt.kind, "macho-fat")
        self.assertEqual(fmt.status, "ok")
        self.assertEqual(fmt.endian, "big")
        self.assertIsNone(fmt.bits)
        self.assertEqual(fmt.arch, "ARM64, x86-64")
        self.assertIn("ARM64", fmt.label)
        self.assertIn("nfat_arch=2", fmt.detail)
        arch = fwstrings.detect_arch(data, fmt)
        self.assertEqual(arch["best"]["name"], "ARM64, x86-64")
        self.assertEqual(arch["best"]["confidence"], "high (format header)")

    def test_fat_macho_little_endian_cigam(self):
        data = make_fat([12, 0x01000007], endian="<")
        fmt = fwstrings.detect_format(data)
        self.assertEqual(fmt.kind, "macho-fat")
        self.assertEqual(fmt.status, "ok")
        self.assertEqual(fmt.endian, "little")
        self.assertEqual(fmt.arch, "ARM, x86-64")

    def test_java_class_cafebabe_is_not_fat_macho(self):
        for suffix in (
            struct.pack(">HH", 0, 52),  # Java 8: minor=0, major=52
            struct.pack(">I", 0),  # nfat_arch=0
            struct.pack(">I", 1000),  # absurd nfat_arch
        ):
            with self.subTest(suffix=suffix):
                data = b"\xca\xfe\xba\xbe" + suffix + b"\x00" * 64
                fmt = fwstrings.detect_format(data)
                self.assertEqual(fmt.kind, "raw")

    def test_fat64_macho_lists_arches(self):
        for endian, label in ((">", "big"), ("<", "little")):
            with self.subTest(endian=label):
                data = make_fat64([0x0100000C, 0x01000007], endian=endian)
                fmt = fwstrings.detect_format(data)
                self.assertEqual(fmt.kind, "macho-fat")
                self.assertEqual(fmt.status, "ok")
                self.assertEqual(fmt.endian, "big" if endian == ">" else "little")
                self.assertEqual(fmt.arch, "ARM64, x86-64")
                self.assertIn("fat64", fmt.label)
                self.assertIn("nfat_arch=2", fmt.detail)

        truncated = make_fat64([0x0100000C])[:20]
        fmt = fwstrings.detect_format(truncated)
        self.assertEqual(fmt.kind, "macho-fat")
        self.assertEqual(fmt.status, "truncated")

    def test_fat_macho_truncated_table(self):
        data = struct.pack(">II", 0xCAFEBABE, 2) + b"\x00" * 4
        fmt = fwstrings.detect_format(data)
        self.assertEqual(fmt.kind, "macho-fat")
        self.assertEqual(fmt.status, "truncated")
        self.assertIsNone(fmt.arch)
        arch = fwstrings.detect_arch(data, fmt)
        self.assertIsNone(arch["best"])
        self.assertIn("not attempted", arch["note"])

    def test_fat_macho_slice_out_of_bounds(self):
        header = struct.pack(">II", 0xCAFEBABE, 1)
        entry = struct.pack(">IIIII", 0x0100000C, 0, 28, 4096, 2)
        data = header + entry + b"\x00" * 16
        fmt = fwstrings.detect_format(data)
        self.assertEqual(fmt.kind, "macho-fat")
        self.assertEqual(fmt.status, "truncated")
        self.assertEqual(fmt.arch, "ARM64")
        self.assertIn("out of bounds", fmt.detail)
        arch = fwstrings.detect_arch(data, fmt)
        self.assertEqual(arch["best"]["confidence"], "low (header inconsistent)")

    def test_fat_macho_truncated_header(self):
        fmt = fwstrings.detect_format(b"\xca\xfe\xba\xbe")
        self.assertEqual(fmt.kind, "macho-fat")
        self.assertEqual(fmt.status, "truncated")


class ArchHeuristicTests(unittest.TestCase):
    def test_cortex_m_vector_table(self):
        data = struct.pack("<II", 0x20005000, 0x080001C1) + b"\x00" * 64
        fmt = fwstrings.detect_format(data)
        arch = fwstrings.detect_arch(data, fmt)
        self.assertIsNotNone(arch["best"])
        self.assertEqual(arch["best"]["name"], "ARM Cortex-M")
        self.assertGreaterEqual(arch["best"]["score"], 6)

    def test_cortex_m_handler_table_near_reset(self):
        handlers = [
            0x08000201, 0, 0x08000241, 0, 0x08000281, 0,
            0x20000002, 0x20000004, 0x20000006, 0, 0, 0, 0, 0,
        ]
        data = make_cortex_m(sp=0x24008000, reset=0x080001C1, handlers=handlers)
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertEqual(arch["best"]["name"], "ARM Cortex-M")
        self.assertGreaterEqual(arch["best"]["score"], 6)
        evidence = " ".join(arch["best"]["evidence"])
        self.assertIn("11/14", evidence)

    def test_cortex_m_structural_checks_reject_bad_vectors(self):
        far_handlers = [0x20000002] * 14
        cases = {
            "sp out of range": make_cortex_m(sp=0x08005000),
            "sp past ram end": make_cortex_m(sp=0x40000000),
            "sp misaligned": make_cortex_m(sp=0x20005004),
            "reset even": make_cortex_m(reset=0x080001C0),
            "no handler evidence": make_cortex_m(handlers=far_handlers),
        }
        for label, data in cases.items():
            with self.subTest(case=label):
                arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
                names = [item["name"] for item in arch["candidates"]]
                self.assertNotIn("ARM Cortex-M", names)

    def test_arm_ldr_pc_vector(self):
        data = struct.pack("<8I", *([0xE59FF018] * 8)) + b"\x00" * 64
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNotNone(arch["best"])
        self.assertEqual(arch["best"]["name"], "ARM")
        self.assertGreaterEqual(arch["best"]["score"], 4)

    def test_arm_non_al_condition_and_sparse_branches_are_ignored(self):
        non_al = struct.pack("<8I", *([0x1A0000FF] * 8)) + b"\x00" * 64
        arch = fwstrings.detect_arch(non_al, fwstrings.detect_format(non_al))
        self.assertNotIn("ARM", [item["name"] for item in arch["candidates"]])

        sparse = struct.pack("<I", 0xEA000000) + b"\x00" * 64
        arch = fwstrings.detect_arch(sparse, fwstrings.detect_format(sparse))
        self.assertNotIn("ARM", [item["name"] for item in arch["candidates"]])

    def test_aarch64_prologue(self):
        data = bytes.fromhex("fd7bbfa9d503201fc0035fd6")
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNotNone(arch["best"])
        self.assertEqual(arch["best"]["name"], "AArch64")

    def test_leading_padding_is_skipped(self):
        prologue = bytes.fromhex("fd7bbfa9d503201fc0035fd6")
        for pad in (b"\x00", b"\xff"):
            with self.subTest(pad=pad):
                data = pad * 64 + prologue
                arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
                self.assertEqual(arch["best"]["name"], "AArch64")

    def test_x86_prologue(self):
        data = b"\x55\x48\x89\xe5\x48\x83\xec\x20\xcc\xcc\xcc"
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNotNone(arch["best"])
        self.assertEqual(arch["best"]["name"], "x86-64")

    def test_x86_32bit_prologue_uses_x86_name(self):
        data = b"\x55\x8b\xec\x83\xec\x20"
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        names = [item["name"] for item in arch["candidates"]]
        self.assertIn("x86", names)
        self.assertNotIn("x86-64", names)

    def test_x86_width_neutral_rules_use_family_name(self):
        data = b"\x0f\x1f\x84\x00" + b"\x00" * 32
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        names = [item["name"] for item in arch["candidates"]]
        self.assertIn("x86 / x86-64", names)
        self.assertNotIn("x86-64", names)

    def test_weak_only_x86_padding_is_capped(self):
        data = b"\xcc" * 128
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNone(arch["best"])
        candidates = [
            item for item in arch["candidates"] if item["name"] == "x86 / x86-64"
        ]
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["score"], 2)
        self.assertEqual(candidates[0]["confidence"], "low")

    def test_single_rule_hit_below_threshold_is_not_best(self):
        data = struct.pack("<I", 0xA9BF7BFD)
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNone(arch["best"])

    def test_mips_prologue(self):
        data = struct.pack(">II", 0x27BDFFE0, 0xAFBF001C)
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNotNone(arch["best"])
        self.assertIn("MIPS", arch["best"]["name"])

    def test_mips_single_addiu_sp_is_not_best(self):
        data = struct.pack(">I", 0x27BDFFE0)
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNone(arch["best"])
        self.assertEqual(arch["candidates"][0]["name"], "MIPS (big-endian)")
        self.assertEqual(arch["candidates"][0]["score"], 2)

    def test_single_nonstructural_x86_rule_is_capped_and_not_best(self):
        data = b"\x55\x8b\xec" + b"\x00" * 200
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNone(arch["best"])
        candidate = next(
            item for item in arch["candidates"] if item["name"] == "x86"
        )
        self.assertEqual(candidate["score"], 2)

    def test_structural_vector_table_survives_multi_window(self):
        data = make_cortex_m() + b"\x90" * 8192
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNotNone(arch["best"])
        self.assertEqual(arch["best"]["name"], "ARM Cortex-M")

    def test_structural_cortex_m_beats_thumb_noise_across_windows(self):
        vector = make_cortex_m()
        chunk = (
            b"\x00\xb5" * 20 + b"\x00\xbd" * 20 + b"\x00\xbf" * 20
        ).ljust(4096, b"\x90")
        data = vector + chunk * 4
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNotNone(arch["best"])
        self.assertEqual(arch["best"]["name"], "ARM Cortex-M")
        arm = next(
            item for item in arch["candidates"] if item["name"] == "ARM"
        )
        self.assertLessEqual(arm["score"], 4)
        self.assertEqual(arm["confidence"], "low")

    def test_multiple_windows_find_code_beyond_first_window(self):
        prologue = b"\x55\x48\x89\xe5\x48\x83\xec\x20"
        data = bytearray(b"\x90" * (16 * 4096))
        for offset in (4 * 4096, 12 * 4096):
            data[offset:offset + 16 * len(prologue)] = prologue * 16
        arch = fwstrings.detect_arch(bytes(data), fwstrings.detect_format(bytes(data)))
        self.assertIsNotNone(arch["best"])
        self.assertEqual(arch["best"]["name"], "x86-64")

    def test_riscv_prologue(self):
        data = struct.pack("<III", 0xFF010113, 0x00112623, 0x00008067)
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNotNone(arch["best"])
        self.assertIn("RISC-V", arch["best"]["name"])
        self.assertIn("sw ra,imm(sp)", " ".join(arch["best"]["evidence"]))

    def test_riscv_stack_frame_without_ret_or_nop_is_best(self):
        data = struct.pack("<II", 0xFF010113, 0x00112623)
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNotNone(arch["best"])
        self.assertIn("RISC-V", arch["best"]["name"])
        self.assertGreaterEqual(arch["best"]["score"], 4)

    def test_random_4k_blocks_no_false_best(self):
        rng = random.Random(1)
        hits = 0
        for _ in range(2000):
            block = rng.randbytes(4096)
            arch = fwstrings.detect_arch(block, fwstrings.detect_format(block))
            if arch["best"] is not None:
                hits += 1
        self.assertLessEqual(hits, 3)


class StringTests(unittest.TestCase):
    def test_ascii_offsets_and_min_len(self):
        data = b"\x00hello\x00world!!\x00ab"
        hits = fwstrings.extract_strings(data, 4, ["ascii"], 100)["ascii"]
        self.assertEqual([hit["offset"] for hit in hits], [1, 7])
        self.assertEqual([hit["text"] for hit in hits], ["hello", "world!!"])

    def test_utf16le(self):
        data = b"\xff\xfe" + "hi".encode("utf-16le") + b"\x00\x00"
        hits = fwstrings.extract_strings(data, 2, ["utf16le"], 100)["utf16le"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["offset"], 2)
        self.assertEqual(hits[0]["text"], "hi")

    def test_utf16le_after_ascii_null_terminator(self):
        prefix = b"failed\x00"
        data = prefix + "proshivka".encode("utf-16le") + b"\x00\x00"
        hits = fwstrings.extract_strings(data, 4, ["utf16le"], 100)["utf16le"]
        self.assertEqual(
            [(hit["offset"], hit["text"]) for hit in hits],
            [(len(prefix), "proshivka")],
        )

    def test_utf16le_odd_aligned_skipped_by_default(self):
        data = b"A" + "hello".encode("utf-16le") + b"\x00\x00"
        hits = fwstrings.extract_strings(data, 4, ["utf16le"], 100)["utf16le"]
        self.assertEqual(hits, [])

    def test_utf16le_odd_aligned_with_any_offset(self):
        data = b"A" + "hello".encode("utf-16le") + b"\x00\x00"
        hits = fwstrings.extract_strings(
            data, 4, ["utf16le"], 100, any_offset=True
        )["utf16le"]
        self.assertEqual(
            [(hit["offset"], hit["text"]) for hit in hits],
            [(1, "hello")],
        )

    def test_utf16le_realign_after_ascii_prefix(self):
        data = b"ABCD\x00" + "hello".encode("utf-16le") + b"\x00\x00"
        hits = fwstrings.extract_strings(data, 4, ["utf16le"], 100)["utf16le"]
        self.assertEqual(
            [(hit["offset"], hit["text"]) for hit in hits],
            [(5, "hello")],
        )

    def test_utf16le_aligned_after_printable_ascii_not_trimmed(self):
        data = b"ABCD" + "hello".encode("utf-16le")
        for any_offset in (False, True):
            with self.subTest(any_offset=any_offset):
                hits = fwstrings.extract_strings(
                    data, 4, ["utf16le"], 100, any_offset=any_offset
                )["utf16le"]
                self.assertEqual(
                    [(hit["offset"], hit["text"]) for hit in hits],
                    [(4, "hello")],
                )

    def test_utf16le_any_offset_does_not_trim_ascii_prefix(self):
        data = b"AAAAA" + "hello".encode("utf-16le")
        for min_len in (4, 5):
            with self.subTest(min_len=min_len):
                hits = fwstrings.extract_strings(
                    data, min_len, ["utf16le"], 100, any_offset=True
                )["utf16le"]
                self.assertEqual(
                    [(hit["offset"], hit["text"]) for hit in hits],
                    [(5, "hello")],
                )

    def test_utf16le_realign_works_with_min_len_longer_than_prefix(self):
        data = b"failed\x00" + "proshivka".encode("utf-16le")
        hits = fwstrings.extract_strings(data, 8, ["utf16le"], 100)["utf16le"]
        self.assertEqual(
            [(hit["offset"], hit["text"]) for hit in hits],
            [(7, "proshivka")],
        )
        short_prefix = b"ABCD\x00" + "hello".encode("utf-16le")
        hits = fwstrings.extract_strings(short_prefix, 5, ["utf16le"], 100)[
            "utf16le"
        ]
        self.assertEqual(
            [(hit["offset"], hit["text"]) for hit in hits],
            [(5, "hello")],
        )

    def test_utf16le_long_run_is_stitched(self):
        for text in ("A" * 1026, "B" * 5000):
            with self.subTest(length=len(text)):
                hits = fwstrings.extract_strings(
                    text.encode("utf-16le"), 4, ["utf16le"], 100
                )["utf16le"]
                self.assertEqual(
                    [(hit["offset"], hit["text"]) for hit in hits],
                    [(0, text)],
                )
        be_hits = fwstrings.extract_strings(
            ("C" * 1026).encode("utf-16be"), 4, ["utf16be"], 100
        )["utf16be"]
        self.assertEqual(be_hits, [{"offset": 0, "text": "C" * 1026}])

    def test_utf16_pattern_stack_memory_is_bounded(self):
        pattern = re.compile(fwstrings._string_pattern("utf16le", 4))
        data = "A".encode("utf-16le") * 65536
        tracemalloc.start()
        try:
            match = pattern.search(data)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertIsNotNone(match)
        self.assertLess(peak, 1024 * 1024)

    def test_utf16le_realign_min_len_boundary(self):
        data = b"ABCD\x00" + "hi".encode("utf-16le")
        self.assertEqual(
            fwstrings.extract_strings(data, 3, ["utf16le"], 100)["utf16le"],
            [],
        )
        hits = fwstrings.extract_strings(data, 2, ["utf16le"], 100)["utf16le"]
        self.assertEqual(
            [(hit["offset"], hit["text"]) for hit in hits],
            [(5, "hi")],
        )

    def test_utf16be_even_offset_and_any_offset(self):
        data = b"\x00\x00" + "hello".encode("utf-16be") + b"\x00\x00"
        hits = fwstrings.extract_strings(data, 4, ["utf16be"], 100)["utf16be"]
        self.assertEqual(
            [(hit["offset"], hit["text"]) for hit in hits],
            [(2, "hello")],
        )
        odd = b"A" + "hello".encode("utf-16be")
        self.assertEqual(
            fwstrings.extract_strings(odd, 4, ["utf16be"], 100)["utf16be"],
            [],
        )
        hits = fwstrings.extract_strings(
            odd, 4, ["utf16be"], 100, any_offset=True
        )["utf16be"]
        self.assertEqual(
            [(hit["offset"], hit["text"]) for hit in hits],
            [(1, "hello")],
        )

    def test_dedupe_keeps_first_offset(self):
        hits = [{"offset": 1, "text": "abc"}, {"offset": 9, "text": "abc"}]
        deduped = fwstrings.dedupe_strings(hits)
        self.assertEqual(deduped, [{"offset": 1, "text": "abc"}])

    def test_max_strings(self):
        data = b"abcd\x00efgh\x00ijkl\x00"
        hits = fwstrings.extract_strings(data, 4, ["ascii"], 2)["ascii"]
        self.assertEqual(len(hits), 2)

    def test_max_strings_unique_dedupes_before_limit(self):
        data = b"same\x00" * 20
        extraction = fwstrings.extract_strings_detailed(
            data, 4, ["ascii"], 1, unique=True
        )
        self.assertEqual(
            extraction.strings["ascii"], [{"offset": 0, "text": "same"}]
        )
        self.assertFalse(extraction.truncated["ascii"])

        data = b"same\x00same\x00alpha\x00"
        extraction = fwstrings.extract_strings_detailed(
            data, 4, ["ascii"], 2, unique=True
        )
        self.assertEqual(
            [hit["text"] for hit in extraction.strings["ascii"]],
            ["same", "alpha"],
        )
        self.assertFalse(extraction.truncated["ascii"])

        extraction = fwstrings.extract_strings_detailed(
            data, 4, ["ascii"], 1, unique=True
        )
        self.assertEqual(
            [hit["text"] for hit in extraction.strings["ascii"]], ["same"]
        )
        self.assertTrue(extraction.truncated["ascii"])

    def test_max_strings_exact_fit_is_not_truncated(self):
        data = b"abcd\x00efgh\x00"
        extraction = fwstrings.extract_strings_detailed(
            data, 4, ["ascii"], 2, unique=False
        )
        self.assertEqual(len(extraction.strings["ascii"]), 2)
        self.assertFalse(extraction.truncated["ascii"])

    def test_min_len_validation(self):
        for bad in (0, fwstrings.MAX_MIN_LEN + 1, 1000000000000):
            with self.subTest(min_len=bad):
                with self.assertRaises(ValueError):
                    fwstrings.extract_strings(b"abc", bad, ["ascii"], 10)
        self.assertEqual(
            fwstrings.extract_strings(
                b"abc", fwstrings.MAX_MIN_LEN, ["ascii"], 10
            )["ascii"],
            [],
        )


class EntropyTests(unittest.TestCase):
    def test_zero_block(self):
        self.assertEqual(fwstrings.shannon_entropy(b"\x00" * 4096), 0.0)

    def test_uniform_bytes(self):
        self.assertAlmostEqual(fwstrings.shannon_entropy(bytes(range(256))), 8.0)

    def test_text_is_low(self):
        self.assertLess(fwstrings.shannon_entropy(b"hello world " * 10), 5.0)

    def test_block_classes(self):
        self.assertEqual(fwstrings.entropy_class(7.9), "high")
        self.assertEqual(fwstrings.entropy_class(6.6), "dense")
        self.assertEqual(fwstrings.entropy_class(5.2), "mixed")
        self.assertEqual(fwstrings.entropy_class(3.5), "low")
        self.assertEqual(fwstrings.entropy_class(0.0), "sparse")

    def test_no_negative_zero(self):
        value = fwstrings.shannon_entropy(b"\x00" * 128)
        self.assertEqual(value, 0.0)
        self.assertGreater(math.copysign(1.0, value), 0.0)
        self.assertEqual(repr(value), "0.0")

    def test_entropy_threshold_scales_with_block_size(self):
        self.assertAlmostEqual(
            fwstrings.expected_uniform_entropy(4096), 7.954589, places=6
        )
        self.assertAlmostEqual(
            fwstrings.expected_uniform_entropy(16), 3.942065, places=6
        )
        self.assertAlmostEqual(
            fwstrings.expected_uniform_entropy(8), 2.972789, places=6
        )
        self.assertEqual(fwstrings.expected_uniform_entropy(1), 0.0)
        self.assertAlmostEqual(
            fwstrings.expected_uniform_entropy(64), 5.765717, places=6
        )
        self.assertAlmostEqual(
            fwstrings.expected_uniform_entropy(512), 7.590438, places=6
        )
        self.assertAlmostEqual(
            fwstrings.expected_uniform_entropy(1024), 7.808757, places=6
        )
        threshold_64 = fwstrings.entropy_high_threshold(64)
        self.assertAlmostEqual(
            threshold_64, 7.5 * 5.765717 / 8.0, places=6
        )
        self.assertEqual(fwstrings.entropy_class(threshold_64, 64), "high")
        self.assertNotEqual(
            fwstrings.entropy_class(threshold_64 - 0.001, 64), "high"
        )
        threshold_4096 = fwstrings.entropy_high_threshold(4096)
        self.assertLess(threshold_4096, 7.5)
        self.assertEqual(fwstrings.entropy_class(threshold_4096, 4096), "high")

    def test_entropy_calibration_has_no_jump_at_257_bytes(self):
        low = fwstrings.expected_uniform_entropy(256)
        high = fwstrings.expected_uniform_entropy(257)
        self.assertGreater(high, low)
        self.assertLess(high - low, 0.005)
        previous = 0.0
        for block_size in (*range(16, 1025), 2048, 4096, 8192):
            value = fwstrings.expected_uniform_entropy(block_size)
            self.assertGreaterEqual(value, previous)
            self.assertLessEqual(value, 8.0)
            previous = value
        self.assertLess(
            abs(
                fwstrings.expected_uniform_entropy(8192)
                - (8.0 - 255.0 / (2.0 * 8192 * math.log(2.0)))
            ),
            0.001,
        )

    def test_random_data_is_high_entropy_across_block_sizes(self):
        rng = random.Random(20261219)
        data = rng.randbytes(1024 * 1024)
        for block_size in (4096, 1024, 256, 64):
            with self.subTest(block_size=block_size):
                blocks = fwstrings.entropy_blocks(data, block_size)
                summary = fwstrings.entropy_summary(blocks, block_size, block_size)
                self.assertGreaterEqual(summary["high_pct"], 99.0)
                self.assertFalse(summary["block_size_adjusted"])

    def test_partial_tail_block_excluded_from_statistics(self):
        data = b"\x00" * 64 + bytes(range(64)) + bytes(range(63))
        blocks = fwstrings.entropy_blocks(data, 64)
        self.assertEqual(len(blocks), 3)
        self.assertFalse(blocks[0]["partial"])
        self.assertFalse(blocks[1]["partial"])
        self.assertTrue(blocks[2]["partial"])
        self.assertEqual(blocks[2]["size"], 63)
        summary = fwstrings.entropy_summary(blocks, 64, 64)
        self.assertEqual(summary["complete_blocks"], 2)
        self.assertEqual(summary["partial_blocks"], 1)
        expected_mean = round((blocks[0]["entropy"] + blocks[1]["entropy"]) / 2, 4)
        self.assertEqual(summary["mean"], expected_mean)
        self.assertEqual(summary["max"], blocks[1]["entropy"])
        self.assertEqual(summary["max_offset"], 64)
        self.assertEqual(summary["high_pct"], 50.0)
        self.assertIs(summary["blocks"][2], blocks[2])

    def test_effective_block_size_enforces_block_cap(self):
        self.assertEqual(fwstrings.effective_block_size(1024, 64), 64)
        self.assertEqual(fwstrings.effective_block_size(0, 16), 16)
        self.assertEqual(
            fwstrings.effective_block_size(16 * 1024 * 1024, 16), 256
        )
        big = fwstrings.MAX_ENTROPY_BLOCKS * 16
        adjusted = fwstrings.effective_block_size(big + 1, 16)
        self.assertEqual(adjusted, 32)
        self.assertLessEqual((big + 1 + adjusted - 1) // adjusted, fwstrings.MAX_ENTROPY_BLOCKS)
        self.assertEqual(
            fwstrings.effective_block_size(16 * 1024 * 1024, 4096), 4096
        )

    def test_small_file_uses_partial_block_statistics(self):
        data = random.Random(7).randbytes(3000)
        blocks = fwstrings.entropy_blocks(data, 4096)
        self.assertEqual(len(blocks), 1)
        self.assertTrue(blocks[0]["partial"])
        summary = fwstrings.entropy_summary(blocks, 4096, 4096)
        self.assertEqual(summary["complete_blocks"], 0)
        self.assertEqual(summary["partial_blocks"], 1)
        self.assertTrue(summary["partial_included"])
        self.assertGreater(summary["mean"], 7.5)
        self.assertGreater(summary["max"], 7.5)
        self.assertEqual(summary["high_pct"], 100.0)
        self.assertEqual(summary["max_offset"], 0)

        args = make_args(block_size=4096)
        report = fwstrings.build_report("small.bin", data, args, ["ascii"])
        self.assertTrue(report["entropy"]["partial_included"])
        rendered = fwstrings.render_report(report, args, color=False)
        self.assertIn("statistics use the partial block", rendered)
        map_lines = [
            line
            for line in rendered.splitlines()
            if re.match(r"^  0x[0-9a-f]{8}  [@#+. ]+$", line)
        ]
        self.assertEqual(len(map_lines), 1)

    def test_partial_only_entropy_is_calibrated_by_actual_block_size(self):
        for size in (16, 64, 256, 400):
            with self.subTest(size=size):
                data = random.Random(7).randbytes(size)
                blocks = fwstrings.entropy_blocks(data, 4096)
                self.assertEqual(len(blocks), 1)
                block = blocks[0]
                self.assertEqual(block["size"], size)
                self.assertTrue(block["partial"])
                self.assertEqual(
                    block["class"],
                    fwstrings.entropy_class(block["entropy"], size),
                )
                self.assertEqual(block["class"], "high")
                summary = fwstrings.entropy_summary(blocks, 4096, 4096)
                self.assertEqual(summary["high_pct"], 100.0)

    def test_one_byte_file_is_not_high_entropy(self):
        for value in (b"\x00", b"A", b"\xff"):
            with self.subTest(value=value):
                blocks = fwstrings.entropy_blocks(value, 4096)
                self.assertEqual(blocks[0]["class"], "sparse")
                summary = fwstrings.entropy_summary(blocks, 4096, 4096)
                self.assertEqual(summary["high_pct"], 0.0)
                self.assertEqual(summary["mean"], 0.0)
                self.assertEqual(
                    fwstrings.entropy_char(blocks[0]["entropy"], 1), " "
                )

    def test_empty_file_has_no_partial_statistics(self):
        summary = fwstrings.entropy_summary([], 4096, 4096)
        self.assertFalse(summary["partial_included"])
        self.assertEqual(summary["mean"], 0.0)

    def test_map_downsampling_covers_tail(self):
        blocks = []
        for index in range(10000):
            value = 8.0 if index == 9999 else 0.0
            blocks.append(
                {
                    "offset": index * 4096,
                    "size": 4096,
                    "entropy": value,
                    "class": "high" if value else "sparse",
                    "partial": False,
                }
            )
        lines = fwstrings.render_map(blocks, 72, 4096, False, 40)
        self.assertLessEqual(len(lines), 40)
        self.assertIn("0x00000000", lines[0])
        self.assertIn("@", lines[-1])

        args = make_args(block_size=16, map_rows=3)
        data = bytes(range(256)) * 256
        report = fwstrings.build_report("map.bin", data, args, ["ascii"])
        rendered = fwstrings.render_report(report, args, color=False)
        self.assertIn("map downsampled to at most 3 rows", rendered)
        map_lines = [
            line
            for line in rendered.splitlines()
            if re.match(r"^  0x[0-9a-f]{8}  [@#+. ]+$", line)
        ]
        self.assertLessEqual(len(map_lines), 3)

    def test_block_size_adjustment_is_reported(self):
        data = b"\x00" * (fwstrings.MAX_ENTROPY_BLOCKS * 16 + 1)
        args = make_args(block_size=16)
        report = fwstrings.build_report("big.bin", data, args, ["ascii"])
        entropy = report["entropy"]
        self.assertEqual(entropy["requested_block_size"], 16)
        self.assertEqual(entropy["block_size"], 32)
        self.assertTrue(entropy["block_size_adjusted"])
        self.assertLessEqual(len(entropy["blocks"]), fwstrings.MAX_ENTROPY_BLOCKS)
        rendered = fwstrings.render_report(report, args, color=False)
        self.assertIn("auto-adjusted from 16 to 32", rendered)
        self.assertIn("partial trailing block excluded", rendered)


class CarveTests(unittest.TestCase):
    def test_gzip_at_offset(self):
        header = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03"
        data = b"\x00" * 100 + header + b"\x03\x00" + b"payload"
        hits = fwstrings.carve_signatures(data)
        self.assertTrue(
            any(hit["offset"] == 100 and hit["type"] == "gzip" for hit in hits)
        )

    def test_header_not_reported_as_embedded(self):
        data = b"\x1f\x8b\x08" + b"\x00" * 64
        hits = fwstrings.carve_signatures(data)
        self.assertFalse(any(hit["offset"] == 0 for hit in hits))

    def test_bzip2_detected_and_carved_at_offset(self):
        stream = bz2.compress(b"hello bzip2 firmware\n" * 8)
        fmt = fwstrings.detect_format(stream)
        self.assertEqual(fmt.kind, "bzip2")
        self.assertEqual(fmt.status, "ok")
        self.assertEqual(fwstrings.carve_signatures(stream), [])
        hits = fwstrings.carve_signatures(b"\x00" * 123 + stream)
        self.assertIn({"offset": 123, "type": "bzip2"}, hits)

    def test_bzip2_validator_checks_level_and_block_magic(self):
        bad_level = b"BZh0" + b"1AY&SY" + b"\x00" * 16
        self.assertEqual(fwstrings.detect_format(bad_level).kind, "raw")
        self.assertEqual(
            fwstrings.carve_signatures(b"\x00" * 20 + bad_level), []
        )
        no_block_magic = b"BZh9" + b"not a block magic"
        self.assertEqual(fwstrings.detect_format(no_block_magic).kind, "raw")
        good = b"BZh9" + b"1AY&SY" + b"\x00" * 16
        self.assertEqual(fwstrings.detect_format(good).kind, "bzip2")
        self.assertIn(
            {"offset": 20, "type": "bzip2"},
            fwstrings.carve_signatures(b"\x00" * 20 + good),
        )

    def test_tar_detected_and_carved_at_container_offset(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            payload = b"hello tar world\n"
            info = tarfile.TarInfo("hello.txt")
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
        tar_data = buffer.getvalue()
        fmt = fwstrings.detect_format(tar_data)
        self.assertEqual(fmt.kind, "tar")
        self.assertEqual(fmt.status, "ok")
        self.assertEqual(fwstrings.carve_signatures(tar_data), [])
        hits = fwstrings.carve_signatures(b"\x00" * 100 + tar_data)
        self.assertIn({"offset": 100, "type": "tar"}, hits)
        self.assertNotIn({"offset": 357, "type": "tar"}, hits)

    def test_tar_magic_without_header_offset_is_not_carved(self):
        data = b"\x00" * 10 + b"ustar" + b"\x00" * 500
        self.assertFalse(
            any(hit["type"] == "tar" for hit in fwstrings.carve_signatures(data))
        )
        self.assertEqual(fwstrings.detect_format(data).kind, "raw")

    def test_tar_validator_checks_magic_version_and_checksum(self):
        fake_zero = b"\x00" * 257 + b"ustar" + b"\x00" * 260
        self.assertEqual(len(fake_zero), 522)
        fmt = fwstrings.detect_format(fake_zero)
        self.assertEqual(fmt.kind, "raw")
        self.assertEqual(
            fwstrings.carve_signatures(b"\x00" * 16 + fake_zero), []
        )

        header = bytearray(512)
        header[0:5] = b"a.txt"
        header[148:156] = b"000000\x00 "
        header[156] = ord("0")
        header[257:265] = b"ustar\x0000"
        bad_checksum = bytes(header)
        self.assertEqual(fwstrings.detect_format(bad_checksum).kind, "raw")
        self.assertEqual(
            fwstrings.carve_signatures(b"\x00" * 16 + bad_checksum), []
        )

        check = bytearray(header)
        check[148:156] = b"        "
        header[148:156] = ("%06o\x00 " % sum(check)).encode("ascii")
        good_header = bytes(header)
        fmt = fwstrings.detect_format(good_header)
        self.assertEqual(fmt.kind, "tar")
        self.assertEqual(fmt.status, "ok")
        self.assertIn("header checksum ok", fmt.detail)
        self.assertIn(
            {"offset": 16, "type": "tar"},
            fwstrings.carve_signatures(b"\x00" * 16 + good_header),
        )

        short_header = b"\x00" * 257 + b"ustar\x0000" + b"\x00" * 20
        fmt = fwstrings.detect_format(short_header)
        self.assertEqual(fmt.kind, "tar")
        self.assertEqual(fmt.status, "truncated")
        self.assertEqual(
            fwstrings.carve_signatures(b"\x00" * 16 + short_header), []
        )

    def test_signature_validators_reject_forged_magics(self):
        bad_gzip_flags = b"\x1f\x8b\x08\x20" + b"\x00" * 16
        self.assertEqual(fwstrings.detect_format(bad_gzip_flags).kind, "raw")
        self.assertEqual(
            fwstrings.carve_signatures(b"\x00" * 10 + bad_gzip_flags), []
        )
        truncated_gzip = b"\x1f\x8b\x08\x00"
        self.assertEqual(
            fwstrings.carve_signatures(b"\x00" * 10 + truncated_gzip), []
        )
        bad_jpeg = b"\xff\xd8\xff\x00" + b"\x00" * 16
        self.assertEqual(fwstrings.detect_format(bad_jpeg).kind, "raw")
        good_jpeg = make_jpeg()
        self.assertEqual(fwstrings.detect_format(good_jpeg).kind, "jpeg")
        self.assertIn(
            {"offset": 10, "type": "JPEG"},
            fwstrings.carve_signatures(b"\x00" * 10 + good_jpeg),
        )
        bad_zip = b"PK\x03\x04" + struct.pack("<H", 5) + b"\x00" * 16
        self.assertEqual(fwstrings.detect_format(bad_zip).kind, "raw")
        good_zip = b"PK\x03\x04" + struct.pack("<H", 20) + b"\x00" * 16
        self.assertEqual(fwstrings.detect_format(good_zip).kind, "zip")

    def test_zip_and_other_embedded_containers(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("a.txt", "hello")
        zip_data = buffer.getvalue()
        self.assertEqual(fwstrings.detect_format(zip_data).kind, "zip")
        self.assertEqual(fwstrings.carve_signatures(zip_data), [])
        self.assertIn(
            {"offset": 77, "type": "ZIP"},
            fwstrings.carve_signatures(b"\x00" * 77 + zip_data),
        )
        samples = (
            (make_squashfs("<"), "squashfs", "squashfs (LE)"),
            (make_squashfs(">"), "squashfs", "squashfs (BE)"),
            (make_cramfs(), "cramfs", "cramfs"),
            (make_ubi(), "ubi", "UBI"),
            (make_android(), "android-boot", "Android boot image"),
            (make_png(), "png", "PNG"),
            (make_sqlite(), "sqlite", "SQLite database"),
            (make_trx(), "trx", "TRX firmware"),
            (make_zstd_frame(), "zstd", "zstd"),
            (make_lz4_frame(), "lz4", "lz4"),
            (make_7z(), "7z", "7-Zip"),
            (make_rar4(), "rar", "RAR"),
            (make_rar5(), "rar", "RAR"),
            (make_pdf(), "pdf", "PDF"),
        )
        for data, kind, carve_name in samples:
            with self.subTest(kind=kind):
                fmt = fwstrings.detect_format(data)
                self.assertEqual(fmt.kind, kind)
                self.assertEqual(fmt.status, "ok")
                hits = fwstrings.carve_signatures(b"\x00" * 33 + data)
                self.assertIn({"offset": 33, "type": carve_name}, hits)

    def test_plain_text_magics_are_not_carved_or_detected(self):
        blob = (
            b"notes about HDR0 sqsh hsqs UBI# ANDROID! CD001 %PDF- PK\x03\x04 "
            b"\x1f\x8b\x08 \xfd7zXZ\x00 \x28\xb5\x2f\xfd \x04\x22\x4d\x18 "
            b"\x89PNG\r\n\x1a\n 7z\xbc\xaf\x27\x1c Rar!\x1a\x07 "
            b"\x45\x3d\xcd\x28 \x27\x05\x19\x56 \xd0\x0d\xfe\xed BZh"
        )
        self.assertEqual(fwstrings.carve_signatures(blob), [])
        for fake in (
            b"sqsh://host/path",
            b"hsqs://host/path",
            b"HDR0" + b"X" * 32,
            b"CD001 plain text volume",
            b"UBI#firmware",
            b"ANDROID! text",
        ):
            with self.subTest(fake=fake[:8]):
                self.assertEqual(fwstrings.detect_format(fake).kind, "raw")

    def test_gzip_with_fname_is_detected_and_carved(self):
        for name in (b"firmware.bin\x00", b"vmlinux\x00", b"a.bin\x00"):
            with self.subTest(name=name):
                data = make_gzip_with_fname(b"hello gzip firmware " * 50, name)
                fmt = fwstrings.detect_format(data)
                self.assertEqual(fmt.kind, "gzip")
                self.assertEqual(fmt.status, "ok")
                hits = fwstrings.carve_signatures(b"\x00" * 64 + data)
                self.assertIn({"offset": 64, "type": "gzip"}, hits)

    def test_gzip_optional_fields_are_parsed(self):
        truncated_fname = b"\x1f\x8b\x08\x08" + b"\x00" * 4 + b"\x00\x03A"
        fmt = fwstrings.detect_format(truncated_fname)
        self.assertEqual(fmt.kind, "gzip")
        self.assertEqual(fmt.status, "truncated")
        self.assertEqual(
            fwstrings.carve_signatures(b"\x00" * 10 + truncated_fname), []
        )
        truncated_fextra = (
            b"\x1f\x8b\x08\x04" + b"\x00" * 4 + b"\x00\x03\x10\x00" + b"\x00" * 3
        )
        fmt = fwstrings.detect_format(truncated_fextra)
        self.assertEqual(fmt.kind, "gzip")
        self.assertEqual(fmt.status, "truncated")
        macos_zlib = b"\x1f\x8b\x08\x00" + b"\x00" * 4 + b"\x00\x13\x03\x00"
        fmt = fwstrings.detect_format(macos_zlib)
        self.assertEqual(fmt.kind, "gzip")
        self.assertEqual(fmt.status, "ok")
        compressed = gzip.compress(b"hello optional fields " * 20, mtime=0)
        header = bytearray(compressed[:10])
        header[3] = 0x1C  # FEXTRA | FNAME | FCOMMENT
        extra = b"\x04\x00ABCD"
        full = bytes(header) + extra + b"fw.bin\x00" + b"comment\x00" + compressed[10:]
        fmt = fwstrings.detect_format(full)
        self.assertEqual(fmt.kind, "gzip")
        self.assertEqual(fmt.status, "ok")
        self.assertIn(
            {"offset": 20, "type": "gzip"},
            fwstrings.carve_signatures(b"\x00" * 20 + full),
        )

    def test_pdf_versions_terminator_and_detail(self):
        for version in (b"1.0", b"1.4", b"1.7", b"2.0"):
            with self.subTest(version=version):
                fmt = fwstrings.detect_format(make_pdf(version))
                self.assertEqual(fmt.kind, "pdf")
                self.assertEqual(fmt.status, "ok")
                self.assertEqual(fmt.detail, "PDF version " + version.decode("ascii"))
        for bad in (b"%PDF-1.X\n", b"%PDF-2.q\n", b"%PDF-3.0\n"):
            with self.subTest(bad=bad):
                self.assertEqual(fwstrings.detect_format(bad).kind, "raw")
        short = fwstrings.detect_format(b"%PDF-1.")
        self.assertEqual(short.kind, "pdf")
        self.assertEqual(short.status, "truncated")
        self.assertEqual(fwstrings.carve_signatures(b"hello %PDF-1.4 world"), [])

    def test_truncated_container_headers_report_truncated(self):
        cases = (
            ("png", make_png()[:32]),
            ("sqlite", make_sqlite()[:99]),
            ("7z", make_7z()[:31]),
            ("rar", b"Rar!\x1a\x07\x00"),
            ("rar", b"Rar!\x1a\x07\x01\x00"),
            ("lz4", make_lz4_frame(content_size=True)[:10]),
            ("lz4", make_lz4_frame()[:6]),
        )
        for kind, data in cases:
            with self.subTest(kind=kind, size=len(data)):
                fmt = fwstrings.detect_format(data)
                self.assertEqual(fmt.kind, kind)
                self.assertEqual(fmt.status, "truncated")
                self.assertEqual(
                    fwstrings.carve_signatures(b"\x00" * 16 + data), []
                )

    def test_lz4_optional_header_fields(self):
        for content_size, dict_id in ((True, False), (False, True), (True, True)):
            with self.subTest(content_size=content_size, dict_id=dict_id):
                data = make_lz4_frame(
                    content_size=content_size, dict_id=dict_id
                )
                fmt = fwstrings.detect_format(data)
                self.assertEqual(fmt.kind, "lz4")
                self.assertEqual(fmt.status, "ok")

    def test_empty_bzip2_stream_detected_and_carved(self):
        data = bz2.compress(b"")
        fmt = fwstrings.detect_format(data)
        self.assertEqual(fmt.kind, "bzip2")
        self.assertEqual(fmt.status, "ok")
        self.assertIn(
            {"offset": 19, "type": "bzip2"},
            fwstrings.carve_signatures(b"\x00" * 19 + data),
        )

    def test_xz_sqlite_and_tar_containers_still_detected(self):
        xz_data = lzma.compress(b"hello xz firmware " * 20)
        self.assertEqual(fwstrings.detect_format(xz_data).kind, "xz")
        self.assertEqual(fwstrings.detect_format(xz_data).status, "ok")
        self.assertIn(
            {"offset": 41, "type": "xz"},
            fwstrings.carve_signatures(b"\x00" * 41 + xz_data),
        )
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            payload = b"hello tar world\n"
            info = tarfile.TarInfo("hello.txt")
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
        tar_data = buffer.getvalue()
        self.assertEqual(fwstrings.detect_format(tar_data).kind, "tar")
        self.assertIn(
            {"offset": 41, "type": "tar"},
            fwstrings.carve_signatures(b"\x00" * 41 + tar_data),
        )
        if sqlite3 is not None:
            with tempfile.TemporaryDirectory() as temp:
                db_path = Path(temp) / "sample.db"
                connection = sqlite3.connect(str(db_path))
                try:
                    connection.execute("CREATE TABLE t (x TEXT)")
                    connection.execute("INSERT INTO t VALUES ('hello')")
                    connection.commit()
                finally:
                    connection.close()
                db_data = db_path.read_bytes()
            self.assertEqual(fwstrings.detect_format(db_data).kind, "sqlite")
            self.assertEqual(fwstrings.detect_format(db_data).status, "ok")
            self.assertIn(
                {"offset": 41, "type": "SQLite database"},
                fwstrings.carve_signatures(b"\x00" * 41 + db_data),
            )

    def test_carving_limit_reports_truncation(self):
        header = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00"
        data = b"\x00" * 16 + header * 9
        hits, truncated = fwstrings.carve_signatures_detailed(data)
        self.assertEqual(len([hit for hit in hits if hit["type"] == "gzip"]), 8)
        self.assertTrue(truncated)
        args = make_args()
        report = fwstrings.build_report("many.bin", data, args, ["ascii"])
        self.assertTrue(report["embedded_truncated"])
        rendered = fwstrings.render_report(report, args, color=False)
        self.assertIn("Embedded signatures (8, truncated)", rendered)
        self.assertIn("per-type carve limit reached", rendered)
        self.assertTrue(fwstrings.carve_signatures(b"\x00" * 16 + header))

    def test_failed_uimage_or_dtb_validation_is_not_carved(self):
        bad_uimage = make_uimage(bad_hcrc=True)
        self.assertEqual(fwstrings.detect_format(bad_uimage).status, "suspect")
        self.assertEqual(
            fwstrings.carve_signatures(b"\x00" * 40 + bad_uimage), []
        )
        bad_dtb = b"\xd0\x0d\xfe\xed" + struct.pack(">I", 20) + b"\x00" * 64
        self.assertEqual(fwstrings.detect_format(bad_dtb).status, "suspect")
        self.assertEqual(fwstrings.carve_signatures(b"\x00" * 40 + bad_dtb), [])

    def test_random_32mb_has_no_carved_signatures(self):
        data = random.Random(0).randbytes(32 * 1024 * 1024)
        self.assertEqual(fwstrings.carve_signatures(data), [])

    def test_random_8mb_seed14_has_no_carved_signatures(self):
        data = random.Random(14).randbytes(8 * 1024 * 1024)
        self.assertEqual(fwstrings.carve_signatures(data), [])


class ReportTests(unittest.TestCase):
    def test_json_roundtrip(self):
        data = struct.pack("<II", 0x20005000, 0x080001C1) + b"\x00" * 64
        data += b"hello firmware\x00"
        data += b"\x1f\x8b\x08" + b"\x00" * 16
        args = make_args()
        report = fwstrings.build_report("sample.bin", data, args, ["ascii"])
        encoded = json.dumps(report)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["tool"], "fwstrings")
        self.assertEqual(decoded["version"], "1.2.1")
        self.assertEqual(decoded["format"]["kind"], "raw")
        self.assertEqual(decoded["format"]["status"], "ok")
        self.assertEqual(decoded["arch"]["best"]["name"], "ARM Cortex-M")
        self.assertGreater(decoded["size"], 0)
        self.assertIn("strings", decoded)
        self.assertIn("strings_truncated", decoded)
        self.assertIs(decoded["truncated"], False)
        self.assertIn("entropy", decoded)
        self.assertIn("embedded", decoded)
        self.assertIs(decoded["embedded_truncated"], False)
        self.assertIn("partial_included", decoded["entropy"])

    def test_empty_file(self):
        args = make_args()
        report = fwstrings.build_report("empty.bin", b"", args, ["ascii"])
        self.assertEqual(report["size"], 0)
        self.assertEqual(report["strings"]["ascii"], [])
        self.assertEqual(report["entropy"]["blocks"], [])

    def test_parse_encodings(self):
        self.assertEqual(
            fwstrings.parse_encodings("utf16le,ascii"), ["ascii", "utf16le"]
        )
        with self.assertRaises(ValueError):
            fwstrings.parse_encodings("ebcdic")

    def test_strings_truncated_flag_in_json_and_console(self):
        data = b"aaaa\x00bbbb\x00"
        args = make_args(max_strings=1)
        report = fwstrings.build_report("trunc.bin", data, args, ["ascii"])
        self.assertEqual(report["strings_truncated"], {"ascii": True})
        self.assertIs(report["truncated"], True)
        self.assertEqual(len(report["strings"]["ascii"]), 1)
        rendered = fwstrings.render_report(report, args, color=False)
        self.assertIn("1+ (truncated, see --max-strings)", rendered)

    def test_report_keeps_partial_block_and_marks_it(self):
        data = b"\x00" * 64 + bytes(range(64)) + bytes(range(63))
        args = make_args(block_size=64)
        report = fwstrings.build_report("partial.bin", data, args, ["ascii"])
        entropy = report["entropy"]
        self.assertEqual(len(entropy["blocks"]), 3)
        self.assertTrue(entropy["blocks"][-1]["partial"])
        self.assertEqual(entropy["partial_blocks"], 1)
        self.assertEqual(entropy["high_pct"], 50.0)
        rendered = fwstrings.render_report(report, args, color=False)
        self.assertIn("partial trailing block excluded", rendered)


class CliTests(unittest.TestCase):
    def test_version_flag(self):
        result = run_cli("--version")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "fwstrings 1.2.1")

    def test_huge_min_len_exits_2_without_traceback(self):
        with tempfile.TemporaryDirectory() as temp:
            sample = Path(temp) / "sample.bin"
            sample.write_bytes(b"hello firmware\x00")
            for bad in ("1000000000000", "70000"):
                with self.subTest(min_len=bad):
                    result = run_cli(sample, "--min-len", bad)
                    self.assertEqual(result.returncode, 2)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertIn("--min-len", result.stderr)

    def test_min_block_size_cli_validator(self):
        with tempfile.TemporaryDirectory() as temp:
            sample = Path(temp) / "sample.bin"
            sample.write_bytes(b"hello fw\x00")
            bad = run_cli(sample, "--block-size", "15")
            self.assertEqual(bad.returncode, 2)
            self.assertIn("--block-size", bad.stderr)
            good = run_cli(
                sample, "--block-size", "16", "--json", "-", "--quiet"
            )
            self.assertEqual(good.returncode, 0, good.stderr)
            entropy = json.loads(good.stdout)["entropy"]
            self.assertEqual(entropy["block_size"], 16)
            self.assertEqual(entropy["partial_blocks"], 1)

    def test_json_and_txt_same_path_writes_nothing(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            target = folder / "report.out"
            target.write_text("keep me", encoding="utf-8")
            variant = str(folder / "." / "report.out")
            for txt_arg in (str(target), variant):
                with self.subTest(txt=txt_arg):
                    result = run_cli(
                        "--json", str(target), "--txt", txt_arg, str(SCRIPT)
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("same file", result.stderr)
                    self.assertEqual(
                        target.read_text(encoding="utf-8"), "keep me"
                    )
            fresh = folder / "fresh.out"
            result = run_cli("--json", str(fresh), "--txt", str(fresh), str(SCRIPT))
            self.assertEqual(result.returncode, 2)
            self.assertFalse(fresh.exists())

    def test_output_must_not_overwrite_input_file(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            for option in ("--json", "--txt"):
                with self.subTest(option=option):
                    sample = folder / ("sample%s.bin" % option[2:])
                    original = b"hello firmware\x00" * 8
                    sample.write_bytes(original)
                    alias = str(folder / "." / sample.name)
                    result = run_cli(sample, option, alias, "--quiet")
                    self.assertEqual(result.returncode, 2)
                    self.assertIn(
                        "must not overwrite the input file", result.stderr
                    )
                    self.assertEqual(sample.read_bytes(), original)

    def test_json_and_txt_hardlink_collision_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            target = folder / "report.json"
            alias = folder / "report.txt"
            target.write_text("keep me", encoding="utf-8")
            try:
                os.link(target, alias)
            except OSError as exc:
                self.skipTest("hardlinks unavailable: %s" % exc)
            result = run_cli(
                "--json", str(target), "--txt", str(alias), str(SCRIPT)
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("same file", result.stderr)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep me")
            self.assertEqual(alias.read_text(encoding="utf-8"), "keep me")

    def test_json_and_txt_both_stdout_rejected(self):
        result = run_cli("--json", "-", "--txt", "-", str(SCRIPT))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("share stdout", result.stderr)

    def test_cli_utf16_any_offset_switch(self):
        with tempfile.TemporaryDirectory() as temp:
            sample = Path(temp) / "utf16.bin"
            sample.write_bytes(b"A" + "hello".encode("utf-16le") + b"\x00\x00")
            default = run_cli(
                sample, "--encodings", "utf16le", "--json", "-", "--quiet"
            )
            self.assertEqual(default.returncode, 0, default.stderr)
            self.assertEqual(
                json.loads(default.stdout)["strings"]["utf16le"], []
            )
            flagged = run_cli(
                sample,
                "--encodings",
                "utf16le",
                "--utf16-any-offset",
                "--json",
                "-",
                "--quiet",
            )
            self.assertEqual(flagged.returncode, 0, flagged.stderr)
            self.assertEqual(
                json.loads(flagged.stdout)["strings"]["utf16le"],
                [{"offset": 1, "text": "hello"}],
            )

    def test_cli_writes_txt_and_json_files(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            sample = folder / "sample.bin"
            sample.write_bytes(b"hello firmware\x00")
            txt_path = folder / "strings.txt"
            json_path = folder / "report.json"
            result = run_cli(
                sample,
                "--txt",
                str(txt_path),
                "--json",
                str(json_path),
                "--quiet",
                "--block-size",
                "64",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            txt = txt_path.read_text(encoding="utf-8")
            self.assertIn("0x00000000  ascii   hello firmware", txt)
            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["version"], "1.2.1")
            self.assertEqual(report["file"], os.path.abspath(str(sample)))
            self.assertEqual(Path(report["file"]).resolve(), sample.resolve())
            self.assertEqual(report["format"]["status"], "ok")
            self.assertIs(report["truncated"], False)
            self.assertEqual(report["strings"]["ascii"][0]["text"], "hello firmware")
            self.assertIn("partial", report["entropy"]["blocks"][0])

    def test_partial_outputs_are_not_left_on_write_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            sample = folder / "sample.bin"
            sample.write_bytes(b"hello firmware\x00")
            txt_path = folder / "strings.txt"
            txt_path.write_text("keep me\n", encoding="utf-8")
            bad_json = folder / "missing" / "report.json"
            result = run_cli(
                sample,
                "--txt",
                str(txt_path),
                "--json",
                str(bad_json),
                "--quiet",
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(txt_path.read_text(encoding="utf-8"), "keep me\n")
            leftovers = list(folder.glob(".fwstrings-*.tmp"))
            self.assertEqual(leftovers, [])

            fresh_txt = folder / "fresh.txt"
            result = run_cli(
                sample,
                "--txt",
                str(fresh_txt),
                "--json",
                str(bad_json),
                "--quiet",
            )
            self.assertEqual(result.returncode, 2)
            self.assertFalse(fresh_txt.exists())
            self.assertEqual(list(folder.glob(".fwstrings-*.tmp")), [])

    def test_map_rows_cli_aggregates_full_image(self):
        with tempfile.TemporaryDirectory() as temp:
            sample = Path(temp) / "sample.bin"
            sample.write_bytes(bytes(range(256)) * 256)
            result = run_cli(
                sample,
                "--block-size",
                "16",
                "--map-rows",
                "3",
                "--no-color",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("map downsampled to at most 3 rows", result.stdout)
            map_lines = [
                line
                for line in result.stdout.splitlines()
                if re.match(r"^  0x[0-9a-f]{8}  [@#+. ]+$", line)
            ]
            self.assertLessEqual(len(map_lines), 3)

    def test_main_in_process_maps_and_closes_input(self):
        with tempfile.TemporaryDirectory() as temp:
            sample = Path(temp) / "sample.bin"
            sample.write_bytes(b"hello firmware\x00" * 200)
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = fwstrings.main(
                    [str(sample), "--json", "-", "--quiet", "--block-size", "64"]
                )
            self.assertEqual(rc, 0, stderr.getvalue())
            report = json.loads(stdout.getvalue())
            self.assertEqual(report["size"], len(b"hello firmware\x00" * 200))
            self.assertEqual(report["format"]["kind"], "raw")
            # The mmap must be closed before main returns; otherwise Windows
            # refuses to delete the input file.
            sample.unlink()

    def test_main_in_process_empty_file(self):
        with tempfile.TemporaryDirectory() as temp:
            sample = Path(temp) / "empty.bin"
            sample.write_bytes(b"")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = fwstrings.main([str(sample), "--json", "-", "--quiet"])
            self.assertEqual(rc, 0, stderr.getvalue())
            report = json.loads(stdout.getvalue())
            self.assertEqual(report["size"], 0)
            self.assertEqual(report["entropy"]["blocks"], [])
            sample.unlink()

    def test_main_in_process_errors_are_clean(self):
        with tempfile.TemporaryDirectory() as temp:
            sample = Path(temp) / "sample.bin"
            original = b"hello firmware\x00"
            sample.write_bytes(original)
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = fwstrings.main(
                    [str(sample), "--json", str(sample), "--quiet"]
                )
            self.assertEqual(rc, 2)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("must not overwrite the input file", stderr.getvalue())
            self.assertEqual(sample.read_bytes(), original)

            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = fwstrings.main([str(sample), "--encodings", "ebcdic", "--quiet"])
            self.assertEqual(rc, 2)
            self.assertIn("unknown encoding", stderr.getvalue())

            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = fwstrings.main(
                    [str(sample), "--json", str(Path(temp) / "missing" / "x.json"), "--quiet"]
                )
            self.assertEqual(rc, 2)
            self.assertIn("error:", stderr.getvalue())
            sample.unlink()

    @unittest.skipUnless(
        os.name == "posix" and os.path.exists("/dev/stdin"),
        "POSIX /dev/stdin required",
    )
    def test_pipe_input_via_dev_stdin_is_not_empty(self):
        payload = b"hello firmware from a pipe\x00" * 4
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "/dev/stdin", "--json", "-", "--quiet"],
            input=payload,
            capture_output=True,
            cwd=str(ROOT),
        )
        self.assertEqual(
            result.returncode, 0, result.stderr.decode("utf-8", "replace")
        )
        report = json.loads(result.stdout.decode("utf-8"))
        self.assertEqual(report["size"], len(payload))
        self.assertEqual(
            report["sha256"], hashlib.sha256(payload).hexdigest()
        )
        self.assertTrue(
            any(
                "hello firmware from a pipe" in hit["text"]
                for hit in report["strings"]["ascii"]
            )
        )

    @unittest.skipUnless(
        os.name == "posix" and os.path.exists("/dev/null"),
        "POSIX /dev/null required",
    )
    def test_output_to_dev_null_does_not_replace_device(self):
        with tempfile.TemporaryDirectory() as temp:
            sample = Path(temp) / "sample.bin"
            sample.write_bytes(b"hello firmware\x00")
            for option in ("--json", "--txt"):
                with self.subTest(option=option):
                    result = run_cli(sample, option, "/dev/null", "--quiet")
                    self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(stat.S_ISCHR(os.stat("/dev/null").st_mode))

    @unittest.skipUnless(
        os.name == "posix" and os.path.exists("/dev/stdout"),
        "POSIX /dev/stdout required",
    )
    def test_output_to_dev_stdout_keeps_stdout_target(self):
        with tempfile.TemporaryDirectory() as temp:
            sample = Path(temp) / "sample.bin"
            payload = b"hello firmware stdout\x00"
            sample.write_bytes(payload)
            before = os.stat("/dev/stdout").st_mode
            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    str(sample),
                    "--json",
                    "/dev/stdout",
                    "--quiet",
                ],
                capture_output=True,
                cwd=str(ROOT),
            )
            self.assertEqual(
                result.returncode, 0, result.stderr.decode("utf-8", "replace")
            )
            report = json.loads(result.stdout.decode("utf-8"))
            self.assertEqual(report["size"], len(payload))
            after = os.stat("/dev/stdout").st_mode
            self.assertEqual(stat.S_IFMT(before), stat.S_IFMT(after))
            if not stat.S_ISREG(before):
                self.assertFalse(stat.S_ISREG(after))

    def test_output_symlink_target_is_preserved(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            sample = folder / "sample.bin"
            sample.write_bytes(b"hello firmware\x00")
            target = folder / "target.json"
            link = folder / "link.json"
            target.write_text("old", encoding="utf-8")
            if os.name == "posix":
                os.chmod(target, 0o640)
            try:
                os.symlink(target.name, link)
            except (OSError, NotImplementedError) as exc:
                self.skipTest("symlinks unavailable: %s" % exc)
            result = run_cli(sample, "--json", str(link), "--quiet")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(os.path.islink(link))
            report = json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(report["size"], len(b"hello firmware\x00"))
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o640)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions required")
    def test_output_preserves_existing_file_mode(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            sample = folder / "sample.bin"
            sample.write_bytes(b"hello firmware\x00")
            target = folder / "out.txt"
            target.write_text("old", encoding="utf-8")
            os.chmod(target, 0o644)
            result = run_cli(sample, "--txt", str(target), "--quiet")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o644)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO required")
    def test_output_to_fifo_writes_through(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            sample = folder / "sample.bin"
            sample.write_bytes(b"hello firmware\x00")
            fifo = folder / "out.fifo"
            os.mkfifo(fifo)
            received = []

            def read_fifo():
                with open(fifo, "r", encoding="utf-8") as handle:
                    received.append(handle.read())

            reader = threading.Thread(target=read_fifo, daemon=True)
            reader.start()
            try:
                result = run_cli(sample, "--txt", str(fifo), "--quiet")
            finally:
                reader.join(timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(stat.S_ISFIFO(os.stat(fifo).st_mode))
            self.assertTrue(received)
            self.assertIn("hello firmware", received[0])

    def test_outputs_with_surrogate_file_name_are_safe(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            json_path = folder / "report.json"
            txt_path = folder / "strings.txt"
            args = make_args(json=str(json_path), txt=str(txt_path))
            report = fwstrings.build_report(
                "bad\udcff.bin", b"hello firmware\x00", args, ["ascii"]
            )
            self.assertIsNone(fwstrings._write_outputs(args, report))
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertTrue(parsed["file"].endswith("bad\udcff.bin"))
            self.assertIn("bad", txt_path.read_text(encoding="utf-8"))
            self.assertEqual(list(folder.glob(".fwstrings-*.tmp")), [])

    def test_unicode_path_survives_ascii_stdio_setting(self):
        with tempfile.TemporaryDirectory() as temp:
            sample = Path(temp) / "тест.bin"
            sample.write_bytes(b"hello fw\x00")
            env = {"PYTHONIOENCODING": "ascii"}
            result = run_cli(
                sample, "--no-color", "--strings-limit", "2", env=env
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("тест.bin", result.stdout)
            self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()

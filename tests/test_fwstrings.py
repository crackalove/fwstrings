import json
import struct
import sys
import unittest
from argparse import Namespace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import fwstrings


def make_elf(machine=0x28):
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 1  # 32-bit
    header[5] = 1  # little-endian
    header[6] = 1
    struct.pack_into("<H", header, 18, machine)
    return bytes(header)


def make_pe(machine=0x8664):
    data = bytearray(0x100)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, machine)
    return bytes(data)


class FormatTests(unittest.TestCase):
    def test_elf_arm(self):
        fmt = fwstrings.detect_format(make_elf(0x28))
        self.assertEqual(fmt.kind, "elf")
        self.assertEqual(fmt.arch, "ARM")
        self.assertEqual(fmt.bits, 32)
        self.assertEqual(fmt.endian, "little")

    def test_pe_x64(self):
        fmt = fwstrings.detect_format(make_pe(0x8664))
        self.assertEqual(fmt.kind, "pe")
        self.assertEqual(fmt.arch, "x86-64")
        self.assertEqual(fmt.bits, 64)

    def test_raw(self):
        fmt = fwstrings.detect_format(b"\x00" * 128)
        self.assertEqual(fmt.kind, "raw")

    def test_format_header_wins_for_arch(self):
        fmt = fwstrings.detect_format(make_elf(0xB7))
        arch = fwstrings.detect_arch(make_elf(0xB7), fmt)
        self.assertEqual(arch["best"]["name"], "AArch64")
        self.assertIn("format header", arch["best"]["confidence"])


class ArchHeuristicTests(unittest.TestCase):
    def test_cortex_m_vector_table(self):
        data = struct.pack("<II", 0x20005000, 0x080001C1) + b"\x00" * 64
        fmt = fwstrings.detect_format(data)
        arch = fwstrings.detect_arch(data, fmt)
        self.assertIsNotNone(arch["best"])
        self.assertEqual(arch["best"]["name"], "ARM Cortex-M")
        self.assertGreaterEqual(arch["best"]["score"], 6)

    def test_aarch64_prologue(self):
        data = bytes.fromhex("fd7bbfa9d503201fc0035fd6")
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNotNone(arch["best"])
        self.assertEqual(arch["best"]["name"], "AArch64")

    def test_x86_prologue(self):
        data = b"\x55\x48\x89\xe5\x48\x83\xec\x20\xcc\xcc\xcc"
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNotNone(arch["best"])
        self.assertEqual(arch["best"]["name"], "x86 / x86-64")

    def test_mips_prologue(self):
        data = struct.pack(">II", 0x27BDFFE0, 0xAFBF001C)
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNotNone(arch["best"])
        self.assertIn("MIPS", arch["best"]["name"])

    def test_riscv_prologue(self):
        data = struct.pack("<III", 0xFF010113, 0x00112023, 0x00008067)
        arch = fwstrings.detect_arch(data, fwstrings.detect_format(data))
        self.assertIsNotNone(arch["best"])
        self.assertIn("RISC-V", arch["best"]["name"])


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

    def test_utf16le_odd_aligned_after_single_binary_byte(self):
        data = b"A" + "hello".encode("utf-16le") + b"\x00\x00"
        hits = fwstrings.extract_strings(data, 4, ["utf16le"], 100)["utf16le"]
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


class CarveTests(unittest.TestCase):
    def test_gzip_at_offset(self):
        data = b"\x00" * 100 + b"\x1f\x8b\x08" + b"payload"
        hits = fwstrings.carve_signatures(data)
        self.assertTrue(any(hit["offset"] == 100 and hit["type"] == "gzip" for hit in hits))

    def test_header_not_reported_as_embedded(self):
        data = b"\x1f\x8b\x08" + b"\x00" * 64
        hits = fwstrings.carve_signatures(data)
        self.assertFalse(any(hit["offset"] == 0 for hit in hits))


class ReportTests(unittest.TestCase):
    def test_json_roundtrip(self):
        data = struct.pack("<II", 0x20005000, 0x080001C1) + b"\x00" * 64
        data += b"hello firmware\x00"
        data += b"\x1f\x8b\x08" + b"\x00" * 16
        args = Namespace(min_len=4, max_strings=100, unique=False, block_size=64)
        report = fwstrings.build_report("sample.bin", data, args, ["ascii"])
        encoded = json.dumps(report)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["tool"], "fwstrings")
        self.assertEqual(decoded["format"]["kind"], "raw")
        self.assertEqual(decoded["arch"]["best"]["name"], "ARM Cortex-M")
        self.assertGreater(decoded["size"], 0)
        self.assertIn("strings", decoded)
        self.assertIn("entropy", decoded)
        self.assertIn("embedded", decoded)

    def test_empty_file(self):
        args = Namespace(min_len=4, max_strings=100, unique=False, block_size=64)
        report = fwstrings.build_report("empty.bin", b"", args, ["ascii"])
        self.assertEqual(report["size"], 0)
        self.assertEqual(report["strings"]["ascii"], [])
        self.assertEqual(report["entropy"]["blocks"], [])

    def test_parse_encodings(self):
        self.assertEqual(fwstrings.parse_encodings("utf16le,ascii"), ["ascii", "utf16le"])
        with self.assertRaises(ValueError):
            fwstrings.parse_encodings("ebcdic")


if __name__ == "__main__":
    unittest.main()

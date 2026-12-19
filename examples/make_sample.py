#!/usr/bin/env python3
"""Generate the deterministic synthetic firmware used in the README example.

Usage:
    python examples/make_sample.py [output.bin]
"""

import random
import struct
import sys
from pathlib import Path

BLOCK_SIZE = 1024


def pad(payload: bytes, fill: bytes = b"\x00") -> bytes:
    data = bytearray(payload)
    if len(data) < BLOCK_SIZE:
        data += fill * (BLOCK_SIZE - len(data))
    return bytes(data[:BLOCK_SIZE])


def build_sample() -> bytes:
    rng = random.Random(11)
    blocks = []

    head = bytearray()
    handlers = [0x08000201, 0x08000211] + [0] * 12
    head += struct.pack("<16I", 0x20005000, 0x080001C1, *handlers)
    head += b"\x00\xb5\x10\xb5\x2d\xe9\xf0\xb5"
    head += b"STM32F407 firmware v1.2.3\x00build: 2026-12-19T10:42:00Z\x00"
    head += b"http://example.com/ota/latest\x00AT+CGMR\r\n\x00"
    head += b"ota: signature check failed\x00"
    head += b"bootloader: 0x08000000, app: 0x08010000\x00"
    head += b"\x00"
    if len(head) & 1:
        head += b"\x00"
    head += "OTA image v1.2.3".encode("utf-16le") + b"\x00\x00"
    blocks.append(pad(bytes(head)))

    config = bytearray()
    for i in range(18):
        config += b"cfg[%02d] = 0x%08x  ; ota_slot=%d\x00" % (i, 0x20001000 + i * 4, i % 2)
    blocks.append(pad(bytes(config)))

    zero_padding = b"\x00" * BLOCK_SIZE
    blocks.append(zero_padding)  # zero padding
    # gzip header with clean flags and a valid fixed-Huffman deflate start,
    # followed by incompressible payload bytes.
    gzip_head = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00"
    blocks.append(gzip_head + rng.randbytes(BLOCK_SIZE - len(gzip_head)))
    blocks.append(rng.randbytes(BLOCK_SIZE))  # packed / encrypted data
    blocks.append(rng.randbytes(BLOCK_SIZE))
    blocks.append(pad(b"\x00\xb5\x04\x20\x01\x68\x02\x49" * 128))  # code-like block
    blocks.append(zero_padding)

    urls = bytearray()
    for i in range(24):
        urls += b"ota_url=https://fw.example.com/v%d/%%s.bin\x00" % (i + 1)
    blocks.append(pad(bytes(urls)))

    blocks.append(rng.randbytes(BLOCK_SIZE))
    blocks.append(zero_padding)
    blocks.append(pad(b"\xde\xad\xbe\xef" * 256))  # repeating pattern, low entropy
    blocks.append(pad(b"ARM Cortex-M4, FPU, 168 MHz\x00" * 34))
    blocks.append(rng.randbytes(BLOCK_SIZE))
    blocks.append(rng.randbytes(BLOCK_SIZE))
    blocks.append(zero_padding)

    return b"".join(blocks)


def main() -> int:
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "sample_fw.bin")
    data = build_sample()
    target.write_bytes(data)
    print("wrote %s (%d bytes)" % (target, len(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

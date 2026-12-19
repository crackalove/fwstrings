# fwstrings

**Zero-dependency firmware triage CLI** — string extraction, entropy map, container signatures and CPU architecture heuristics for raw firmware images.

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Platform](https://img.shields.io/badge/platform-windows%20%7C%20linux%20%7C%20macos-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)

[English](#english) · [Русский](#русский)

---

## English

`fwstrings` is a single-file Python tool for the first five minutes with a firmware dump. Point it at a file and it tells you what the header looks like, where strings live, which blocks are compressed or encrypted, what embedded containers are inside, and which CPU the raw image probably targets — with the evidence behind that guess.

No radare2, no IDA, no pip dependencies. Python 3.9+ standard library only.

### What it does

- **Strings** — ASCII, UTF-16LE (default) and optional UTF-16BE, with file offsets, minimum length, deduplication and limits
- **Entropy map** — Shannon entropy per block rendered as an ASCII heat strip (`@` high, `#` dense, `+` mixed, `.` low, space sparse)
- **Format detection** — ELF, PE, Mach-O, U-Boot uImage, DTB, SquashFS, CramFS, UBI, Android boot image, gzip/xz/zstd/lz4/bzip2, ZIP/7z/RAR, tar, ISO 9660, PNG/JPEG/PDF/SQLite
- **Embedded signature carving** — finds container magics at non-zero offsets (gzip, xz, zstd, squashfs, uImage, DTB, Android boot, TRX, archives, ...)
- **CPU heuristics for raw images** — ARM / Cortex-M vector tables, AArch64 opcodes, MIPS, x86/x86-64 prologues, PowerPC, RISC-V, each with a score and the evidence used
- **Machine-readable output** — full JSON report (`--json`) and plain-text string list (`--txt`)

For ELF, PE, Mach-O and uImage the architecture comes from the format header. Everything else is a heuristic guess with a visible score.

### Quick start

```bash
git clone https://github.com/crackalove/fwstrings.git
cd fwstrings

python fwstrings.py firmware.bin
```

Optional install as a command:

```bash
pip install .
fwstrings firmware.bin
```

No third-party packages are required.

### Example

The sample image is generated deterministically by `python examples/make_sample.py sample_fw.bin` (16 KiB, synthetic STM32-style blob).

```text
$ python fwstrings.py sample_fw.bin --block-size 1024 --unique --strings-limit 8

fwstrings 1.0.0
==========================================================

File      : sample_fw.bin
Size      : 16,384 bytes
SHA-256   : dcf7d294505137b4f8519166bb0aec457d4cb2dc950b2289c20475120be94f11
Format    : raw binary (no known container header)
CPU guess : ARM Cortex-M  (score 6, medium)
            - vector table: SP=0x20005000, reset=0x080001c1
            other candidates: ARM 4

Entropy   : mean 4.12 / 8.00, max 7.84 @ 0x00000c00
            high-entropy blocks: 37.5% (block size 1024)
  map (@ high, # dense, + mixed, . low, space sparse):
  0x00000000   . @@@. .@  .@@

Embedded signatures (1):
  0x00000c00  gzip

Strings   : 102 found (min length 4, unique=yes)
  0x00000010  ascii   STM32F407 firmware v1.2.3
  0x0000002a  ascii   build: 2026-12-19T10:42:00Z
  0x00000046  ascii   http://example.com/ota/latest
  0x00000064  ascii   AT+CGMR
  0x0000006e  ascii   ota: signature check failed
  0x0000008a  ascii   bootloader: 0x08000000, app: 0x08010000
  0x000000b3  utf16le OTA image v1.2.3
  0x00000400  ascii   cfg[00] = 0x20001000  ; ota_slot=0
  ... 94 more (use --strings-limit or --txt)
```

### Usage

```text
fwstrings [options] file
```

| Option | Default | Description |
| --- | --- | --- |
| `--min-len N` | `4` | Minimum string length |
| `--encodings LIST` | `ascii,utf16le` | Comma-separated: `ascii`, `utf16le`, `utf16be` |
| `--unique` | off | Deduplicate strings, keeping the first offset |
| `--max-strings N` | `5000` | Max strings extracted per encoding |
| `--strings-limit N` | `40` | Strings shown in the console report |
| `--block-size N` | `4096` | Entropy block size in bytes |
| `--map-width N` | `72` | Entropy map characters per row |
| `--json PATH` | — | Write JSON report; `-` for stdout |
| `--txt PATH` | — | Write plain-text string list; `-` for stdout |
| `--no-color` | off | Disable ANSI colors |
| `--quiet` | off | Suppress the console report |
| `--version` | — | Print version |

Useful combinations:

```bash
# full JSON + string dump
python fwstrings.py firmware.bin --json report.json --txt strings.txt

# JSON straight into jq
python fwstrings.py firmware.bin --json - --quiet | jq '.arch.best, .embedded'

# longer UTF-16BE strings, 8 KiB entropy blocks
python fwstrings.py firmware.bin --encodings ascii,utf16le,utf16be --min-len 6 --block-size 8192
```

### JSON shape

```json
{
  "tool": "fwstrings",
  "version": "1.0.0",
  "file": "/abs/path/firmware.bin",
  "size": 16384,
  "sha256": "...",
  "format": { "kind": "raw", "label": "...", "bits": null, "endian": null, "arch": null, "detail": "" },
  "arch": {
    "best": { "name": "ARM Cortex-M", "score": 6, "confidence": "medium", "evidence": ["..."] },
    "candidates": []
  },
  "strings": { "ascii": [{ "offset": 16, "text": "..." }], "utf16le": [] },
  "entropy": {
    "mean": 4.11, "max": 7.83, "max_offset": 5120, "high_pct": 37.5,
    "blocks": [{ "offset": 0, "size": 1024, "entropy": 2.98, "class": "low" }]
  },
  "embedded": [{ "offset": 3072, "type": "gzip" }]
}
```

### How the architecture guess works

For raw images `fwstrings` scores a handful of well-known header patterns instead of disassembling:

- **ARM / Cortex-M** — first vector-table words look like a RAM stack pointer and an odd (Thumb) flash reset address; Thumb prologue bytes; ARM branch opcodes
- **AArch64** — common prologue/return/NOP opcodes in little-endian words
- **MIPS** — `addiu sp,sp,imm`, `sw ra`, `lui gp`, `jr ra` in both endiannesses
- **x86 / x86-64** — frame prologues, `sub rsp,imm`, `int3` padding
- **PowerPC** — `stwu r1`, `mflr r0`, `blr` in big-endian words
- **RISC-V** — `addi sp,sp,imm`, stack stores, `ret`, `nop`

Each hit adds points, the result is reported as `high` / `medium` / `low` with the evidence. A raw encrypted blob will score nothing and report `unknown` — that is intentional. The tool is a triage aid, not a replacement for a disassembler.

### Tests

```bash
python -m unittest discover -s tests -v
```

24 unit tests cover format detection, arch heuristics, string extraction (including UTF-16 boundary edge cases), entropy, carving and JSON round-trip.

### Limitations

- UTF-16 extraction is limited to the printable ASCII range (no Cyrillic/CJK decoding)
- Entropy is per fixed-size block; small compressed chunks inside a larger block may be averaged out — lower `--block-size` to see them
- Signature carving reports candidates; a four-byte magic in random data is not proof of a container
- Architecture heuristics are not a disassembler and can be fooled by crafted data

### License

MIT — see [LICENSE](LICENSE).

---

## Русский

`fwstrings` — однофайловая Python-утилита для первичного разбора прошивок и сырых бинарей. Без зависимостей: только стандартная библиотека Python 3.9+.

Что умеет:

- **Строки** — ASCII, UTF-16LE (по умолчанию) и опционально UTF-16BE, с файловыми смещениями, минимальной длиной, дедупликацией и лимитами
- **Карта энтропии** — энтропия Шеннона по блокам в виде ASCII-полосы (`@` высокая, `#` плотная, `+` смешанная, `.` низкая, пробел — разреженная)
- **Определение формата** — ELF, PE, Mach-O, U-Boot uImage, DTB, SquashFS, CramFS, UBI, Android boot image, gzip/xz/zstd/lz4/bzip2, ZIP/7z/RAR, tar, ISO 9660, PNG/JPEG/PDF/SQLite
- **Поиск встроенных сигнатур** — магические заголовки контейнеров по ненулевым смещениям
- **Эвристики CPU для сырых образов** — ARM / Cortex-M (векторная таблица), AArch64, MIPS, x86/x86-64, PowerPC, RISC-V; у каждой догадки есть балл и обоснование
- **Машиночитаемый вывод** — полный JSON (`--json`) и текстовый список строк (`--txt`)

Для ELF, PE, Mach-O и uImage архитектура берётся из заголовка формата. Всё остальное — эвристика с видимым баллом.

### Быстрый старт

```bash
git clone https://github.com/crackalove/fwstrings.git
cd fwstrings

python fwstrings.py firmware.bin
```

Опциональная установка как команды:

```bash
pip install .
fwstrings firmware.bin
```

### Пример

Образец из примера генерируется детерминированно: `python examples/make_sample.py sample_fw.bin` (16 КБ, синтетический STM32-подобный образ).

```text
$ python fwstrings.py sample_fw.bin --block-size 1024 --unique --strings-limit 8

fwstrings 1.0.0
==========================================================

File      : sample_fw.bin
Size      : 16,384 bytes
SHA-256   : dcf7d294505137b4f8519166bb0aec457d4cb2dc950b2289c20475120be94f11
Format    : raw binary (no known container header)
CPU guess : ARM Cortex-M  (score 6, medium)
            - vector table: SP=0x20005000, reset=0x080001c1
            other candidates: ARM 4

Entropy   : mean 4.12 / 8.00, max 7.84 @ 0x00000c00
            high-entropy blocks: 37.5% (block size 1024)
  map (@ high, # dense, + mixed, . low, space sparse):
  0x00000000   . @@@. .@  .@@

Embedded signatures (1):
  0x00000c00  gzip

Strings   : 102 found (min length 4, unique=yes)
  0x00000010  ascii   STM32F407 firmware v1.2.3
  0x0000002a  ascii   build: 2026-12-19T10:42:00Z
  0x00000046  ascii   http://example.com/ota/latest
  0x00000064  ascii   AT+CGMR
  0x0000006e  ascii   ota: signature check failed
  0x0000008a  ascii   bootloader: 0x08000000, app: 0x08010000
  0x000000b3  utf16le OTA image v1.2.3
  0x00000400  ascii   cfg[00] = 0x20001000  ; ota_slot=0
  ... 94 more (use --strings-limit or --txt)
```

### Полезные команды

```bash
# JSON-отчёт и текстовый дамп строк
python fwstrings.py firmware.bin --json report.json --txt strings.txt

# JSON в stdout для jq
python fwstrings.py firmware.bin --json - --quiet | jq '.arch.best, .embedded'

# длинные строки включая UTF-16BE, блоки энтропии по 8 КБ
python fwstrings.py firmware.bin --encodings ascii,utf16le,utf16be --min-len 6 --block-size 8192
```

### Тесты

```bash
python -m unittest discover -s tests -v
```

### Ограничения

- UTF-16 ищется только в диапазоне печатного ASCII (кириллица/CJK не декодируются)
- Энтропия считается по фиксированным блокам; мелкий сжатый кусок внутри большого блока может усредниться — уменьшайте `--block-size`
- Карвинг сигнатур показывает кандидатов: четырёхбайтовая магия в случайных данных не доказывает контейнер
- Эвристики архитектуры — не дизассемблер и могут ошибаться на специально сформированных данных

### Лицензия

MIT — см. [LICENSE](LICENSE).

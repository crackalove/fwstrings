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

- **Strings** — ASCII, UTF-16LE (default; even file offsets only) and optional UTF-16BE, with file offsets, minimum length (1..65536), deduplication and limits. When `--max-strings` is hit, the truncation is flagged in JSON (`strings_truncated` and top-level `truncated`) and in the console header.
- **Entropy map** — Shannon entropy per block rendered as an ASCII heat strip (`@` high, `#` dense, `+` mixed, `.` low, space sparse). Thresholds are normalized to the expected entropy of uniform data at the chosen block size; the block size is auto-raised to keep at most 65,536 blocks, and an incomplete trailing block is excluded from `mean`/`max`/`high_pct` (kept in JSON with `"partial": true`).
- **Format detection with header validation** — ELF (LE/BE, 32/64-bit), PE (optional-header bounds), Mach-O (thin and fat/universal with architecture list), U-Boot uImage (architecture, payload bounds, header/data CRC), DTB (`totalsize` bounds), SquashFS, CramFS, UBI, Android boot image, gzip/xz/zstd/lz4/bzip2, ZIP/7z/RAR, tar, ISO 9660, PNG/JPEG/PDF/SQLite. Every format carries a `status` of `ok`, `truncated` or `suspect`.
- **Embedded signature carving** — finds container magics at non-zero offsets from the same shared signature table as detection, with cheap structural validators (gzip flags, bzip2 block magic, JPEG marker, ZIP version, tar magic/version/header checksum, uImage CRC, DTB totalsize, ...).
- **CPU heuristics for raw images** — ARM Cortex-M vector-table structure, ARM AL-condition branches / `ldr pc`, AArch64 opcodes, MIPS stack frames, x86/x86-64 prologues, PowerPC, RISC-V, each with a score and the evidence used.
- **Machine-readable output** — full JSON report (`--json`) and plain-text string list (`--txt`).

For ELF, PE, Mach-O and uImage the architecture comes from the format header when `status` is `ok`. A truncated or suspect header keeps the header's apparent architecture but reports `low (header inconsistent)` with an explanatory note. Everything else is a heuristic guess with a visible score.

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

fwstrings 1.1.0
==========================================================

File      : sample_fw.bin
Size      : 16,384 bytes
SHA-256   : 18d1607c973baf8115de7ad0c59f0a9bf1c247dc24423d43e6dc6826c6b23844
Format    : raw binary (no known container header)

CPU guess : ARM Cortex-M  (score 6, medium)
            - RAM stack pointer: SP=0x20005000 (multiple of 8)
            - Thumb reset vector 0x080001c1, 14/14 zero or nearby odd handler entries
            other candidates: ARM 2

Entropy   : mean 4.12 / 8.00, max 7.83 @ 0x00000c00
            high-entropy blocks: 37.5% (block size 1024)
  map (@ high, # dense, + mixed, . low, space sparse):
  0x00000000   . @@@. .@  .@@ 

Embedded signatures (1):
  0x00000c00  gzip

Strings   : 103 found (min length 4, unique=yes)
  0x00000048  ascii   STM32F407 firmware v1.2.3
  0x00000062  ascii   build: 2026-12-19T10:42:00Z
  0x0000007e  ascii   http://example.com/ota/latest
  0x0000009c  ascii   AT+CGMR
  0x000000a6  ascii   ota: signature check failed
  0x000000c2  ascii   bootloader: 0x08000000, app: 0x08010000
  0x000000ec  utf16le OTA image v1.2.3
  0x00000400  ascii   cfg[00] = 0x20001000  ; ota_slot=0
  ... 95 more (use --strings-limit or --txt)
```

### Usage

```text
fwstrings [options] file
```

| Option | Default | Description |
| --- | --- | --- |
| `--min-len N` | `4` | Minimum string length, `1..65536` |
| `--encodings LIST` | `ascii,utf16le` | Comma-separated: `ascii`, `utf16le`, `utf16be` |
| `--unique` | off | Deduplicate strings, keeping the first offset (duplicates do not consume `--max-strings`) |
| `--utf16-any-offset` | off | Accept UTF-16 strings at any byte offset (default: even offsets only, plus matches realigned from a preceding ASCII string) |
| `--max-strings N` | `5000` | Max strings extracted per encoding; hitting it sets `strings_truncated` |
| `--strings-limit N` | `40` | Strings shown in the console report |
| `--block-size N` | `4096` | Entropy block size in bytes, min `16`; auto-raised when needed to cap the report at 65,536 blocks |
| `--map-width N` | `72` | Entropy map characters per row |
| `--json PATH` | — | Write JSON report; `-` for stdout |
| `--txt PATH` | — | Write plain-text string list; `-` for stdout |
| `--no-color` | off | Disable ANSI colors |
| `--quiet` | off | Suppress the console report |
| `--version` | — | Print version |

`--json` and `--txt` cannot point at the same file (including via hardlink or symlink), neither output may point at the input file, and they cannot both use `-`. On any collision the command exits with code 2 before writing anything.

Useful combinations:

```bash
# full JSON + string dump
python fwstrings.py firmware.bin --json report.json --txt strings.txt

# JSON straight into jq
python fwstrings.py firmware.bin --json - --quiet | jq '.arch.best, .embedded'

# longer UTF-16BE strings, 8 KiB entropy blocks
python fwstrings.py firmware.bin --encodings ascii,utf16le,utf16be --min-len 6 --block-size 8192

# accept UTF-16 strings at odd file offsets too
python fwstrings.py firmware.bin --encodings utf16le --utf16-any-offset
```

### JSON shape

Real output for `python fwstrings.py sample_fw.bin --block-size 16384 --max-strings 1 --unique --json - --quiet` (the `file` field is absolute; shortened to a placeholder here):

```json
{
  "tool": "fwstrings",
  "version": "1.1.0",
  "file": "/abs/path/sample_fw.bin",
  "size": 16384,
  "sha256": "18d1607c973baf8115de7ad0c59f0a9bf1c247dc24423d43e6dc6826c6b23844",
  "format": {
    "kind": "raw",
    "label": "raw binary (no known container header)",
    "bits": null,
    "endian": null,
    "arch": null,
    "detail": "",
    "status": "ok"
  },
  "arch": {
    "best": {
      "name": "ARM Cortex-M",
      "score": 6,
      "confidence": "medium",
      "evidence": [
        "RAM stack pointer: SP=0x20005000 (multiple of 8)",
        "Thumb reset vector 0x080001c1, 14/14 zero or nearby odd handler entries"
      ]
    },
    "candidates": [
      {
        "name": "ARM Cortex-M",
        "score": 6,
        "confidence": "medium",
        "evidence": [
          "RAM stack pointer: SP=0x20005000 (multiple of 8)",
          "Thumb reset vector 0x080001c1, 14/14 zero or nearby odd handler entries"
        ]
      },
      {
        "name": "ARM",
        "score": 2,
        "confidence": "low",
        "evidence": [
          "Thumb push prologue patterns (4 hits)"
        ]
      }
    ],
    "note": null
  },
  "strings": {
    "ascii": [
      {
        "offset": 72,
        "text": "STM32F407 firmware v1.2.3"
      }
    ],
    "utf16le": [
      {
        "offset": 236,
        "text": "OTA image v1.2.3"
      }
    ]
  },
  "strings_truncated": {
    "ascii": true,
    "utf16le": false
  },
  "truncated": true,
  "entropy": {
    "mean": 5.8132,
    "max": 5.8132,
    "max_offset": 0,
    "high_pct": 0.0,
    "blocks": [
      {
        "offset": 0,
        "size": 16384,
        "entropy": 5.8132,
        "class": "mixed",
        "partial": false
      }
    ],
    "block_size": 16384,
    "requested_block_size": 16384,
    "block_size_adjusted": false,
    "complete_blocks": 1,
    "partial_blocks": 0
  },
  "embedded": [
    {
      "offset": 3072,
      "type": "gzip"
    }
  ]
}
```

Further JSON notes: `format.status` is `ok`, `truncated` or `suspect`; `arch.note` explains skipped or inconsistent headers; `strings_truncated` maps each encoding to a boolean and `truncated` is true when any encoding hit `--max-strings`; `entropy.blocks[].partial` marks an incomplete trailing block; `entropy.requested_block_size` and `entropy.block_size_adjusted` record auto-enlargement.

### How the architecture guess works

For raw images `fwstrings` scores known header/prologue patterns in the first 4 KiB after skipping leading `0x00`/`0xFF` padding instead of disassembling:

- **ARM / Cortex-M** — structural vector table: SP in RAM (`0x10000000..0x3ffffff8`, multiple of 8), odd Thumb reset vector and at least 4/14 handlers that are zero or odd addresses near reset; dense AL-condition `B`/`BL` branches; `ldr pc,[pc,#imm]`; Thumb push/pop prologue byte patterns
- **AArch64** — common prologue/return/NOP opcodes in little-endian words
- **MIPS** — `addiu sp,sp,imm` near `sw ra` / `lui gp` / `jr ra`, in both endiannesses
- **x86 / x86-64** — frame prologues, `sub rsp,imm`, multi-byte NOPs, `int3` padding; width-neutral-only matches are reported as `x86/x86-64 (width unknown)`
- **PowerPC** — `stwu r1`, `mflr r0`, `blr` in big-endian words
- **RISC-V** — `addi sp,sp,imm`, stack stores, `ret`, `nop`

Each matching rule type adds points, the result is reported as `high` / `medium` / `low` with the evidence. Single-rule candidates and weak-only candidates (such as `int3` padding) are capped at score 2 and cannot become `best`; `medium`/`high` need at least two distinct rule types. The best guess needs a minimum score of 4. A raw encrypted blob will score nothing and report `unknown` — that is intentional. The tool is a triage aid, not a replacement for a disassembler.

### Tests

```bash
python -m unittest discover -s tests -v
```

89 unit tests cover format detection and header validation (ELF, PE, Mach-O thin/fat, uImage CRC, DTB, tar), architecture heuristics and random-data false-positive regressions, string extraction (UTF-16 alignment/realignment, limits, dedup), entropy normalization/partial blocks/block cap, signature carving validators, JSON round-trip and CLI argument handling (including output/input collisions and hardlinks).

Static checks used by CI:

```bash
mypy --strict fwstrings.py
ruff check .
ruff check --select C901 --config 'lint.mccabe.max-complexity=10' fwstrings.py
```

### Limitations

- UTF-16 extraction is limited to the printable ASCII range (no Cyrillic/CJK decoding)
- UTF-16 matches are accepted only at even file offsets by default; odd-offset matches are treated as alignment noise unless the match realigns after a preceding ASCII string or `--utf16-any-offset` is passed. Realignment only applies to odd-offset regex matches, so an even-aligned UTF-16 string directly after printable ASCII is kept as UTF-16 instead of being trimmed
- Entropy thresholds are normalized per block size, so raw values near the cutoffs can shift slightly between block sizes; the entropy map uses the first 40 rows on the console (full blocks are always in JSON), and the block size is auto-raised for files above 65,536 blocks, which can average out small compressed regions
- An incomplete trailing entropy block is kept in JSON with `"partial": true` but excluded from `mean`, `max` and `high_pct`
- Architecture heuristics inspect only the first 4 KiB after leading padding (AArch64 rules are little-endian only); code beyond the window is missed, and crafted data can still fool the score
- Header validation rejects truncated/inconsistent headers, but a structurally valid header can still describe malicious or corrupt content
- Signature carving reports candidates that pass cheap structural validators; a four-byte magic in random data is not proof of a container, and carving skips matches whose validator returns `truncated`/`suspect`

### License

MIT — see [LICENSE](LICENSE).

---

## Русский

`fwstrings` — однофайловая Python-утилита для первичного разбора прошивок и сырых бинарей. Без зависимостей: только стандартная библиотека Python 3.9+.

Что умеет:

- **Строки** — ASCII, UTF-16LE (по умолчанию, только чётные смещения) и опционально UTF-16BE, с файловыми смещениями, минимальной длиной `1..65536`, дедупликацией и лимитами. При достижении `--max-strings` выставляется `strings_truncated` в JSON и пометка в заголовке консоли
- **Карта энтропии** — энтропия Шеннона по блокам в виде ASCII-полосы (`@` высокая, `#` плотная, `+` смешанная, `.` низкая, пробел — разреженная). Пороги нормируются на ожидаемую энтропию равномерных данных для размера блока; размер блока автоматически увеличивается, чтобы блоков было не больше 65 536; неполный хвостовой блок исключается из `mean`/`max`/`high_pct` (в JSON остаётся с `"partial": true`)
- **Определение формата с проверкой заголовков** — ELF (LE/BE, 32/64), PE (границы optional header), Mach-O (thin и fat/universal со списком архитектур), U-Boot uImage (архитектура, границы payload, CRC заголовка и данных), DTB (границы `totalsize`), SquashFS, CramFS, UBI, Android boot image, gzip/xz/zstd/lz4/bzip2, ZIP/7z/RAR, tar, ISO 9660, PNG/JPEG/PDF/SQLite. У каждого формата есть `status`: `ok`, `truncated` или `suspect`
- **Поиск встроенных сигнатур** — магические заголовки контейнеров по ненулевым смещениям из той же общей таблицы сигнатур, что и у определения формата, с дешёвыми структурными валидаторами (флаги gzip, block magic bzip2, маркер JPEG, версия ZIP, магия/версия/checksum заголовка tar, CRC uImage, totalsize DTB, ...)
- **Эвристики CPU для сырых образов** — структура векторной таблицы ARM Cortex-M, ARM-ветки с условием AL / `ldr pc`, опкоды AArch64, стековые прологи MIPS, прологи x86/x86-64, PowerPC, RISC-V; у каждой догадки есть балл и обоснование
- **Машиночитаемый вывод** — полный JSON (`--json`) и текстовый список строк (`--txt`)

Для ELF, PE, Mach-O и uImage архитектура берётся из заголовка формата, когда `status` равен `ok`. При усечённом или подозрительном заголовке архитектура из заголовка сохраняется, но уверенность становится `low (header inconsistent)` с поясняющей заметкой. Всё остальное — эвристика с видимым баллом.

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

Образец из примера генерируется детерминированно: `python examples/make_sample.py sample_fw.bin` (16 КБ, синтетический STM32-подобный образ). Пример вывода и JSON — в английской секции выше; команда для консольного примера:

```bash
python fwstrings.py sample_fw.bin --block-size 1024 --unique --strings-limit 8
```

### Полезные команды

```bash
# JSON-отчёт и текстовый дамп строк
python fwstrings.py firmware.bin --json report.json --txt strings.txt

# JSON в stdout для jq
python fwstrings.py firmware.bin --json - --quiet | jq '.arch.best, .embedded'

# длинные строки включая UTF-16BE, блоки энтропии по 8 КБ
python fwstrings.py firmware.bin --encodings ascii,utf16le,utf16be --min-len 6 --block-size 8192

# разрешить UTF-16 по нечётным смещениям
python fwstrings.py firmware.bin --encodings utf16le --utf16-any-offset
```

Основные опции (`--min-len`, `--encodings`, `--unique`, `--utf16-any-offset`, `--max-strings`, `--strings-limit`, `--block-size`, `--map-width`, `--json`, `--txt`, `--no-color`, `--quiet`, `--version`) и формат JSON описаны в таблице и примере выше. `--json` и `--txt` не могут указывать на один и тот же файл (в том числе через hardlink или symlink), ни один из них не может указывать на входной файл, и оба не могут использовать `-`. При любом совпадении команда завершается с кодом 2 до записи файлов.

### Тесты

```bash
python -m unittest discover -s tests -v
```

89 юнит-тестов покрывают определение форматов и проверку заголовков, эвристики архитектур и регрессии ложных срабатываний на случайных данных, извлечение строк (выравнивание/реалиньмент UTF-16, лимиты, дедупликация), нормировку энтропии/неполные блоки/лимит блоков, валидаторы карвинга, JSON и обработку аргументов CLI (включая совпадение выходных путей с входным файлом и hardlink).

### Ограничения

- UTF-16 ищется только в диапазоне печатного ASCII (кириллица/CJK не декодируются)
- UTF-16 по умолчанию принимается только на чётных файловых смещениях; совпадения на нечётных смещениях считаются шумом выравнивания, если только они не выровнены после предшествующей ASCII-строки или не передан `--utf16-any-offset`. Реалиньмент применяется только к совпадениям на нечётных смещениях, поэтому чётно выровненная строка UTF-16 сразу после печатного ASCII остаётся UTF-16 и не обрезается
- Пороги энтропии нормируются по размеру блока, поэтому сырые значения около границ могут немного смещаться между размерами блоков; на консоль выводится максимум 40 строк карты (полные блоки всегда в JSON), а для файлов больше 65 536 блоков размер блока автоматически увеличивается, что может усреднить мелкие сжатые участки
- Неполный хвостовой блок энтропии остаётся в JSON с `"partial": true`, но исключается из `mean`, `max` и `high_pct`
- Эвристики архитектуры смотрят только первые 4 КБ после ведущего паддинга (правила AArch64 — только little-endian); код дальше окна не виден, а специально сформированные данные всё ещё могут обмануть баллы
- Проверка заголовков отсекает усечённые/несогласованные заголовки, но структурно корректный заголовок всё ещё может описывать повреждённое содержимое
- Карвинг сигнатур показывает кандидатов, прошедших дешёвые структурные валидаторы; четырёхбайтовая магия в случайных данных не доказывает контейнер, а совпадения со статусом `truncated`/`suspect` пропускаются

### Лицензия

MIT — см. [LICENSE](LICENSE).

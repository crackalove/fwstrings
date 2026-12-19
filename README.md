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

- **Strings** — ASCII, UTF-16LE (default; even file offsets only) and optional UTF-16BE, with file offsets, minimum length (1..65536), deduplication and limits. Long UTF-16 runs are extracted intact with bounded regex stack memory. When `--max-strings` is hit, the truncation is flagged in JSON (`strings_truncated` and top-level `truncated`) and in the console header.
- **Entropy map** — Shannon entropy per block rendered as an ASCII heat strip (`@` high, `#` dense, `+` mixed, `.` low, space sparse). Thresholds are normalized to the expected entropy of uniform data at the block's actual size; the block size is auto-raised to keep at most 65,536 blocks. An incomplete trailing block is excluded from `mean`/`max`/`high_pct` when complete blocks exist (kept in JSON with `"partial": true`); if a file has no complete block, statistics are computed from the partial block using its actual size, flagged with `partial_included: true` and shown in the console map. The console map always covers the whole image: when the natural map exceeds `--map-rows` (default 40), blocks are grouped and each cell shows the maximum entropy of its group; full per-block data stays in JSON.
- **Format detection with header validation** — ELF (LE/BE, 32/64-bit, including AVR/Xtensa/MSP430), PE (optional-header bounds), Mach-O (thin, fat and fat64/universal with architecture list), U-Boot uImage (architecture, payload bounds, header/data CRC), DTB (`totalsize` bounds), SquashFS, CramFS, UBI, Android boot image, gzip/xz/zstd/lz4/bzip2, ZIP/7z/RAR, tar, ISO 9660, PNG/JPEG/PDF/SQLite. Every format carries a `status` of `ok`, `truncated` or `suspect`.
- **Embedded signature carving** — finds container magics at non-zero offsets from the same shared signature table as detection, with cheap structural validators (gzip flags and optional FEXTRA/FNAME/FCOMMENT/FHCRC fields, xz stream header CRC, zstd/LZ4 frame headers, bzip2 block or empty-stream magic, JPEG segment bounds and next marker, ZIP version, 7z/RAR markers, PNG IHDR minimum, PDF allowed version and header line terminator, SQLite header/page size, SquashFS major/block size, CramFS signature, UBI version, Android boot page size, TRX version, tar magic/version/header checksum, uImage CRC, DTB totalsize, ISO 9660 primary volume descriptor, ...). Truncated headers report `truncated` and are skipped by carving. When the per-type carve limit is reached, `embedded_truncated` is set in JSON and the console marks the list as truncated.
- **CPU heuristics for raw images** — ARM Cortex-M vector-table structure, ARM AL-condition branches / `ldr pc`, AArch64 opcodes, MIPS stack frames, x86/x86-64 prologues, PowerPC, RISC-V, each with a score and the evidence used. Up to 16 evenly spaced 4 KiB windows are sampled across non-padding content so code away from the start is not missed.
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

fwstrings 1.2.1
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
| `--utf16-any-offset` | off | Accept UTF-16 strings at any byte offset as-is (realignment disabled; default: even offsets only, plus odd-offset matches realigned from a preceding ASCII string) |
| `--max-strings N` | `5000` | Max strings extracted per encoding; hitting it sets `strings_truncated` |
| `--strings-limit N` | `40` | Strings shown in the console report |
| `--block-size N` | `4096` | Entropy block size in bytes, min `16`; auto-raised when needed to cap the report at 65,536 blocks |
| `--map-width N` | `72` | Entropy map characters per row |
| `--map-rows N` | `40` | Max console entropy map rows, `1..200`; extra blocks are grouped by maximum entropy so the map still covers the whole image |
| `--json PATH` | — | Write JSON report; `-` for stdout |
| `--txt PATH` | — | Write plain-text string list; `-` for stdout |
| `--no-color` | off | Disable ANSI colors |
| `--quiet` | off | Suppress the console report |
| `--version` | — | Print version |

`--json` and `--txt` cannot point at the same file (including via hardlink or symlink), neither output may point at the input file, and they cannot both use `-`. On any collision the command exits with code 2 before writing anything. Regular-file outputs (including symlink targets, which are resolved so the symlink itself is preserved) are staged next to the target, permissions are preserved from an existing target or taken from the process umask for a new one, and both are moved into place only after both were written successfully. Devices, FIFOs and other non-regular targets are written directly without being replaced. Input files are memory-mapped only when they are regular non-empty files; pipes, `/dev/stdin` and `/proc` streams are read directly.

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
  "version": "1.2.1",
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
          "Thumb push prologue patterns (4 hits)",
          "Thumb push prologue patterns (26 hits)",
          "Thumb push prologue patterns (119 hits)",
          "Thumb push prologue patterns (128 hits)",
          "Thumb push prologue patterns (51 hits)"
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
    "partial_blocks": 0,
    "partial_included": false
  },
  "embedded": [
    {
      "offset": 3072,
      "type": "gzip"
    }
  ],
  "embedded_truncated": false
}
```

Further JSON notes: `format.status` is `ok`, `truncated` or `suspect`; `arch.note` explains skipped or inconsistent headers; `strings_truncated` maps each encoding to a boolean and `truncated` is true when any encoding hit `--max-strings`; `entropy.blocks[].partial` marks an incomplete trailing block; `entropy.partial_included` is true when no complete block existed and statistics were computed from the partial block; `entropy.requested_block_size` and `entropy.block_size_adjusted` record auto-enlargement; `embedded_truncated` is true when any signature type hit the per-type carve limit.

### How the architecture guess works

For raw images `fwstrings` samples up to 16 evenly spaced 4 KiB windows across the non-padding span instead of disassembling. At least one full window is kept, so short prologues followed by zero padding are not hidden. When more than one window is sampled, a non-structural candidate must appear in at least two windows; structural vector-table detections (Cortex-M table, ARM branch/`ldr pc` vectors) are exempt because a vector table occurs once at the start of an image. Multi-window scores take the maximum per-window score instead of summing across windows, so repeated byte patterns cannot inflate a candidate above a structural detection, and eligible structural candidates are ranked first.

- **ARM / Cortex-M** — structural vector table: SP in RAM (`0x10000000..0x3ffffff8`, multiple of 8), odd Thumb reset vector and at least 4/14 handlers that are zero or odd addresses near reset; dense AL-condition `B`/`BL` branches; `ldr pc,[pc,#imm]`; Thumb push/pop prologue byte patterns
- **AArch64** — common prologue/return/NOP opcodes in little-endian words
- **MIPS** — `addiu sp,sp,imm` near `sw ra` / `lui gp` / `jr ra`, in both endiannesses
- **x86 / x86-64** — frame prologues, `sub rsp,imm`, multi-byte NOPs, `int3` padding; explicit 64-bit rules report `x86-64`, explicit 32-bit rules report `x86`, and width-neutral-only matches use the family name `x86 / x86-64`
- **PowerPC** — `stwu r1`, `mflr r0`, `blr` in big-endian words
- **RISC-V** — `addi sp,sp,imm`, stack stores, `ret`, `nop`

Each matching rule type adds points, the result is reported as `high` / `medium` / `low` with the evidence. Single non-structural rule candidates and weak-only candidates (such as `int3` padding) are capped at score 2 and cannot become `best`; structural vector-table rules (Cortex-M vector table, ARM AL-condition branches / `ldr pc`) are exempt. `medium`/`high` need at least two distinct rule types. The best guess needs a minimum score of 4. A raw encrypted blob will score nothing and report `unknown` — that is intentional. The tool is a triage aid, not a replacement for a disassembler.

### Tests

```bash
python -m unittest discover -s tests -v
```

129 unit tests cover format detection and header validation (ELF including AVR/Xtensa/MSP430, PE, Mach-O thin/fat/fat64, uImage CRC including zero-length payload, DTB, tar), architecture heuristics (RISC-V real stack-store encoding, Cortex-M vs multi-window Thumb noise) and random-data false-positive regressions, string extraction (UTF-16 any-offset/realignment/min_len, long-run stitching and bounded regex memory, limits, dedup), exact entropy calibration including 1–16 byte blocks/small-file partial statistics/map for partial-only files/one-byte files/block cap/map downsampling, signature carving validators (including real gzip/xz/sqlite/zip/tar containers, gzip optional fields, empty bzip2, PDF versions, strengthened JPEG, truncated headers and forged text magics), JSON round-trip and CLI argument handling (including output/input collisions, hardlinks, map rows, staged output writes, symlink/device/FIFO targets, permission preservation, pipe input, surrogate path encoding and in-process `main`/mmap lifecycle).

Static checks used by CI:

```bash
mypy --strict fwstrings.py
ruff check .
ruff check --select C901 --config 'lint.mccabe.max-complexity=10' fwstrings.py
```

### Limitations

- UTF-16 extraction is limited to the printable ASCII range (no Cyrillic/CJK decoding)
- UTF-16 matches are accepted only at even file offsets by default; odd-offset matches are treated as alignment noise unless the match realigns after a preceding ASCII string or `--utf16-any-offset` is passed. Realignment requires at least two printable ASCII characters before the swallowed byte, applies only to odd-offset regex matches, and is disabled by `--utf16-any-offset` (raw matches are reported as-is); an even-aligned UTF-16 string directly after printable ASCII is kept as UTF-16 instead of being trimmed. Because the heuristic infers alignment from surrounding bytes, an ASCII prefix ending in NUL can still merge with the first UTF-16 character on one parity and realign on the other (for example `b"hello\x00"` + UTF-16LE `world` reports `oworld` at offset 4, while the same construction shifted by one byte realigns to `world`); use `--utf16-any-offset` or check offsets when this matters
- Entropy thresholds are normalized per block size using exact expected uniform-byte entropy at calibrated sizes up to 4096 bytes and the closed-form approximation above that, so raw values near the cutoffs can still shift slightly between block sizes. Above `--map-rows` (default 40) the console map groups blocks by maximum entropy to cover the full image; full per-block data is always in JSON. The block size is auto-raised for files above 65,536 blocks, which can average out small compressed regions
- Input files are memory-mapped read-only in the CLI (empty files use an empty buffer), so the file is not copied into a Python bytes object; report structures still grow with the number of extracted strings and entropy blocks (each block is kept in JSON)
- An incomplete trailing entropy block is kept in JSON with `"partial": true`. It is excluded from `mean`, `max` and `high_pct` when complete blocks exist; for files smaller than one block it is used for statistics and classified against its actual size, marked with `"partial_included": true`, and included in the console map
- Architecture heuristics sample up to 16 evenly spaced 4 KiB windows over the non-padding span (AArch64 rules are little-endian only); for multi-window files non-structural candidates need support in at least two windows, so isolated code fragments surrounded by unrelated data can still be missed, and crafted data can still fool the score
- Header validation rejects truncated/inconsistent headers, but a structurally valid header can still describe malicious or corrupt content
- Signature carving reports candidates that pass cheap structural validators; a four-byte magic in random data is not proof of a container, and carving skips matches whose validator returns `truncated`/`suspect`. When a type exceeds the per-type carve limit, `embedded_truncated` is set and only the first matches are listed

### License

MIT — see [LICENSE](LICENSE).

---

## Русский

`fwstrings` — однофайловая Python-утилита для первичного разбора прошивок и сырых бинарей. Без зависимостей: только стандартная библиотека Python 3.9+.

Что умеет:

- **Строки** — ASCII, UTF-16LE (по умолчанию, только чётные смещения) и опционально UTF-16BE, с файловыми смещениями, минимальной длиной `1..65536`, дедупликацией и лимитами. Длинные UTF-16-серии извлекаются целиком при ограниченной памяти regex-стека. При достижении `--max-strings` выставляется `strings_truncated` в JSON и пометка в заголовке консоли
- **Карта энтропии** — энтропия Шеннона по блокам в виде ASCII-полосы (`@` высокая, `#` плотная, `+` смешанная, `.` низкая, пробел — разреженная). Пороги нормируются на ожидаемую энтропию равномерных данных для фактического размера блока; размер блока автоматически увеличивается, чтобы блоков было не больше 65 536. Неполный хвостовой блок исключается из `mean`/`max`/`high_pct`, когда полные блоки есть (в JSON остаётся с `"partial": true`); если полных блоков нет, статистика и класс считаются по неполному блоку с его фактическим размером, флаг `partial_included: true` и строка карты в консоли. Консольная карта всегда покрывает весь образ: если строк больше `--map-rows` (по умолчанию 40), блоки группируются и каждая ячейка показывает максимальную энтропию группы; полные данные по блокам остаются в JSON
- **Определение формата с проверкой заголовков** — ELF (LE/BE, 32/64, включая AVR/Xtensa/MSP430), PE (границы optional header), Mach-O (thin, fat и fat64/universal со списком архитектур), U-Boot uImage (архитектура, границы payload, CRC заголовка и данных), DTB (границы `totalsize`), SquashFS, CramFS, UBI, Android boot image, gzip/xz/zstd/lz4/bzip2, ZIP/7z/RAR, tar, ISO 9660, PNG/JPEG/PDF/SQLite. У каждого формата есть `status`: `ok`, `truncated` или `suspect`
- **Поиск встроенных сигнатур** — магические заголовки контейнеров по ненулевым смещениям из той же общей таблицы сигнатур, что и у определения формата, с дешёвыми структурными валидаторами (флаги и optional-поля FEXTRA/FNAME/FCOMMENT/FHCRC gzip, CRC заголовка потока xz, заголовки кадров zstd/LZ4, block magic или empty-stream magic bzip2, границы сегмента и следующий маркер JPEG, версия ZIP, маркеры 7z/RAR, минимальный IHDR PNG, допустимая версия и конец строки заголовка PDF, заголовок/размер страницы SQLite, major/размер блока SquashFS, сигнатура CramFS, версия UBI, размер страницы Android boot, версия TRX, магия/версия/checksum заголовка tar, CRC uImage, totalsize DTB, primary volume descriptor ISO 9660, ...). Усечённые заголовки возвращают `truncated` и пропускаются карвингом. При достижении лимита находок на тип в JSON выставляется `embedded_truncated`, а список в консоли помечается как усечённый
- **Эвристики CPU для сырых образов** — структура векторной таблицы ARM Cortex-M, ARM-ветки с условием AL / `ldr pc`, опкоды AArch64, стековые прологи MIPS, прологи x86/x86-64, PowerPC, RISC-V; у каждой догадки есть балл и обоснование. По содержимому без паддинга берутся до 16 равномерно разнесённых окон по 4 КБ, чтобы не пропустить код вдали от начала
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

Основные опции (`--min-len`, `--encodings`, `--unique`, `--utf16-any-offset`, `--max-strings`, `--strings-limit`, `--block-size`, `--map-width`, `--map-rows`, `--json`, `--txt`, `--no-color`, `--quiet`, `--version`) и формат JSON описаны в таблице и примере выше. `--json` и `--txt` не могут указывать на один и тот же файл (в том числе через hardlink или symlink), ни один из них не может указывать на входной файл, и оба не могут использовать `-`. При любом совпадении команда завершается с кодом 2 до записи файлов. Обычные файлы (включая цели symlink — сам symlink разворачивается и сохраняется) пишутся во временные файлы рядом с целью; права сохраняются от существующей цели или берутся из umask процесса для нового файла, а перенос на место выполняется только после успешной записи обоих. Устройства, FIFO и другие не-обычные цели пишутся напрямую без замены. Входные файлы отображаются в память только если это обычный непустой файл; пайпы, `/dev/stdin` и потоки `/proc` читаются напрямую.

### Тесты

```bash
python -m unittest discover -s tests -v
```

129 юнит-тестов покрывают определение форматов и проверку заголовков (ELF включая AVR/Xtensa/MSP430, PE, Mach-O thin/fat/fat64, uImage CRC включая пустой payload, DTB, tar), эвристики архитектур (реальная кодировка RISC-V stack store, Cortex-M против multi-window Thumb-шума) и регрессии ложных срабатываний на случайных данных, извлечение строк (UTF-16 any-offset/реалиньмент/min_len, склейка длинных серий и ограниченная память regex, лимиты, дедупликация), точную калибровку энтропии включая блоки 1–16 байт/статистику маленьких файлов/карту для partial-only файлов/однобайтовые файлы/лимит блоков/прореживание карты, валидаторы карвинга (включая настоящие gzip/xz/sqlite/zip/tar, optional-поля gzip, пустой bzip2, версии PDF, усиленный JPEG, усечённые заголовки и текстовые подделки магий), JSON и обработку аргументов CLI (включая совпадение выходных путей с входным файлом, hardlink, `--map-rows`, предварительную запись выходов, symlink/device/FIFO-цели, сохранение прав, ввод из пайпа, surrogate-пути и lifecycle `main`/mmap в процессе).

### Ограничения

- UTF-16 ищется только в диапазоне печатного ASCII (кириллица/CJK не декодируются)
- UTF-16 по умолчанию принимается только на чётных файловых смещениях; совпадения на нечётных смещениях считаются шумом выравнивания, если только они не выровнены после предшествующей ASCII-строки или не передан `--utf16-any-offset`. Реалиньмент требует минимум два печатных ASCII-символа перед поглощённым байтом, применяется только к совпадениям на нечётных смещениях и отключается при `--utf16-any-offset` (исходные совпадения возвращаются как есть); чётно выровненная строка UTF-16 сразу после печатного ASCII остаётся UTF-16 и не обрезается. Поскольку эвристика выводит выравнивание из соседних байтов, ASCII-префикс с завершающим NUL всё ещё может слиться с первым символом UTF-16 на одной чётности и перевыровняться на другой (например, `b"hello\x00"` + UTF-16LE `world` даёт `oworld` со смещением 4, а та же конструкция со сдвигом на байт перевыравнивается в `world`); если это важно, используйте `--utf16-any-offset` или проверяйте смещения
- Пороги энтропии нормируются по размеру блока с использованием точной ожидаемой энтропии равномерных байт в калиброванных размерах до 4096 байт и замкнутой формулы выше, поэтому сырые значения около границ всё ещё могут немного смещаться между размерами блоков. Свыше `--map-rows` (по умолчанию 40) консольная карта группирует блоки по максимальной энтропии, чтобы покрыть весь образ; полные данные по блокам всегда в JSON. Для файлов больше 65 536 блоков размер блока автоматически увеличивается, что может усреднить мелкие сжатые участки
- Входные файлы в CLI отображаются в память только для чтения (пустые файлы используют пустой буфер), поэтому файл не копируется в Python-объект `bytes`; структуры отчёта всё равно растут с числом найденных строк и блоков энтропии (все блоки остаются в JSON)
- Неполный хвостовой блок энтропии остаётся в JSON с `"partial": true`. Он исключается из `mean`, `max` и `high_pct`, когда есть полные блоки; для файлов меньше одного блока он используется в статистике и классифицируется по фактическому размеру, помечается `"partial_included": true` и попадает в консольную карту
- Эвристики архитектуры берут до 16 равномерно разнесённых окон по 4 КБ в пределах содержимого без паддинга (правила AArch64 — только little-endian); при нескольких окнах неструктурный кандидат должен встретиться хотя бы в двух окнах, балл берётся как максимум по окнам (не сумма), а структурные кандидаты ранжируются первыми. Одиночный фрагмент кода среди нерелевантных данных всё ещё можно пропустить, а специально сформированные данные всё ещё могут обмануть баллы
- Проверка заголовков отсекает усечённые/несогласованные заголовки, но структурно корректный заголовок всё ещё может описывать повреждённое содержимое
- Карвинг сигнатур показывает кандидатов, прошедших дешёвые структурные валидаторы; четырёхбайтовая магия в случайных данных не доказывает контейнер, а совпадения со статусом `truncated`/`suspect` пропускаются. При превышении лимита находок на тип выставляется `embedded_truncated` и выводятся только первые совпадения

### Лицензия

MIT — см. [LICENSE](LICENSE).

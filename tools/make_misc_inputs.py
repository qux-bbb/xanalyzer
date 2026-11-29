"""Generate record inputs for rust/xa-jpg and rust/xa-elf.

    python tools/make_misc_inputs.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from xanalyzer.file import FileAnalyzer

FIXTURES = ROOT / "tests" / "test_data"

JPG_SYNTHETIC = [
    b"",
    b"\xff\xd9",
    b"hello\xff\xd9",
    b"hello\xff\xd9world",
    b"hello\xff\xd9world!",
    b"no footer at all",
    b"\xff\xd9trailing",
    b"a\xff\xd9b\xff\xd9c",
]

ELF_SYNTHETIC = []


def write(path, cases):
    Path(path).write_text(
        "\n".join(json.dumps(c) for c in cases) + "\n", encoding="utf-8"
    )
    print(f"wrote {path} ({len(cases)} cases)")


def main():
    jpg = []
    for name in ("hello.jpg_", "hello.jpg_append_data_"):
        jpg.append({"fn": "jpg_tail_info", "args": [{"$bytes": list((FIXTURES / name).read_bytes())}]})
    for data in JPG_SYNTHETIC:
        jpg.append({"fn": "jpg_tail_info", "args": [{"$bytes": list(data)}]})
    write(ROOT / "rust" / "xa-jpg" / "inputs.jsonl", jpg)

    elf = []
    elf_files = []
    for path in sorted(p for p in FIXTURES.iterdir() if p.is_file()):
        if path.stat().st_size > 200_000:
            continue  # too big for recorded cases; covered by tools/misc_equiv.py
        fa = FileAnalyzer(str(path), 4)
        if fa.file_type.startswith("ELF"):
            elf_files.append(path)
            data = path.read_bytes()
            for fn in ("elf_size", "elf_packer"):
                elf.append({"fn": fn, "args": [{"$bytes": list(data)}]})
    for data in ELF_SYNTHETIC:
        for fn in ("elf_size", "elf_packer"):
            elf.append({"fn": fn, "args": [{"$bytes": list(data)}]})
    write(ROOT / "rust" / "xa-elf" / "inputs.jsonl", elf)
    print(f"elf fixtures: {[p.name for p in elf_files]}")


if __name__ == "__main__":
    main()

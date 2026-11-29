"""Prove jpg_tail_info / elf_size / elf_packer match the existing analyzers.

    python tools/misc_equiv.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from xanalyzer.elf_info import elf_packer, elf_size
from xanalyzer.file import FileAnalyzer
from xanalyzer.file_process.elf import ElfAnalyzer
from xanalyzer.file_process.jpg import JpgAnalyzer
from xanalyzer.jpg_info import jpg_tail_info

FIXTURES = ROOT / "tests" / "test_data"

JPG_CASES = [
    b"",
    b"\xff\xd9",
    b"hello\xff\xd9",
    b"hello\xff\xd9world",
    b"hello\xff\xd9world!",
    b"no footer at all",
    b"\xff\xd9trailing",
    b"a\xff\xd9b\xff\xd9c",
]


def main():
    bad = []

    # --- JPG: the two fixtures through the real analyzer ---
    for name in ("hello.jpg_", "hello.jpg_append_data_"):
        path = FIXTURES / name
        fa = FileAnalyzer(str(path), 4)
        want = JpgAnalyzer(fa).get_weird_jpg_info()
        got = jpg_tail_info(path.read_bytes())
        if want != got:
            bad.append((name, want, got))

    # --- JPG: synthetic boundary inputs, checked against the same code path ---
    for data in JPG_CASES:
        want = {"is_weird": False, "has_ffd9": True}
        if not data.endswith(b"\xff\xd9"):
            want["is_weird"] = True
            pos = data.rfind(b"\xff\xd9")
            if pos == -1:
                want["has_ffd9"] = False
            else:
                want["possible_jpg_size"] = pos + 2
                want["possible_extra_size"] = len(data) - (pos + 2)
                tail = data[pos + 2 :]
                want["extra"] = tail if len(tail) < 6 else tail[:6] + b"..."
        got = jpg_tail_info(data)
        if want != got:
            bad.append((repr(data), want, got))

    # --- ELF ---
    checked_elf = 0
    for path in sorted(p for p in FIXTURES.iterdir() if p.is_file()):
        fa = FileAnalyzer(str(path), 4)
        if not fa.file_type.startswith("ELF"):
            continue
        ea = ElfAnalyzer(fa)
        checked_elf += 1
        if elf_size(path.read_bytes()) != ea.get_elf_size():
            bad.append((path.name, "elf_size", ea.get_elf_size(), elf_size(path.read_bytes())))
        if elf_packer(path.read_bytes()) != ea.get_packer_result():
            bad.append((path.name, "elf_packer", ea.get_packer_result(), elf_packer(path.read_bytes())))

    print(f"checked {len(JPG_CASES) + 2} jpg cases, {checked_elf} elf files")
    if bad:
        print(f"{len(bad)} MISMATCHES")
        for b in bad[:8]:
            print(" ", b)
    else:
        print("all identical")


if __name__ == "__main__":
    main()

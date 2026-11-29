"""Differential check of the PE port against the Python original on every PE fixture,
including the two large ones that are too big for recorded cases.

    python tools/pe_check.py
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "rust" / "xa-pe" / "python"))

import pefile

import xa_pe  # the built PyO3 module
from xanalyzer.file import FileAnalyzer
from xanalyzer.pe_info import pe_info

FIXTURES = ROOT / "tests" / "test_data"


def main():
    files = sorted(p for p in FIXTURES.iterdir() if p.is_file())
    checked = 0
    bad = []

    for path in files:
        try:
            probe = pefile.PE(str(path))
            probe.close()
        except Exception:
            continue
        fa = FileAnalyzer(str(path), 4)
        if not fa.file_type.startswith(("PE", "MS-DOS executable")):
            continue

        data = path.read_bytes()
        py = pe_info(data, fa.possible_extension_names)
        rs = xa_pe.pe_info(data, fa.possible_extension_names)
        checked += 1
        if py != rs:
            for key in py:
                if py[key] != rs[key]:
                    bad.append((path.name, key, py[key], rs[key]))

    print(f"checked {checked} PE files")
    if bad:
        print(f"{len(bad)} MISMATCHES")
        for b in bad[:10]:
            print(" ", b[0], b[1], "\n   py  =", repr(b[2])[:300], "\n   rust=", repr(b[3])[:300])
    else:
        print("all fields identical")

    big = (FIXTURES / "pyinstaller_pack.exe_").read_bytes()
    exts = [".exe"]
    for label, fn in (("python", lambda: pe_info(big, exts)),
                      ("rust", lambda: xa_pe.pe_info(big, exts))):
        best = min((lambda t0=time.perf_counter(): (fn(), time.perf_counter() - t0)[1])()
                   for _ in range(3))
        print(f"{label:6s} pe_info on {len(big)/1024/1024:.1f} MB: {best*1000:.1f} ms")


if __name__ == "__main__":
    main()

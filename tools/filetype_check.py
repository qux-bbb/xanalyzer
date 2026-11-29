"""Differential check of the file-type port over every fixture.

    python tools/filetype_check.py
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "rust" / "xa-filetype" / "python"))

import xa_filetype  # built PyO3 module
from xanalyzer.file_type import guess_type_and_ext

FIXTURES = ROOT / "tests" / "test_data"


def main():
    files = sorted(p for p in FIXTURES.iterdir() if p.is_file())
    bad = []
    for path in files:
        data = path.read_bytes()
        py = guess_type_and_ext(data)
        rs = xa_filetype.guess_type_and_ext(data)
        if py != rs:
            bad.append((path.name, py, rs))

    print(f"checked {len(files)} files")
    if bad:
        print(f"{len(bad)} MISMATCHES")
        for b in bad[:12]:
            print(f"  {b[0]}\n    py  = {b[1]}\n    rust= {b[2]}")
    else:
        print("all identical")

    biggest = max(files, key=lambda p: p.stat().st_size)
    data = biggest.read_bytes()
    for label, fn in (("python", lambda: guess_type_and_ext(data)),
                      ("rust", lambda: xa_filetype.guess_type_and_ext(data))):
        best = min((lambda t0=time.perf_counter(): (fn(), time.perf_counter() - t0)[1])()
                   for _ in range(3))
        print(f"{label:6s} on {biggest.name} ({len(data)/1024/1024:.1f} MB): {best*1000:.2f} ms")


if __name__ == "__main__":
    main()

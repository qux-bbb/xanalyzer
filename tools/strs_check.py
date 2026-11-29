"""Differential check of the port against the original on the whole fixture corpus.

Records only cover the cases we gave it; this walks every file in tests/test_data
at several minstrlen values and compares element by element.

    python tools/strs_check.py
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "rust" / "xa-strs" / "python"))

import xa_strs  # the built PyO3 module
from xanalyzer import strscan

FIXTURES = ROOT / "tests" / "test_data"
MIN_LENS = (2, 3, 4, 8)


def report(name, py, rs, failures):
    if py != rs:
        first = next((i for i, (a, c) in enumerate(zip(py, rs)) if a != c), min(len(py), len(rs)))
        failures.append((name, len(py), len(rs), first,
                         py[first][:60] if first < len(py) else None,
                         rs[first][:60] if first < len(rs) else None))
        return False
    return True


def main():
    files = sorted(p for p in FIXTURES.iterdir() if p.is_file())
    failures = []
    checked = 0

    for path in files:
        data = path.read_bytes()
        for m in MIN_LENS:
            checked += 2
            report(f"{path.name} find_strs({m})", strscan.find_strs(data, m),
                   xa_strs.find_strs(data, m), failures)
            report(f"{path.name} find_wide_strs({m})", strscan.find_wide_strs(data, m),
                   xa_strs.find_wide_strs(data, m), failures)
        checked += 2
        report(f"{path.name} find_special_strs", strscan.find_special_strs(data),
               xa_strs.find_special_strs(data), failures)
        report(f"{path.name} find_special_wide_strs", strscan.find_special_wide_strs(data),
               xa_strs.find_special_wide_strs(data), failures)

    sizes = [0, 1, 2, 1023, 1024, 1025, 1535, 1536, 999999, 102400, 10**6, 10**9,
             2**63 - 1, 1024.0, 1536.0, 1.5, 1024.5, 1e15, 1e16, float("nan"),
             float("inf"), float("-inf"), -0.0]
    for s in sizes:
        checked += 1
        py = strscan.windows_style_file_size(s)
        rs = xa_strs.windows_style_file_size(s)
        if py != rs:
            failures.append((f"windows_style_file_size({s!r})", py, rs, None, None, None))

    print(f"checked {checked} comparisons over {len(files)} files")
    if failures:
        print(f"{len(failures)} MISMATCHES")
        for f in failures[:10]:
            print(" ", f)
    else:
        print("all identical")

    big = (FIXTURES / "pyinstaller_pack.exe_").read_bytes()
    for label, fn in (("python", lambda: strscan.find_strs(big, 4)),
                      ("rust", lambda: xa_strs.find_strs(big, 4))):
        best = min((lambda t0=time.perf_counter(): (fn(), time.perf_counter() - t0)[1])()
                   for _ in range(3))
        print(f"{label:6s} find_strs on {len(big)/1024/1024:.1f} MB: {best*1000:.1f} ms")


if __name__ == "__main__":
    main()

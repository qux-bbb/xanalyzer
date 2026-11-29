"""Differential check of the packer port, including the YARA and PyInstaller branches
whose fixtures are too large to record.

    python tools/packer_check.py
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "rust" / "xa-packer" / "python"))

import pefile

import xa_packer  # built PyO3 module
from xanalyzer.config import Config
from xanalyzer.file import FileAnalyzer
from xanalyzer.packer_info import packer_result

FIXTURES = ROOT / "tests" / "test_data"

DB_TEXT = Path(Config.peid_signature_path).read_text()
YARA_SOURCE = (Path(Config.packer_yara_rules_path) / "UPX_PE.yar").read_text()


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
        py = packer_result(data, DB_TEXT, YARA_SOURCE)
        rs = xa_packer.packer_result(data, DB_TEXT, YARA_SOURCE)
        checked += 1
        if py != rs:
            bad.append((path.name, py, rs))
        elif py:
            print(f"  {path.name}: {py}")

    print(f"checked {checked} PE files")
    print("all identical" if not bad else f"{len(bad)} MISMATCHES")
    for b in bad[:8]:
        print(" ", b)

    big = (FIXTURES / "pyinstaller_pack.exe_").read_bytes()
    for label, fn in (("python", lambda: packer_result(big, DB_TEXT, YARA_SOURCE)),
                      ("rust", lambda: xa_packer.packer_result(big, DB_TEXT, YARA_SOURCE))):
        best = min((lambda t0=time.perf_counter(): (fn(), time.perf_counter() - t0)[1])()
                   for _ in range(3))
        print(f"{label:6s} packer_result on 3.5 MB: {best*1000:.1f} ms")


if __name__ == "__main__":
    main()

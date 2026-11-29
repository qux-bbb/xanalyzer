"""Prove packer_result() matches PeAnalyzer.get_packer_result on every PE fixture.

    python tools/packer_equiv.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pefile

from xanalyzer.config import Config
from xanalyzer.file import FileAnalyzer
from xanalyzer.file_process.pe import PeAnalyzer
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
        pa = PeAnalyzer(fa)
        expected = pa.get_packer_result()
        got = packer_result(path.read_bytes(), DB_TEXT, YARA_SOURCE)
        checked += 1
        if expected != got:
            bad.append((path.name, expected, got))
        elif expected:
            print(f"  {path.name}: {expected}")

    print(f"checked {checked} PE files")
    print("all identical" if not bad else f"{len(bad)} MISMATCHES")
    for b in bad[:8]:
        print(" ", b)


if __name__ == "__main__":
    main()

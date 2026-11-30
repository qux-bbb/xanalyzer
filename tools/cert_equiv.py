"""Prove cert_fields() matches the parsing half of PeAnalyzer.verify_cert.

    python tools/cert_equiv.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pefile

from xanalyzer.cert_info import cert_fields
from xanalyzer.file import FileAnalyzer
from xanalyzer.file_process.pe import PeAnalyzer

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
        pa = PeAnalyzer(fa)
        original = pa.verify_cert()
        expected = None
        if original is not None:
            expected = [
                {
                    "subject": item["subject"],
                    "issuer": item["issuer"],
                    "serial_number": str(item["serial_number"]),
                    "signing_time": str(item["signing_time"]) if item.get("signing_time") else None,
                    "valid_from": str(item["valid_from"]),
                    "valid_to": str(item["valid_to"]),
                }
                for item in original
            ]
        got = cert_fields(path.read_bytes())
        checked += 1
        if expected != got:
            bad.append((path.name, expected, got))
        elif got:
            print(f"  {path.name}: {len(got)} cert(s)")

    print(f"checked {checked} PE files")
    print("all identical" if not bad else f"{len(bad)} MISMATCHES")
    for b in bad[:6]:
        print(" ", b)


if __name__ == "__main__":
    main()

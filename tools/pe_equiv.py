"""Prove pe_info() reproduces the existing PeAnalyzer fields on every PE fixture.

    python tools/pe_equiv.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pefile

from xanalyzer.file import FileAnalyzer
from xanalyzer.file_process.pe import PeAnalyzer
from xanalyzer.pe_info import pe_info

FIXTURES = ROOT / "tests" / "test_data"


def main():
    files = sorted(p for p in FIXTURES.iterdir() if p.is_file())
    checked = 0
    bad = []

    for path in files:
        try:
            pe = pefile.PE(str(path))
            pe.close()
        except Exception:
            continue

        fa = FileAnalyzer(str(path), 4)
        if not fa.file_type.startswith(("PE", "MS-DOS executable")):
            continue
        pa = PeAnalyzer(fa)
        expected = {
            "pe_size": pa.get_pe_size(),
            "compile_time": pa.get_compile_time(),
            "pdb_path": pa.get_pdb_path(),
            "dll_name": pa.get_dll_name(),
            "sections": [s.Name.strip(b"\x00") for s in pa.pe_file.sections],
            "imports": pa.get_exe_import_api_list(),
            "versioninfo": pa.get_versioninfo(),
        }
        got = pe_info(path.read_bytes(), fa.possible_extension_names)
        checked += 1
        for key, want in expected.items():
            if got[key] != want:
                bad.append((path.name, key, want, got[key]))

    print(f"checked {checked} PE files")
    if bad:
        print(f"{len(bad)} MISMATCHES")
        for b in bad[:10]:
            print(" ", b[0], b[1], "\n   py  =", repr(b[2])[:200], "\n   new =", repr(b[3])[:200])
    else:
        print("all fields identical")


if __name__ == "__main__":
    main()

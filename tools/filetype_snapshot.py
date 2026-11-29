"""Snapshot (file_type, exts) for every fixture, used to prove the refactor and as the
reference for the Rust port.

    python tools/filetype_snapshot.py tools/baseline_filetypes.json
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from xanalyzer.file import FileAnalyzer

FIXTURES = ROOT / "tests" / "test_data"


def main():
    out = {}
    for path in sorted(p for p in FIXTURES.iterdir() if p.is_file()):
        fa = FileAnalyzer(str(path), 4)
        out[path.name] = {"type": fa.file_type, "exts": fa.possible_extension_names}
    dest = Path(sys.argv[1])
    dest.write_text(json.dumps(out, indent=1, sort_keys=True, ensure_ascii=False), encoding="utf-8")
    print(f"wrote {dest} ({len(out)} files)")


if __name__ == "__main__":
    main()

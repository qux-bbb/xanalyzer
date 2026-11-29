"""Snapshot the current string-scanning behaviour of FileAnalyzer.

Run BEFORE refactoring and again after; the two JSON files must be byte-identical.
Also used as the reference for the Rust port.

    python tools/strs_snapshot.py tools/baseline_strings.json
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from xanalyzer.file import FileAnalyzer

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "test_data"
MIN_LENS = (2, 4, 8)


def sha(items):
    h = hashlib.sha256()
    for it in items:
        h.update(it)
        h.update(b"\x00")
    return h.hexdigest()


def snapshot():
    out = {}
    for path in sorted(p for p in FIXTURES.iterdir() if p.is_file()):
        per_file = {}
        for m in MIN_LENS:
            fa = FileAnalyzer(str(path), m)
            per_file[str(m)] = {
                "strs": [len(fa.get_strs()), sha(fa.get_strs())],
                "wide": [len(fa.get_wide_strs()), sha(fa.get_wide_strs())],
            }
        fa = FileAnalyzer(str(path), 4)
        per_file["special"] = {
            "strs": [len(fa.get_special_strs()), sha(fa.get_special_strs())],
            "wide": [len(fa.get_special_wide_strs()), sha(fa.get_special_wide_strs())],
        }
        out[path.name] = per_file
    return out


if __name__ == "__main__":
    data = snapshot()
    dest = Path(sys.argv[1])
    dest.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
    total = sum(v["strs"][0] + v["wide"][0] for per in data.values() for k, v in per.items())
    print(f"wrote {dest} ({len(data)} files, {total} strings total)")

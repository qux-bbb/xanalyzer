"""Generate rust/xa-pe/inputs.jsonl: real PE contents plus the extension lists the
caller passes. Skips the two very large fixtures (covered by tools/pe_check.py).

    python tools/make_pe_inputs.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from xanalyzer.file import FileAnalyzer

FIXTURES = ROOT / "tests" / "test_data"
OUT = ROOT / "rust" / "xa-pe" / "inputs.jsonl"
# Above this size the recorded cases get too big for the repository; the full-corpus
# check in tools/pe_check.py still covers those files.
MAX_BYTES = 200_000


def main():
    lines = []
    for path in sorted(p for p in FIXTURES.iterdir() if p.is_file()):
        if path.stat().st_size > MAX_BYTES:
            continue
        fa = FileAnalyzer(str(path), 4)
        if not fa.file_type.startswith(("PE", "MS-DOS executable")):
            continue
        data = path.read_bytes()
        lines.append(
            {
                "fn": "pe_info",
                "args": [{"$bytes": list(data)}, fa.possible_extension_names],
            }
        )

    OUT.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({len(lines)} cases, {OUT.stat().st_size / 1024:.0f} KB)")


if __name__ == "__main__":
    main()

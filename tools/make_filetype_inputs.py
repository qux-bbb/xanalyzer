"""Generate rust/xa-filetype/inputs.jsonl from the fixtures.

Files above MAX_BYTES are left out of the recorded cases (they make cases.jsonl huge);
tools/filetype_check.py still checks them.

    python tools/make_filetype_inputs.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

FIXTURES = ROOT / "tests" / "test_data"
OUT = ROOT / "rust" / "xa-filetype" / "inputs.jsonl"
MAX_BYTES = 32 * 1024


def main():
    lines = []
    total = 0
    for path in sorted(p for p in FIXTURES.iterdir() if p.is_file()):
        if path.stat().st_size > MAX_BYTES:
            continue
        data = path.read_bytes()
        total += len(data)
        lines.append({"fn": "guess_type_and_ext", "args": [{"$bytes": list(data)}]})

    OUT.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({len(lines)} cases, {OUT.stat().st_size / 1024:.0f} KB raw {total / 1024:.0f} KB)")


if __name__ == "__main__":
    main()

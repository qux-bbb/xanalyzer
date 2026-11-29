"""Generate rust/xa-packer/inputs.jsonl: content + the two data files, as arguments.

    python tools/make_packer_inputs.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from xanalyzer.config import Config

FIXTURES = ROOT / "tests" / "test_data"
OUT = ROOT / "rust" / "xa-packer" / "inputs.jsonl"

# One PEiD hit, two misses. The YARA and PyInstaller branches are covered by
# tools/packer_equiv.py (their fixtures are too large for recorded cases).
FILES = ["Hello_upx.exe_", "Hello64.exe_", "HelloCSharp.exe_"]


def main():
    db_text = Path(Config.peid_signature_path).read_text()
    yara_source = (Path(Config.packer_yara_rules_path) / "UPX_PE.yar").read_text()

    lines = []
    for name in FILES:
        data = (FIXTURES / name).read_bytes()
        lines.append(
            {
                "fn": "packer_result",
                "args": [{"$bytes": list(data)}, db_text, yara_source],
            }
        )

    OUT.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({len(lines)} cases, {OUT.stat().st_size / 1024:.0f} KB)")


if __name__ == "__main__":
    main()

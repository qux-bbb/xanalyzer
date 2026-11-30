"""Generate rust/xa-cert/inputs.jsonl: signed fixtures plus a few unsigned ones.

    python tools/make_cert_inputs.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

FIXTURES = ROOT / "tests" / "test_data"
OUT = ROOT / "rust" / "xa-cert" / "inputs.jsonl"

FILES = ["Hello32.sys_", "Hello64.sys_", "java.exe_", "Hello64.exe_", "hello.zip_"]


def main():
    lines = []
    for name in FILES:
        data = (FIXTURES / name).read_bytes()
        lines.append({"fn": "cert_fields", "args": [{"$bytes": list(data)}]})
    OUT.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({len(lines)} cases, {OUT.stat().st_size / 1024:.0f} KB)")


if __name__ == "__main__":
    main()

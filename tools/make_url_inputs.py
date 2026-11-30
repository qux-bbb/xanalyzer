"""Generate rust/xa-url/inputs.jsonl. The mock site must be running (tools/mock_site.py).

    python tools/mock_site.py &        # 127.0.0.1:80
    python tools/make_url_inputs.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "rust" / "xa-url" / "inputs.jsonl"

BASE = "http://127.0.0.1"
CASES = [
    (f"{BASE}/", False),
    (f"{BASE}/", True),
    (f"{BASE}/a.html", True),
    (f"{BASE}/sub/b.html", True),
    (f"{BASE}/missing.html", True),
]


def main():
    lines = [{"fn": "url_scan", "args": [url, deep]} for url, deep in CASES]
    OUT.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({len(lines)} cases)")


if __name__ == "__main__":
    main()

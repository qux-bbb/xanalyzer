"""Generate rust/xa-strs/inputs.jsonl: real byte inputs for the string scanners
plus the size-formatting edge cases.

    python tools/make_inputs.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "test_data"
OUT = ROOT / "rust" / "xa-strs" / "inputs.jsonl"

SLICE = 8192


def b(data: bytes):
    return {"$bytes": list(data)}


def contents():
    """(name, bytes) pairs worth recording."""
    out = []

    # whole small fixtures: exact scan boundaries
    for name in ("str.txt", "wide_str.txt", "special_str.txt", "special_wide_str.txt"):
        out.append((name, (FIXTURES / name).read_bytes()))

    # head and tail of real formats, so runs crossing the slice edge are covered
    for name in (
        "Hello64.exe_",
        "pyinstaller_pack.exe_",
        "app-debug.apk_",
        "hello.jpg_",
        "office.docx_",
        "http.pcap_",
        "hello32_elf",
    ):
        data = (FIXTURES / name).read_bytes()
        out.append((f"{name}:head", data[:SLICE]))
        out.append((f"{name}:tail", data[-SLICE:]))

    # boundary cases the generator would never think of
    out.append(("empty", b""))
    out.append(("nul", b"\x00" * 32))
    out.append(("printable_run_100", bytes(range(0x20, 0x7F)) + bytes(range(0x20, 0x7F))))
    out.append(("wide_run", b"".join(bytes([c, 0]) for c in range(0x20, 0x7F))))
    out.append(("base64_only", b"aGVsbG93b3JsZA==" * 3))
    out.append(("hex_only", b"68656c6c6f" * 3))
    out.append(("base64_hex_prefix", b"68656c6c6f aGVsbG93b3JsZA=="))
    out.append(("wide_b64", b"a\x00G\x00V\x00s\x00b\x00G\x009\x003\x00b\x003\x00J\x00s\x00Z\x00A\x00=\x00=\x00"))
    out.append(("wide_hex", b"6\x008\x006\x005\x006\x00c\x006\x00c\x006\x00f\x00"))
    out.append(("mixed", bytes(range(256)) * 4))
    return out


SIZES = [
    0, 1, 1023, 1024, 1025, 1536, 999999, 102400, 1048576,
    10**6, 10**9, 2**63 - 1, 4294967296,
    1024.0, 1536.0, 1.5, 1024.5, 1e15, 1e16,
    {"$num": "NaN"}, {"$num": "Infinity"}, {"$num": "-Infinity"}, {"$num": "-0"},
]


def main():
    lines = []
    for name, data in contents():
        for m in (2, 4):
            lines.append({"fn": "find_strs", "args": [b(data)], "kwargs": {"minstrlen": m}})
            lines.append({"fn": "find_wide_strs", "args": [b(data)], "kwargs": {"minstrlen": m}})
        lines.append({"fn": "find_special_strs", "args": [b(data)]})
        lines.append({"fn": "find_special_wide_strs", "args": [b(data)]})

    for size in SIZES:
        lines.append({"fn": "windows_style_file_size", "args": [size]})

    OUT.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({len(lines)} cases, {OUT.stat().st_size / 1024:.0f} KB)")


if __name__ == "__main__":
    main()

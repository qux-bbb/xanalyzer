"""Compare cert_fields (Python/signify) with the Rust port on many signed binaries.

The project fixtures only have three signed files. Windows' own System32 binaries carry
real Authenticode signatures (different CAs, timestamps, key sizes), which makes them a
much better field-parity corpus and needs no network.

    python tools/cert_sweep.py [folder] [--limit N]
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "rust" / "xa-cert" / "python"))

import pefile

import xa_cert  # built PyO3 module
from xanalyzer.cert_info import cert_fields


def has_signature(path):
    try:
        pe = pefile.PE(str(path), fast_load=True)
    except Exception:
        return False
    try:
        index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(directory) <= index:
            return False
        entry = directory[index]
        return bool(entry.Size and entry.VirtualAddress)
    finally:
        pe.close()


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    folder = Path(args[0]) if args else Path(r"C:\Windows\System32")
    limit = 60
    for arg in sys.argv[1:]:
        if arg.startswith("--limit"):
            limit = int(arg.split("=", 1)[1])

    checked = 0
    bad = []
    for path in sorted(folder.glob("*.exe")):
        if checked >= limit:
            break
        if not has_signature(path):
            continue
        data = path.read_bytes()
        py = cert_fields(data)
        rs = xa_cert.cert_fields(data)
        checked += 1
        if py != rs:
            bad.append((path.name, py, rs))

    print(f"checked {checked} signed binaries in {folder}")
    print("all identical" if not bad else f"{len(bad)} MISMATCHES")
    for name, py, rs in bad[:5]:
        print(f"\n{name}\n  py  = {py}\n  rust= {rs}")


if __name__ == "__main__":
    main()

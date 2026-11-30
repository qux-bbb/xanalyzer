"""Compare the Rust CLI with `python -m xanalyzer.main` on fixtures.

Timestamps and ANSI colours are stripped; the description text is expected to differ
(see the migration notes), so differences are reported for review.

    python tools/cli_compare.py Hello64.exe_ hello.jpg_append_data_ hello32_elf
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "test_data"
BIN = ROOT / "rust" / "xanalyzer" / "target" / "release" / "xanalyzer.exe"

ANSI = re.compile(r"\x1b\[[0-9;]*m")
STAMP = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} ")


def normalize(text):
    lines = []
    for line in ANSI.sub("", text).splitlines():
        lines.append(STAMP.sub("", line))
    return lines


def run(cmd):
    result = subprocess.run(cmd, cwd=ROOT, capture_output=True)
    return normalize((result.stdout + result.stderr).decode("utf-8", "replace"))


def main():
    names = sys.argv[1:] or ["Hello64.exe_", "hello.jpg_append_data_", "hello32_elf"]
    paths = [str(FIXTURES / name) for name in names]
    py = run([sys.executable, "-m", "xanalyzer.main", "-f", *paths])
    rs = run([str(BIN), "-f", *paths])

    import difflib

    diff = list(difflib.unified_diff(py, rs, "python", "rust", lineterm="", n=1))
    print(f"python {len(py)} lines, rust {len(rs)} lines, diff {len(diff)} lines")
    for line in diff[:80]:
        print(line)


if __name__ == "__main__":
    main()

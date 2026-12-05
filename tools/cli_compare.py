"""Compare the Rust CLI with `python -m xanalyzer.main`.

    python tools/cli_compare.py Hello64.exe_ ...     # named fixtures, raw diff
    python tools/cli_compare.py --all                # every fixture, classified

Timestamps and ANSI colours are stripped. Two kinds of difference are expected:
`file type:` (the rule engine's wording) and `Verify result:` (the deliberate fix).
Anything else is a real regression.
"""
import difflib
import os
import re
import subprocess
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "test_data"
BIN = ROOT / "rust" / "xanalyzer" / "target" / "release" / "xanalyzer.exe"

ANSI = re.compile(r"\x1b\[[0-9;]*m")
STAMP = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} ")


def normalize(text):
    return [STAMP.sub("", ANSI.sub("", line)) for line in text.splitlines()]


def run(cmd):
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    result = subprocess.run(cmd, cwd=ROOT, capture_output=True, env=env)
    return normalize((result.stdout + result.stderr).decode("utf-8", "replace"))


def kind(line):
    if "file type:" in line:
        return "description"
    if "Verify result:" in line:
        return "verify"
    return "other"


def main():
    args = sys.argv[1:]
    all_mode = "--all" in args
    names = [a for a in args if not a.startswith("--")]
    if all_mode:
        names = sorted(p.name for p in FIXTURES.iterdir() if p.is_file())

    paths = [str(FIXTURES / name) for name in names]
    py = run([sys.executable, "-m", "xanalyzer.main", "-f", *paths])
    rs = run([str(BIN), "-f", *paths])

    counts = {"description": 0, "verify": 0, "other": 0}
    others = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, py, rs).get_opcodes():
        if tag == "equal":
            continue
        py_lines = py[i1:i2]
        rs_lines = rs[j1:j2]
        if len(py_lines) == len(rs_lines):
            for left, right in zip(py_lines, rs_lines):
                bucket = kind(left) if kind(left) == kind(right) else "other"
                counts[bucket] += 1
                if bucket == "other":
                    others.append(f"- {left}\n+ {right}")
        else:
            counts["other"] += max(len(py_lines), len(rs_lines))
            for line in py_lines:
                others.append(f"- {line}")
            for line in rs_lines:
                others.append(f"+ {line}")

    print(f"files: {len(names)}  python: {len(py)} lines  rust: {len(rs)} lines")
    print(f"differences: description={counts['description']} verify={counts['verify']} other={counts['other']}")
    for entry in others[:40]:
        print(entry)
    return 1 if counts["other"] else 0


if __name__ == "__main__":
    sys.exit(main())

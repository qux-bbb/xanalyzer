"""Compare the Rust CLI with `python -m xanalyzer.main`.

    python tools/cli_compare.py Hello64.exe_ ...     # named fixtures, raw diff
    python tools/cli_compare.py --all                # every fixture, classified

Timestamps and ANSI colours are stripped. Two kinds of difference are expected:
`file type:` (the rule engine's wording) and the signature/trust lines
(`Verify result:`, `Signature:`, `Trust:`, which the Rust side splits and rewords).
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


VERIFY_MARKERS = ("Verify result:", "Signature:", "Trust:")


def kind(line):
    if "file type:" in line:
        return "description"
    if any(marker in line for marker in VERIFY_MARKERS):
        return "verify"
    return "other"


def diff_count(left, right):
    return sum(
        max(i2 - i1, j2 - j1)
        for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, left, right).get_opcodes()
        if tag != "equal"
    )


def main():
    args = sys.argv[1:]
    all_mode = "--all" in args
    names = [a for a in args if not a.startswith("--")]
    if all_mode:
        names = sorted(p.name for p in FIXTURES.iterdir() if p.is_file())

    paths = [str(FIXTURES / name) for name in names]
    py = run([sys.executable, "-m", "xanalyzer.main", "-f", *paths])
    rs = run([str(BIN), "-f", *paths])

    # Expected lines are filtered out before diffing: Rust prints one `Signature:`
    # plus one `Trust:` where Python printed a single `Verify result:`.
    py_body = [line for line in py if kind(line) == "other"]
    rs_body = [line for line in rs if kind(line) == "other"]

    counts = {"description": 0, "verify": 0, "other": 0}
    for bucket in ("description", "verify"):
        counts[bucket] = diff_count(
            [line for line in py if kind(line) == bucket],
            [line for line in rs if kind(line) == bucket],
        )

    others = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, py_body, rs_body).get_opcodes():
        if tag == "equal":
            continue
        counts["other"] += max(i2 - i1, j2 - j1)
        for line in py_body[i1:i2]:
            others.append(f"- {line}")
        for line in rs_body[j1:j2]:
            others.append(f"+ {line}")

    print(f"files: {len(names)}  python: {len(py)} lines  rust: {len(rs)} lines")
    print(f"differences: description={counts['description']} verify={counts['verify']} other={counts['other']}")
    for entry in others[:40]:
        print(entry)
    return 1 if counts["other"] else 0


if __name__ == "__main__":
    sys.exit(main())

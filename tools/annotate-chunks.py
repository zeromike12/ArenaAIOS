#!/usr/bin/env python3
"""Emit a file's contents as GitHub annotations, in numbered chunks.

Developer aid: this environment cannot download artifacts or job logs, so a
generated patch is transported through check-run annotations instead.

Each chunk is emitted as `<index>/<total>` so the receiver can reassemble them
in order and be sure none were dropped.

GitHub keeps only about ten annotations per step, so `first`/`last` select a
range of chunks: a step can emit the next slice, and the receiver knows from
the `<index>of<total>` titles that nothing was skipped.

Usage: annotate-chunks.py <label> <file> [chunk-size] [first] [last]
"""

import sys

# GitHub truncates long annotation bodies, so chunks stay well under the
# practical limit; 4 KiB reliably survives.
DEFAULT_CHUNK = 4000


def annotate(level, title, message):
    body = message.replace("%", "%25").replace("\r", "").replace("\n", "%0A")
    print(f"::{level} title={title}::{body}")


def main(argv):
    if len(argv) < 3:
        print("usage: annotate-chunks.py <label> <file> [chunk-size]", file=sys.stderr)
        return 2
    label, path = argv[1], argv[2]
    size = int(argv[3]) if len(argv) > 3 else DEFAULT_CHUNK
    first = int(argv[4]) if len(argv) > 4 else 1
    last = int(argv[5]) if len(argv) > 5 else sys.maxsize
    try:
        with open(path, errors="replace") as handle:
            text = handle.read()
    except OSError as exc:
        annotate("warning", label, f"cannot read {path}: {exc}")
        return 0
    # Split on line boundaries: a chunk that ends mid-line reassembles into a
    # corrupt patch when the transport re-joins the pieces.
    chunks = []
    current = ""
    for line in text.splitlines(keepends=True):
        if current and len(current) + len(line) > size:
            chunks.append(current)
            current = ""
        current += line
    if current:
        chunks.append(current)
    if not chunks:
        chunks = [""]
    if first == 1:
        annotate(
            "notice",
            f"{label}-meta",
            f"{path}: {len(text)} bytes, {len(chunks)} chunk(s)",
        )
    for index, chunk in enumerate(chunks, 1):
        if first <= index <= last:
            annotate("notice", f"{label}-{index}of{len(chunks)}", chunk)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

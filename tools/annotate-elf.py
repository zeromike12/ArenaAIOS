#!/usr/bin/env python3
"""Emit an ELF's program headers and section table as GitHub annotations.

Developer aid only, for environments that cannot download job logs (the
Actions log hosts may be unreachable). The product gate never depends on
this file.

The output is deliberately the *raw* `readelf` text: a layout defect must be
diagnosed from the real headers, not from a summary that could hide it.

Usage: annotate-elf.py <elf-file>
"""

import subprocess
import sys

# GitHub keeps a small number of annotations per step, so one annotation per
# table, each carrying as much as fits.
MAX_BODY = 60000


def annotate(level, title, message):
    body = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::{level} title={title}::{body[:MAX_BODY]}")


def readelf(flag, path):
    try:
        done = subprocess.run(
            ["readelf", flag, path],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return f"readelf {flag} failed: {exc}"
    out = done.stdout
    if done.stderr.strip():
        out += "\n--- stderr ---\n" + done.stderr
    return out


def main(argv):
    if len(argv) != 2:
        print("usage: annotate-elf.py <elf-file>", file=sys.stderr)
        return 2
    path = argv[1]
    for flag, title in (("-lW", "elf-program-headers"), ("-SW", "elf-sections")):
        out = readelf(flag, path)
        annotate("notice", f"{title}", out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

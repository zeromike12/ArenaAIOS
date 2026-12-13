#!/usr/bin/env python3
"""Print stdin on a single line, escaped for a GitHub workflow command.

Annotations are single-line; newlines become `%0A`, `%` becomes `%25`.
ANSI colour codes are stripped first because a runner that is not a TTY
still receives cargo's coloured diagnostics, and escape bytes make the
annotation unreadable.
"""

import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def main() -> int:
    text = ANSI.sub("", sys.stdin.read())
    text = text.replace("%", "%25").replace("\r", "").replace("\n", "%0A")
    sys.stdout.write(text.strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())

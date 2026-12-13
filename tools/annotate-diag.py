#!/usr/bin/env python3
"""Turn one cargo log into GitHub check-run annotations.

Developer aid only, for environments that cannot download job logs or
artifacts (the Actions log/artifact hosts may be unreachable). The product
gate never depends on this file.

Usage: annotate-diag.py <label> <logfile>...
"""

import re
import sys

# A diagnostic starts at a line beginning with `error`, `error[E0123]` or a
# `warning: unused`. Continuation lines (notes, spans, code frames) are folded
# into the annotation so the message is self-contained.
START = re.compile(r"^(error(\[[A-Za-z0-9]+\])?\b|warning: unused\b)")
MAX_LINES = 40
MAX_ANNOTATIONS = 40


def groups(lines):
    current = []
    for line in lines:
        if START.match(line):
            if current:
                yield current
            current = [line]
        elif current:
            current.append(line)
        if len(current) > MAX_LINES:
            yield current
            current = []
    if current:
        yield current


def main(argv):
    if len(argv) < 3:
        print("usage: annotate-diag.py <label> <logfile>...", file=sys.stderr)
        return 2
    label = argv[1]
    for path in argv[2:]:
        try:
            with open(path, errors="replace") as handle:
                lines = handle.read().splitlines()
        except OSError as exc:
            print(f"::warning title={label}::cannot read {path}: {exc}")
            continue
        # Always surface the tail: this environment cannot read job logs, so
        # the last lines are the only way to see a non-compiler failure.
        # The `run` log *is* the serial log (the runner echoes it), so a short
        # tail would truncate exactly the loader lines being diagnosed.
        keep = 60 if "run" in label else 8
        tail = " || ".join(x.strip() for x in lines[-keep:])[:8000]
        print(f"::notice title={label}-tail::{tail}")
        found = list(groups(lines))
        errors = [g for g in found if g and g[0].startswith("error")]
        print(f"::notice::{label} {path}: {len(errors)} error group(s), {len(found)} total")
        for group in errors[:MAX_ANNOTATIONS]:
            head = " :: ".join(x.strip() for x in group[:4])[:500]
            tail = " / ".join(x.strip() for x in group[4:20])[:1500]
            body = (head + " >>> " + tail) if tail else head
            print(f"::error title={label}::{body}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

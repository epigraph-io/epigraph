#!/usr/bin/env python3
"""Refuse new `SPEC §` citations under crates/ and migrations/ (stdlib only).

    .github/scripts/spec-citation-ratchet.py [--root <dir>] [--lower]

The atom-level belief and supersede design documents that `SPEC §n` points at
are not published with this repository, so a reader of the code cannot follow
such a citation. The rule a piece of code relies on belongs in the code, in
its own words, with no section number.

Citations that predate this lint are allowed per file, up to the ceiling in
spec-citation-ceilings.json (repo-relative path -> count). The lint fails, and
prints file and count, when:
  C1 a file holds more citations than its ceiling (a file with no entry has
     ceiling 0), i.e. a citation was added;
  C2 a file holds fewer citations than its ceiling, i.e. the ceiling is stale.
     Lower it to the printed count (drop the entry at 0), so the allowance
     only ever goes down; `--lower` rewrites the file that way;
  C3 an entry names a file that is not in the scanned tree.

A citation is `SPEC`, optionally `'s`, then `§`, with any whitespace between
them, including a line break and the next line's comment marker (`//`, `///`,
`//!`, `#`, `*`, SQL's `--`), so re-wrapping a comment does not hide one. Each occurrence
counts, not each line. Lower-case `spec §` (the published design specs under
docs/) is not a citation of this kind.

Scanned: every file under crates/ and migrations/, from `git ls-files` when
<root> is the top of a git work tree, otherwise every file under those two
directories of <root>. An applied migration is never edited, so its entry
stays at its ceiling; the entry still refuses a new citation in a migration
header or in the migrations README. Exit 0 when clean, 1 on a finding, 2 on a
usage error.
"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CEILINGS = os.path.join(HERE, "spec-citation-ceilings.json")
SCAN_PREFIXES = ("crates/", "migrations/")
CITATION_RE = re.compile(r"\bSPEC(?:'s)?\s*(?:(?://[/!]?|#|\*|--)\s*)?§")
WALK_SKIP_DIRS = {".git", "target", "node_modules", ".sqlx"}


def list_files(root):
    """Repo-relative, '/'-separated paths under the scanned directories."""
    try:
        top = subprocess.run(
            ["git", "-C", root, "rev-parse", "--show-toplevel"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if os.path.realpath(top) == os.path.realpath(root):
            out = subprocess.run(
                ["git", "-C", root, "ls-files", "-z", "--", *SCAN_PREFIXES],
                check=True,
                capture_output=True,
            ).stdout
            return [p for p in out.decode("utf-8", "replace").split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        pass
    files = []
    for prefix in SCAN_PREFIXES:
        for dirpath, dirnames, filenames in os.walk(os.path.join(root, prefix)):
            dirnames[:] = [d for d in dirnames if d not in WALK_SKIP_DIRS]
            for name in filenames:
                rel = os.path.relpath(os.path.join(dirpath, name), root)
                files.append(rel.replace(os.sep, "/"))
    return files


def count_text(text):
    return len(CITATION_RE.findall(text))


def counts(root):
    """{path: citations} for every scanned file holding at least one."""
    found = {}
    for rel in sorted(list_files(root)):
        try:
            with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
                n = count_text(f.read())
        except OSError:
            continue
        if n:
            found[rel] = n
    return found


def load_ceilings(path=CEILINGS):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def check(found, ceilings, present):
    """Return sorted [(path, class, message)]."""
    findings = []
    for rel, n in found.items():
        cap = ceilings.get(rel, 0)
        if n > cap:
            findings.append((rel, "C1", f"{n} SPEC § citation(s), ceiling {cap}: state the rule in the code instead"))
        elif n < cap:
            findings.append((rel, "C2", f"{n} SPEC § citation(s), ceiling {cap}: lower the ceiling to {n}"))
    for rel, cap in ceilings.items():
        if rel in found:
            continue
        if rel not in present:
            findings.append((rel, "C3", f"ceiling {cap} for a file that is not in the tree: drop the entry"))
        elif cap:
            findings.append((rel, "C2", f"0 SPEC § citations, ceiling {cap}: drop the entry"))
    return sorted(findings)


def scan(root, ceilings):
    return check(counts(root), ceilings, set(list_files(root)))


def lowered(found, ceilings):
    """The ceilings with each entry lowered to its file's count; never raised."""
    out = {}
    for rel, cap in ceilings.items():
        n = min(cap, found.get(rel, 0))
        if n:
            out[rel] = n
    return dict(sorted(out.items()))


def write_ceilings(ceilings, path=CEILINGS):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(ceilings, f, indent=2, ensure_ascii=False)
        f.write("\n")


def main(argv):
    args = argv[1:]
    root = "."
    lower = False
    while args:
        if args[0] == "--root" and len(args) >= 2:
            root = args[1]
            args = args[2:]
        elif args[0] == "--lower":
            lower = True
            args = args[1:]
        else:
            print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
            return 2
    ceilings = load_ceilings()
    if lower:
        new = lowered(counts(root), ceilings)
        write_ceilings(new)
        print(f"spec-citation-ratchet: {sum(ceilings.values())} -> {sum(new.values())} allowed")
        ceilings = new
    findings = scan(root, ceilings)
    for rel, cls, msg in findings:
        print(f"{rel}: {cls} {msg}")
    if findings:
        print(f"spec-citation-ratchet: {len(findings)} finding(s)", file=sys.stderr)
        return 1
    print(f"spec-citation-ratchet: clean ({sum(ceilings.values())} allowed in {len(ceilings)} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

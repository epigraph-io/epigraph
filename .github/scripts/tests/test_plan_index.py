"""The implementation-plan index, docs/superpowers/plans/README.md, must match the plans.

Fails when:
- a plan (`plans/*.md` or `plans/archive/*.md`) has no row, or a row names a
  missing file;
- a status word is outside the vocabulary, or an archived plan is `live`;
- a plan that is not `live` has no `**Outcome:**` header as the first line
  after its title, or the header's word disagrees with its row, or the
  header cites no `(checked against origin/main <sha>, <date>)`;
- a plan that is not `live` stays in `plans/` although no other file cites
  its path (it belongs in `archive/`); the index itself does not count as a
  citing file;
- a tracked file outside `plans/archive/` cites a `docs/superpowers/plans/`
  path that does not exist (a move broke the reference).

Archived plans are kept as written below their header, so the paths inside
them are not checked. Stdlib only, so the `plan` job runs it with no install:

    python3 -m unittest discover -s .github/scripts/tests -v

PLAN_INDEX_ROOT points the live-repository test at another checkout.
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("PLAN_INDEX_ROOT") or os.path.join(HERE, "..", "..", "..")

PLAN_DIR = "docs/superpowers/plans"
ARCHIVE = "archive/"
INDEX = f"{PLAN_DIR}/README.md"

VOCABULARY = {"live", "implemented", "partial", "superseded", "abandoned"}

# A table row of the index: | `name.md` or `archive/name.md` | status | ...
ROW_RE = re.compile(r"^\|\s*`([^`]+\.md)`\s*\|\s*([^|]*?)\s*\|")
OUTCOME_RE = re.compile(r"^\*\*Outcome:\*\*\s+([A-Za-z-]+)")
CHECKED_RE = re.compile(r"\(checked against origin/main [0-9a-f]{9,40}, \d{4}-\d{2}-\d{2}\)")
# A cited plan path, in prose, code or a comment.
CITE_RE = re.compile(r"docs/superpowers/plans/([A-Za-z0-9._/-]+?\.md)")

# Files that carry made-up plan paths as test fixtures.
CITE_EXEMPT = {
    ".github/scripts/tests/test_docs_hygiene_lint.py",
    ".github/scripts/tests/test_test_shard.py",
    ".github/scripts/tests/test_plan_index.py",
}


def index_rows(readme_text):
    """{plan path relative to plans/: status} for every row of the index table."""
    rows = {}
    for line in readme_text.splitlines():
        m = ROW_RE.match(line)
        if m:
            rows[m.group(1)] = m.group(2).strip()
    return rows


def outcome_line(plan_text):
    """The first non-blank line after the plan's title, if it is an Outcome header."""
    lines = plan_text.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("# "):
            for after in lines[i + 1:]:
                if after.strip():
                    return after if OUTCOME_RE.match(after) else None
            return None
    return None


def problems(readme_text, plans, citers):
    """Every disagreement between the index, <plans> and <citers>.

    <plans> maps a path relative to plans/ (`x.md`, `archive/x.md`) to its text;
    <citers> maps a repository path to its text, for every tracked file that
    cites a plan path (the plans themselves included).
    """
    out = []
    rows = index_rows(readme_text)
    for name in sorted(set(plans) - set(rows)):
        out.append(f"{name}: plan has no row in {PLAN_DIR}/README.md")
    for name in sorted(set(rows) - set(plans)):
        out.append(f"{name}: row names a plan file that does not exist")

    cited = {}
    for path, text in sorted(citers.items()):
        if path in CITE_EXEMPT or path.startswith(f"{PLAN_DIR}/{ARCHIVE}"):
            continue
        for target in sorted(set(CITE_RE.findall(text))):
            if target not in plans and target != "README.md":
                out.append(f"{path}: cites {PLAN_DIR}/{target}, which does not exist")
            # The index names every plan, so its rows cannot be what keeps a
            # finished plan out of the archive; only its broken paths count.
            if path not in (f"{PLAN_DIR}/{target}", INDEX):
                cited.setdefault(target, path)

    for name in sorted(set(rows) & set(plans)):
        status = rows[name]
        if status not in VOCABULARY:
            out.append(f"{name}: row status {status!r} is not in the vocabulary")
            continue
        archived = name.startswith(ARCHIVE)
        if status == "live":
            if archived:
                out.append(f"{name}: an archived plan cannot be 'live'; move it back to plans/")
            continue
        line = outcome_line(plans[name])
        if line is None:
            out.append(f"{name}: no '**Outcome:**' header after the title (row says {status!r})")
            continue
        word = OUTCOME_RE.match(line).group(1).lower()
        if word != status:
            out.append(f"{name}: Outcome header says {word!r}, row says {status!r}")
        if not CHECKED_RE.search(line):
            out.append(f"{name}: Outcome header cites no '(checked against origin/main <sha>, <date>)'")
        if not archived and name not in cited:
            out.append(f"{name}: {status!r} and cited by no other file; move it to {ARCHIVE}")
    return out


def tracked_files(root):
    """Repository-relative paths: `git ls-files` in a work tree, else a walk."""
    try:
        top = subprocess.run(["git", "-C", root, "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, check=True).stdout.strip()
        if os.path.realpath(top) == os.path.realpath(root):
            out = subprocess.run(["git", "-C", root, "ls-files", "-z"],
                                 capture_output=True, text=True, check=True).stdout
            return [p for p in out.split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        pass
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "target", "node_modules")]
        for f in filenames:
            found.append(os.path.relpath(os.path.join(dirpath, f), root).replace(os.sep, "/"))
    return found


def read_tree(root):
    with open(os.path.join(root, PLAN_DIR, "README.md"), encoding="utf-8") as fh:
        readme = fh.read()
    plans = {}
    for sub in ("", ARCHIVE):
        d = os.path.join(root, PLAN_DIR, sub)
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            if name.endswith(".md") and not (sub == "" and name == "README.md"):
                with open(os.path.join(d, name), encoding="utf-8") as fh:
                    plans[sub + name] = fh.read()
    citers = {}
    for path in tracked_files(root):
        full = os.path.join(root, path)
        if not os.path.isfile(full):
            continue
        with open(full, encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
        if "docs/superpowers/plans/" in text:
            citers[path] = text
    return readme, plans, citers


CHECK = "(checked against origin/main 60e7f72c7, 2026-11-29)"
README = (
    "| File | Status | PR | Notes |\n|---|---|---|---|\n"
    "| `archive/a.md` | implemented | #1 | |\n"
    "| `b.md` | live | | |\n"
    "| `c.md` | partial | #2 | Stays here: `src/x.rs` cites this path. |\n"
)
PLANS = {
    "archive/a.md": f"# A\n\n**Outcome:** implemented {CHECK}. Landed in #1.\n\n**Goal:** a\n",
    "b.md": "# B\n\n**Goal:** b\n",
    "c.md": f"# C\n\n**Outcome:** partial {CHECK}. Half landed.\n",
}
CITERS = {"src/x.rs": "// see docs/superpowers/plans/c.md and docs/superpowers/plans/b.md.\n"}


class Checks(unittest.TestCase):
    def test_a_consistent_index_passes(self):
        self.assertEqual(problems(README, PLANS, CITERS), [])

    def test_a_plan_without_a_row_fails(self):
        plans = dict(PLANS, **{"d.md": "# D\n"})
        self.assertEqual(problems(README, plans, CITERS),
                         [f"d.md: plan has no row in {PLAN_DIR}/README.md"])

    def test_an_archived_plan_without_a_row_fails(self):
        plans = dict(PLANS, **{"archive/d.md": f"# D\n\n**Outcome:** abandoned {CHECK}.\n"})
        self.assertEqual(problems(README, plans, CITERS),
                         [f"archive/d.md: plan has no row in {PLAN_DIR}/README.md"])

    def test_a_row_for_a_missing_file_fails(self):
        plans = {k: v for k, v in PLANS.items() if k != "archive/a.md"}
        self.assertEqual(problems(README, plans, CITERS),
                         ["archive/a.md: row names a plan file that does not exist"])

    def test_a_row_must_name_the_plans_current_place(self):
        # The plan was archived but its row still names the old place.
        plans = dict(PLANS)
        plans["archive/c.md"] = plans.pop("c.md")
        got = problems(README, plans, {})
        self.assertIn(f"archive/c.md: plan has no row in {PLAN_DIR}/README.md", got)
        self.assertIn("c.md: row names a plan file that does not exist", got)

    def test_a_word_outside_the_vocabulary_fails(self):
        readme = README.replace("| implemented |", "| done |")
        self.assertEqual(problems(readme, PLANS, CITERS),
                         ["archive/a.md: row status 'done' is not in the vocabulary"])

    def test_an_archived_plan_needs_its_outcome_header(self):
        plans = dict(PLANS, **{"archive/a.md": "# A\n\n**Goal:** a\n"})
        self.assertEqual(problems(README, plans, CITERS),
                         ["archive/a.md: no '**Outcome:**' header after the title (row says 'implemented')"])

    def test_the_header_must_be_the_first_line_after_the_title(self):
        text = f"# A\n\n**Goal:** a\n\n**Outcome:** implemented {CHECK}.\n"
        self.assertEqual(len(problems(README, dict(PLANS, **{"archive/a.md": text}), CITERS)), 1)

    def test_a_header_word_that_disagrees_with_its_row_fails(self):
        plans = dict(PLANS, **{"archive/a.md": PLANS["archive/a.md"].replace("implemented", "abandoned")})
        self.assertEqual(problems(README, plans, CITERS),
                         ["archive/a.md: Outcome header says 'abandoned', row says 'implemented'"])

    def test_a_header_must_cite_its_check(self):
        plans = dict(PLANS, **{"archive/a.md": PLANS["archive/a.md"].replace(CHECK, "")})
        got = problems(README, plans, CITERS)
        self.assertEqual(len(got), 1)
        self.assertIn("cites no", got[0])

    def test_an_archived_plan_cannot_be_live(self):
        readme = README.replace("| implemented |", "| live |")
        self.assertEqual(problems(readme, PLANS, CITERS),
                         ["archive/a.md: an archived plan cannot be 'live'; move it back to plans/"])

    def test_a_finished_plan_nobody_cites_belongs_in_the_archive(self):
        self.assertEqual(problems(README, PLANS, {}),
                         ["c.md: 'partial' and cited by no other file; move it to archive/"])
        # Citing itself does not count.
        self.assertEqual(len(problems(README, PLANS, {f"{PLAN_DIR}/c.md": f"see {PLAN_DIR}/c.md"})), 1)

    def test_the_index_naming_a_plan_does_not_keep_it_out_of_the_archive(self):
        # Its own row's Notes cite c.md, but no real file does.
        readme = README.replace("Stays here: `src/x.rs` cites this path.",
                                f"see {PLAN_DIR}/c.md")
        self.assertEqual(problems(readme, PLANS, {INDEX: readme}),
                         ["c.md: 'partial' and cited by no other file; move it to archive/"])

    def test_a_broken_path_in_the_index_still_fails(self):
        citers = dict(CITERS, **{INDEX: f"see {PLAN_DIR}/gone.md\n"})
        self.assertEqual(problems(README, PLANS, citers),
                         [f"{INDEX}: cites {PLAN_DIR}/gone.md, which does not exist"])

    def test_a_citation_of_a_moved_plan_fails(self):
        citers = dict(CITERS, **{"migrations/001.sql": "-- See docs/superpowers/plans/a.md.\n"})
        self.assertEqual(problems(README, PLANS, citers),
                         ["migrations/001.sql: cites docs/superpowers/plans/a.md, which does not exist"])

    def test_an_archived_plans_own_paths_are_not_checked(self):
        citers = dict(CITERS, **{f"{PLAN_DIR}/archive/a.md": f"git add {PLAN_DIR}/a.md\n"})
        self.assertEqual(problems(README, PLANS, citers), [])

    def test_an_archive_path_citation_resolves(self):
        citers = dict(CITERS, **{"docs/x.md": f"see {PLAN_DIR}/archive/a.md\n"})
        self.assertEqual(problems(README, PLANS, citers), [])


class LiveTree(unittest.TestCase):
    def test_the_index_matches_the_plans(self):
        readme, plans, citers = read_tree(ROOT)
        self.assertTrue(plans)
        self.assertEqual(problems(readme, plans, citers), [])

    def test_the_live_check_reads_this_tree(self):
        # The fixture above is not the only input: break a copy of the tree.
        readme, plans, citers = read_tree(ROOT)
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(os.path.join(ROOT, PLAN_DIR), os.path.join(d, PLAN_DIR))
            for path, text in citers.items():
                os.makedirs(os.path.dirname(os.path.join(d, path)), exist_ok=True)
                with open(os.path.join(d, path), "w", encoding="utf-8") as fh:
                    fh.write(text)
            with open(os.path.join(d, PLAN_DIR, "2099-01-01-new-plan.md"), "w", encoding="utf-8") as fh:
                fh.write("# New\n")
            got = problems(*read_tree(d))
        self.assertEqual(got, [f"2099-01-01-new-plan.md: plan has no row in {PLAN_DIR}/README.md"])


if __name__ == "__main__":
    unittest.main()

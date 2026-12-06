"""docs/tenancy/AUTHORITY.md must name only objects the authority snapshot holds.

AUTHORITY.md is a short current-state description of the database's authority
model (backlog 886e1e73). It cites functions, policies, tables and roles by
name; docs/tenancy/authority-snapshot.txt is the generated list of what a
database migrated from empty actually has (backlog 055c6c0c). This test fails
when the description names an object the snapshot does not hold (a rename, a
drop, a typo), when it outgrows its 200-line budget, or when docs/tenancy.md
or CLAUDE.md stops linking to it.

A backticked token of the form `snake_case` or `snake_case()` (at least one
underscore, lowercase, no dots, colons or slashes) is read as an object name.
Write a GUC with its dot (`epigraph.principal_id`), a Rust item with its path
(`Viewer::resolve`) and a membership role without backticks, so they are not.
Stdlib only, so the `plan` job runs it with no install:

    python3 -m unittest discover -s .github/scripts/tests -v

AUTHORITY_DOC_ROOT points the live-repository test at another checkout.
"""

import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("AUTHORITY_DOC_ROOT") or os.path.join(HERE, "..", "..", "..")

DOC = os.path.join("docs", "tenancy", "AUTHORITY.md")
SNAPSHOT = os.path.join("docs", "tenancy", "authority-snapshot.txt")
MAX_LINES = 200
# Files that must link to the description, and the text each must contain.
LINKS = {
    os.path.join("docs", "tenancy.md"): "tenancy/AUTHORITY.md",
    "CLAUDE.md": "docs/tenancy/AUTHORITY.md",
}

# `name` or `name()`: lowercase snake case with at least one underscore.
NAME_RE = re.compile(r"`([a-z][a-z0-9]*(?:_[a-z0-9]+)+)(\(\))?`")
# Snapshot rows whose second field is an object name: `kind | name | ...`.
# A function's name is followed by its argument list; a policy and a trigger
# carry their table second and their own name third.
NAMED_KINDS = {"function", "table", "view", "role"}
TABLE_SCOPED_KINDS = {"policy", "trigger"}


def snapshot_names(snapshot_text):
    """Every object name the snapshot holds, by kind: {name: {kind, ...}}."""
    names = {}
    for line in snapshot_text.splitlines():
        if line.startswith("#"):
            continue
        fields = [f.strip() for f in line.split(" | ")]
        if len(fields) < 2:
            continue
        kind = fields[0]
        if kind in NAMED_KINDS:
            name = fields[1].split("(", 1)[0]
        elif kind in TABLE_SCOPED_KINDS and len(fields) >= 3:
            name = fields[2]
        else:
            continue
        names.setdefault(name, set()).add(kind)
    return names


def cited(doc_text):
    """[(name, called)] for every object-shaped backticked token, in order."""
    return [(m.group(1), bool(m.group(2))) for m in NAME_RE.finditer(doc_text)]


def problems(doc_text, snapshot_text):
    """Every way <doc_text> disagrees with the snapshot or its budget."""
    out = []
    names = snapshot_names(snapshot_text)
    seen = set()
    for name, called in cited(doc_text):
        if (name, called) in seen:
            continue
        seen.add((name, called))
        kinds = names.get(name)
        if not kinds:
            out.append(f"`{name}`: not in {SNAPSHOT}")
        elif called and "function" not in kinds:
            out.append(f"`{name}()`: written as a call, but the snapshot has it as {sorted(kinds)}")
    lines = doc_text.count("\n")
    if lines > MAX_LINES:
        out.append(f"{DOC}: {lines} lines, over the {MAX_LINES}-line budget")
    return out


def read(root, rel):
    with open(os.path.join(root, rel), encoding="utf-8") as fh:
        return fh.read()


SNAP = (
    "# header | ignored\n"
    "function | epigraph_bypass() | owner=<migrator> | security=invoker\n"
    "function | epigraph_is_elevated() | owner=epigraph_maintenance | security=definer\n"
    "policy | claims | claims_tenancy | PERMISSIVE | ALL | roles=public\n"
    "trigger | claims | claims_require_tenancy | enabled=O | CREATE TRIGGER\n"
    "table | role_assignments | owner=<migrator> | rls=true | force_rls=true\n"
    "role | epigraph_app | super=false\n"
)


class Checks(unittest.TestCase):
    def test_a_doc_naming_only_snapshot_objects_passes(self):
        doc = (
            "`epigraph_bypass()` and `epigraph_is_elevated()` feed `claims_tenancy`;\n"
            "`claims_require_tenancy` guards inserts; `role_assignments` is read as `epigraph_app`.\n"
        )
        self.assertEqual(problems(doc, SNAP), [])

    def test_a_function_missing_from_the_snapshot_fails(self):
        self.assertEqual(problems("`epigraph_is_superuser()`\n", SNAP),
                         [f"`epigraph_is_superuser`: not in {SNAPSHOT}"])

    def test_a_policy_missing_from_the_snapshot_fails(self):
        self.assertEqual(problems("policy `claims_tenancy_v2`\n", SNAP),
                         [f"`claims_tenancy_v2`: not in {SNAPSHOT}"])

    def test_a_policy_written_as_a_call_fails(self):
        self.assertEqual(len(problems("`claims_tenancy()`\n", SNAP)), 1)
        self.assertIn("written as a call", problems("`claims_tenancy()`\n", SNAP)[0])

    def test_gucs_rust_paths_and_plain_words_are_not_object_names(self):
        doc = "`epigraph.principal_id` `Viewer::resolve` `pool.rs::apply_session_gucs` `admin` `OPL01`\n"
        self.assertEqual(cited(doc), [])
        self.assertEqual(problems(doc, SNAP), [])

    def test_the_line_budget_is_enforced(self):
        self.assertEqual(problems("x\n" * MAX_LINES, SNAP), [])
        self.assertEqual(problems("x\n" * (MAX_LINES + 1), SNAP),
                         [f"{DOC}: {MAX_LINES + 1} lines, over the {MAX_LINES}-line budget"])


class LiveTree(unittest.TestCase):
    def test_the_doc_exists_and_names_only_snapshot_objects(self):
        doc = read(ROOT, DOC)
        snapshot = read(ROOT, SNAPSHOT)
        self.assertTrue(cited(doc), "AUTHORITY.md cites no object; the check would be vacuous")
        self.assertEqual(problems(doc, snapshot), [])

    def test_tenancy_md_and_claude_md_link_to_it(self):
        for path, needle in LINKS.items():
            with self.subTest(path=path):
                self.assertTrue(needle in read(ROOT, path), f"{path} does not mention {needle}")

    def test_the_live_check_reads_this_tree(self):
        # The fixture above is not the only input: a renamed function in the
        # real snapshot is caught against the real description.
        doc = read(ROOT, DOC)
        snapshot = read(ROOT, SNAPSHOT)
        first = cited(doc)[0][0]
        renamed = re.sub(rf"\b{re.escape(first)}\b", first + "_renamed", snapshot)
        self.assertIn(f"`{first}`: not in {SNAPSHOT}", problems(doc, renamed))


if __name__ == "__main__":
    unittest.main()

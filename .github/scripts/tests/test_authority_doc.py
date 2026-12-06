"""docs/tenancy/AUTHORITY.md must name only objects the authority snapshot holds.

AUTHORITY.md is a short current-state description of the database's authority
model (backlog 886e1e73). It cites functions, policies, tables and roles by
name; docs/tenancy/authority-snapshot.txt is the generated list of what a
database migrated from empty actually has (backlog 055c6c0c). This test fails
when the description names an object the snapshot does not hold (a rename, a
drop, a typo), when a count it states (tables with forced row security,
definers by owner, maintenance-only policies, elevation arms) differs from the
count in the snapshot, when it outgrows its 200-line budget, or when
docs/tenancy.md or CLAUDE.md stops linking to it.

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


def snapshot_facts(snapshot_text):
    """The snapshot figures AUTHORITY.md states, computed from its rows."""
    force_rls = definers = maintenance_definers = maintenance_only = 0
    read_arm, no_write_arm = set(), set()
    for line in snapshot_text.splitlines():
        fields = [f.strip() for f in line.split(" | ")]
        kind = fields[0]
        if kind == "table" and "force_rls=true" in fields:
            force_rls += 1
        elif kind == "function" and "security=definer" in fields:
            definers += 1
            maintenance_definers += "owner=epigraph_maintenance" in fields
        elif kind == "policy" and len(fields) >= 3:
            table, name = fields[1], fields[2]
            # A maintenance-SESSION-only policy: epigraph_bypass() without
            # the definer arm, so not even a maintenance-owned definer passes.
            if "epigraph_bypass()" in line and "epigraph_definer_bypass()" not in line:
                maintenance_only += 1
            if name == f"{table}_elevated_read":
                read_arm.add(table)
            elif re.fullmatch(rf"{re.escape(table)}_elevated_no_(insert|update|delete)", name):
                no_write_arm.add(table)
    read_only = sorted(read_arm - no_write_arm)
    return {
        "force_rls": (force_rls,),
        "definers": (maintenance_definers, definers),
        "other_definers": (definers - maintenance_definers,),
        "maintenance_only": (maintenance_only,),
        "elevated_read": (len(read_arm),),
        "elevated_no_write": (len(no_write_arm),),
        "read_arm_only": (len(read_only), *read_only),
    }


# Every figure AUTHORITY.md states, as (fact, pattern): the pattern's groups,
# in order, must equal snapshot_facts()[fact]. A space in a pattern matches
# any whitespace, so a reflowed sentence still matches. Rewording one of these
# sentences means updating its pattern here; dropping the figure means
# dropping its row.
COUNT_CLAIMS = [
    ("force_rls", r"FORCED on (\d+) tables"),
    ("definers", r"Owns (\d+) of the (\d+) SECURITY DEFINER functions"),
    ("other_definers", r"the (\d+) definers NOT owned by `epigraph_maintenance`"),
    ("maintenance_only", r"(\d+) registry write policies that admit a maintenance SESSION only"),
    ("elevated_read", r"`<table>_elevated_read` for `epigraph_app` on (\d+) tables"),
    ("elevated_no_write", r"refuse an elevated write on (\d+) tables"),
    ("read_arm_only",
     r"The (\d+) tables with the read arm and no write arms, `(\w+)` and `(\w+)`"),
]


def count_problems(doc_text, snapshot_text, claims=None):
    """Every stated figure in <doc_text> that the snapshot does not bear out."""
    out = []
    facts = snapshot_facts(snapshot_text)
    for fact, pattern in claims if claims is not None else COUNT_CLAIMS:
        found = re.findall(pattern.replace(" ", r"\s+"), doc_text)
        if len(found) != 1:
            out.append(f"{fact}: expected the doc to state it once, found {len(found)}")
            continue
        stated = found[0] if isinstance(found[0], tuple) else (found[0],)
        want = tuple(str(v) for v in facts[fact])
        if stated != want:
            out.append(f"{fact}: the doc says {list(stated)}, the snapshot has {list(want)}")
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


class Counts(unittest.TestCase):
    SNAP = SNAP + (
        "table | claims | owner=<migrator> | rls=true | force_rls=true\n"
        "table | groups | owner=<migrator> | rls=true | force_rls=false\n"
        "function | epigraph_retire_link(p uuid) | owner=epigraph_operator_link_retirer | security=definer\n"
        "policy | claims | claims_elevated_read | PERMISSIVE | SELECT | using=( SELECT epigraph_is_elevated())\n"
        "policy | claims | claims_elevated_no_insert | RESTRICTIVE | INSERT | with_check=(NOT epigraph_is_elevated())\n"
        "policy | audit | audit_elevated_read | PERMISSIVE | SELECT | using=( SELECT epigraph_is_elevated())\n"
        "policy | audit | audit_append | PERMISSIVE | INSERT | with_check=( SELECT epigraph_bypass() AS epigraph_bypass)\n"
        "policy | groups | groups_tenancy | PERMISSIVE | ALL | using=(epigraph_bypass() OR epigraph_definer_bypass())\n"
    )

    def test_snapshot_facts_count_each_kind(self):
        facts = snapshot_facts(self.SNAP)
        self.assertEqual(facts["force_rls"], (2,))
        self.assertEqual(facts["definers"], (1, 2))
        self.assertEqual(facts["other_definers"], (1,))
        self.assertEqual(facts["maintenance_only"], (1,))
        self.assertEqual(facts["elevated_read"], (2,))
        self.assertEqual(facts["elevated_no_write"], (1,))
        self.assertEqual(facts["read_arm_only"], (1, "audit"))

    def test_a_stated_count_that_matches_passes_across_a_line_break(self):
        claims = [("definers", COUNT_CLAIMS[1][1])]
        doc = "It Owns 1 of the 2 SECURITY\nDEFINER functions.\n"
        self.assertEqual(count_problems(doc, self.SNAP, claims), [])

    def test_a_stale_count_fails(self):
        claims = [("force_rls", COUNT_CLAIMS[0][1])]
        self.assertEqual(count_problems("is FORCED on 3 tables\n", self.SNAP, claims),
                         ["force_rls: the doc says ['3'], the snapshot has ['2']"])

    def test_a_stale_name_in_a_count_claim_fails(self):
        claims = [("read_arm_only", r"The (\d+) tables with `(\w+)`")]
        self.assertEqual(count_problems("The 1 tables with `audit_log`\n", self.SNAP, claims),
                         ["read_arm_only: the doc says ['1', 'audit_log'], the snapshot has ['1', 'audit']"])

    def test_a_dropped_or_reworded_figure_fails_until_its_pattern_is_updated(self):
        claims = [("force_rls", COUNT_CLAIMS[0][1])]
        self.assertEqual(count_problems("row security is forced on many tables\n", self.SNAP, claims),
                         ["force_rls: expected the doc to state it once, found 0"])


class LiveTree(unittest.TestCase):
    def test_the_doc_exists_and_names_only_snapshot_objects(self):
        doc = read(ROOT, DOC)
        snapshot = read(ROOT, SNAPSHOT)
        self.assertTrue(cited(doc), "AUTHORITY.md cites no object; the check would be vacuous")
        self.assertEqual(problems(doc, snapshot), [])

    def test_every_figure_the_doc_states_matches_the_snapshot(self):
        self.assertEqual(count_problems(read(ROOT, DOC), read(ROOT, SNAPSHOT)), [])

    def test_a_new_definer_in_the_live_snapshot_makes_the_doc_stale(self):
        snapshot = read(ROOT, SNAPSHOT) + (
            "function | epigraph_new_verb(p uuid) | owner=epigraph_maintenance | security=definer\n"
        )
        before = count_problems(read(ROOT, DOC), read(ROOT, SNAPSHOT))
        new = [p for p in count_problems(read(ROOT, DOC), snapshot) if p not in before]
        self.assertEqual(len(new), 1, new)
        self.assertTrue(new[0].startswith("definers: the doc says"), new)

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

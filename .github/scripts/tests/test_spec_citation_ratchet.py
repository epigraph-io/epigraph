"""Tests for .github/scripts/spec-citation-ratchet.py: no new `SPEC §`
citations under crates/ or migrations/, and the per-file ceilings only go
down.

Run from the repository root (the `plan` job does):

    python3 -m unittest discover -s .github/scripts/tests -v

SPEC_RATCHET_ROOT points the live-repository test at another checkout.
"""

import importlib.util
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "spec-citation-ratchet.py")
ROOT = os.environ.get("SPEC_RATCHET_ROOT") or os.path.join(HERE, "..", "..", "..")


def load():
    spec = importlib.util.spec_from_file_location("spec_citation_ratchet", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lint = load()

# Built from parts so this file reads as fixtures, not as citations.
S = "SPEC" + " " + "§"


class CountText(unittest.TestCase):
    def test_one_line_citation_counts(self):
        self.assertEqual(lint.count_text("/// The meet table (" + S + "3.3).\n"), 1)

    def test_each_occurrence_counts_not_each_line(self):
        self.assertEqual(lint.count_text("// " + S + "3.3 and " + S + "3.6\n"), 2)

    def test_possessive_and_no_space_count(self):
        self.assertEqual(lint.count_text("// the SPEC's §2.2 profile\n"), 1)
        self.assertEqual(lint.count_text("// (SPEC§7.1)\n"), 1)

    def test_citation_wrapped_across_comment_lines_counts(self):
        for marker in ("//", "///", "//!", "#", " *", "--"):
            text = "    " + marker + " the fixes (supersede SPEC\n    " + marker + " §11 K3), shared\n"
            self.assertEqual(lint.count_text(text), 1, marker)

    def test_published_spec_and_plan_citations_do_not_count(self):
        # Lower-case `spec §` cites the published design specs under docs/.
        for ok in ("// see spec §5", "// plan §4.3", "// FINAL-PLAN §2", "// RFC 6749 §4.1", "// SPECS §1"):
            self.assertEqual(lint.count_text(ok + "\n"), 0, ok)

    def test_spec_without_a_section_mark_does_not_count(self):
        self.assertEqual(lint.count_text("// SPEC_VERSION = 3\n// the SPEC says\n"), 0)


class Check(unittest.TestCase):
    def test_a_citation_in_a_file_with_no_entry_is_c1(self):
        self.assertEqual(lint.check({"crates/a/src/x.rs": 1}, {}, {"crates/a/src/x.rs"}), [
            ("crates/a/src/x.rs", "C1", "1 SPEC § citation(s), ceiling 0: state the rule in the code instead"),
        ])

    def test_a_count_above_its_ceiling_is_c1(self):
        f = lint.check({"crates/a/src/x.rs": 3}, {"crates/a/src/x.rs": 2}, {"crates/a/src/x.rs"})
        self.assertEqual([c for _, c, _ in f], ["C1"])

    def test_a_count_at_its_ceiling_passes(self):
        self.assertEqual(lint.check({"crates/a/src/x.rs": 2}, {"crates/a/src/x.rs": 2}, {"crates/a/src/x.rs"}), [])

    def test_a_count_below_its_ceiling_is_c2_with_the_new_ceiling(self):
        f = lint.check({"crates/a/src/x.rs": 1}, {"crates/a/src/x.rs": 2}, {"crates/a/src/x.rs"})
        self.assertEqual(f, [("crates/a/src/x.rs", "C2", "1 SPEC § citation(s), ceiling 2: lower the ceiling to 1")])

    def test_an_entry_for_a_cleaned_file_is_c2(self):
        f = lint.check({}, {"crates/a/src/x.rs": 2}, {"crates/a/src/x.rs"})
        self.assertEqual([c for _, c, _ in f], ["C2"])

    def test_an_entry_for_a_missing_file_is_c3(self):
        f = lint.check({}, {"crates/a/src/gone.rs": 1}, set())
        self.assertEqual([c for _, c, _ in f], ["C3"])

    def test_lowered_never_raises_and_drops_zeros(self):
        found = {"crates/a.rs": 1, "crates/b.rs": 5, "crates/new.rs": 2}
        ceilings = {"crates/a.rs": 3, "crates/b.rs": 4, "crates/c.rs": 2}
        self.assertEqual(lint.lowered(found, ceilings), {"crates/a.rs": 1, "crates/b.rs": 4})


class Scan(unittest.TestCase):
    def tree(self, files):
        d = tempfile.mkdtemp()
        for rel, text in files.items():
            path = os.path.join(d, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        return d

    def test_only_crates_and_migrations_are_scanned(self):
        root = self.tree({
            "crates/a/src/x.rs": "// (" + S + "3.3)\n",
            "crates/a/Cargo.toml": "# (" + S + "1)\n",
            "migrations/900_x.sql": "-- header (" + S + "6.2)\n",
            "migrations/README.md": "- **900**: x (" + S + "6.2)\n",
            "docs/notes.md": S + "3.3\n",
            "scripts/x.py": "# " + S + "1\n",
        })
        self.assertEqual(lint.counts(root), {
            "crates/a/Cargo.toml": 1,
            "crates/a/src/x.rs": 1,
            "migrations/900_x.sql": 1,
            "migrations/README.md": 1,
        })

    def test_a_new_migration_citation_fails(self):
        root = self.tree({"migrations/900_x.sql": "-- fine\n"})
        self.assertEqual(lint.scan(root, {}), [])
        with open(os.path.join(root, "migrations/901_y.sql"), "w") as f:
            f.write("-- a decomposition is not a coupling (SPEC\n-- §6.2)\n")
        self.assertEqual([c for _, c, _ in lint.scan(root, {})], ["C1"])

    def test_a_new_citation_fails_main(self):
        root = self.tree({"crates/a/src/x.rs": "// fine\n"})
        self.assertEqual(lint.scan(root, {}), [])
        with open(os.path.join(root, "crates/a/src/x.rs"), "a") as f:
            f.write("// (" + S + "9)\n")
        self.assertEqual([c for _, c, _ in lint.scan(root, {})], ["C1"])


class Ceilings(unittest.TestCase):
    def test_the_ceilings_file_is_sorted_positive_and_under_a_scanned_dir(self):
        ceilings = lint.load_ceilings()
        self.assertEqual(list(ceilings), sorted(ceilings))
        for rel, cap in ceilings.items():
            self.assertTrue(rel.startswith(lint.SCAN_PREFIXES), rel)
            self.assertIsInstance(cap, int, rel)
            self.assertGreater(cap, 0, rel)

    def test_the_ceilings_file_is_written_as_lower_writes_it(self):
        with open(lint.CEILINGS, encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(text, json.dumps(json.loads(text), indent=2, ensure_ascii=False) + "\n")


class LiveRepository(unittest.TestCase):
    def test_no_file_exceeds_or_undershoots_its_ceiling(self):
        findings = lint.scan(ROOT, lint.load_ceilings())
        self.assertEqual(findings, [], "\n".join(f"{r}: {c} {m}" for r, c, m in findings))


if __name__ == "__main__":
    unittest.main()

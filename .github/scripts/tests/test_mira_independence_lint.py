"""Tests for .github/scripts/mira-independence-lint.py: the kernel, the API, the
MCP server and the migrations name no MIRA term and depend on no MIRA adapter
(backlog 1116d02e).

Run from the repository root (the `plan` job does):

    python3 -m unittest discover -s .github/scripts/tests -v

MIRA_LINT_ROOT points the live-repository test at another checkout.
"""

import contextlib
import importlib.util
import io
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "mira-independence-lint.py")
ROOT = os.environ.get("MIRA_LINT_ROOT") or os.path.join(HERE, "..", "..", "..")


def load():
    spec = importlib.util.spec_from_file_location("mira_independence_lint", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lint = load()


def classes(text):
    return [cls for _, cls, _ in lint.scan_text(text)]


class ScanText(unittest.TestCase):
    def test_mira_vocabulary_iri_is_m1(self):
        self.assertEqual(classes('"@context": "https://purl.org/mira-science/context.jsonld"'), ["M1"])
        # A run-time fetch of the schema from its source organisation.
        self.assertEqual(classes("let url = \"https://raw.githubusercontent.com/MIRA-science/schema/main/mira.shacl\";"), ["M1"])
        # A versioned or suffixed namespace is still the MIRA vocabulary.
        self.assertEqual(classes('"@context": "https://purl.org/mira-science-v2/"'), ["M1"])

    def test_mira_prefixed_name_is_m2(self):
        self.assertEqual(classes('kind: "mira:Claim"'), ["M2"])
        self.assertEqual(classes("-- maps to mira:observationBase"), ["M2"])
        self.assertEqual(classes('{"@type": "mira:Evidence"}'), ["M2"])

    def test_discourse_graphs_base_is_m3(self):
        self.assertEqual(classes("const DG: &str = \"https://discoursegraphs.com/schema/\";"), ["M3"])
        self.assertEqual(classes("prefix dg_base"), ["M3"])

    def test_adapter_package_is_m4(self):
        self.assertEqual(classes('mira-bridge = { path = "../mira-bridge" }'), ["M4", "M4"])
        self.assertEqual(classes("from mira_bridge import plan"), ["M4"])
        self.assertEqual(classes('name = "MIRA_Bridge"'), ["M4"])
        # An adapter split into suffixed packages is still the adapter.
        self.assertEqual(classes('mira-bridge-core = "0.1"'), ["M4"])
        self.assertEqual(classes("use mira_bridge_types::Claim;"), ["M4"])
        self.assertEqual(classes('mira-bridges = "0.1"'), ["M4"])

    def test_bare_word_and_look_alikes_pass(self):
        # The only bare "mira" in the tree today is a person's name in a
        # fixture; the bare word is never a finding.
        for ok in (
            "Mira Kestrel joined Halvren Optics",
            "(Mira Kestrel: Person)",
            "a mirage, admiration",
            "admira:x",
            "palmira:y",
            "x.mira:z",
            "dg_baseline",
            "my_dg_base",
            "mirascience",
            "MIRA: an acronym in prose",
        ):
            self.assertEqual(classes(ok), [], ok)

    def test_findings_carry_line_numbers(self):
        self.assertEqual(
            lint.scan_text("ok\n// see mira:Claim\n"),
            [(2, "M2", "MIRA prefixed name (`mira:`)")],
        )


class InScope(unittest.TestCase):
    def test_core_paths_are_scanned(self):
        for rel in (
            "crates/epigraph-core/src/lib.rs",
            "crates/epigraph-api/src/routes/claims.rs",
            "crates/epigraph-mcp/src/server.rs",
            "crates/epigraph-db/tests/x.rs",
            "migrations/300_x.sql",
            "tests/engine-integration/src/lib.rs",
            ".sqlx/query-abc.json",
            # EpiGraph's own record vocabulary.
            "ns/rr/v0/context.jsonld",
            "Cargo.toml",
            "Cargo.lock",
            # epigraph-engine embeds it with include_str!: the kernel's
            # evidence-type and methodology vocabulary ships in the binary.
            "calibration.toml",
        ):
            self.assertTrue(lint.in_scope(rel), rel)

    def test_other_surfaces_are_not(self):
        # The convention text, the lint's own fixtures, experiments and
        # operator scripts may name MIRA; only the shipped core may not.
        for rel in (
            "CLAUDE.md",
            "docs/architecture/mira-independence.md",
            ".github/scripts/mira-independence-lint.py",
            ".github/scripts/tests/test_mira_independence_lint.py",
            "experiments/ontology-triples-pilot/PREDICATES.md",
            "scripts/x.py",
            "services/explorer/src/x.ts",
            "tests/ci/x.py",
            "cratesx/a.rs",
            "docs/ns/x.md",
        ):
            self.assertFalse(lint.in_scope(rel), rel)


class Scan(unittest.TestCase):
    def tree(self, files, git=False):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        for rel, text in files.items():
            path = os.path.join(d, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        if git:
            subprocess.run(["git", "-C", d, "init", "-q"], check=True)
            subprocess.run(["git", "-C", d, "add", "-A"], check=True)
        return d

    def run_main(self, root):
        # Keep the findings the script prints out of the plan job's log.
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return lint.main(["lint", "--root", root])

    def test_a_planted_term_in_the_core_is_red(self):
        root = self.tree({
            "crates/epigraph-core/src/lib.rs": "pub fn f() {}\n// mira:Claim\n",
            "migrations/300_x.sql": "-- https://purl.org/mira-science/\n",
            "Cargo.toml": "[dependencies]\nmira-bridge = \"0.1\"\n",
            "calibration.toml": "[evidence_type_weights]\n\"mira:Evidence\" = 0.8\n",
            "ns/rr/v0/context.jsonld": "{\n\"@vocab\": \"https://purl.org/mira-science/\"\n}\n",
        })
        self.assertEqual(
            [(rel, n, cls) for rel, n, cls, _ in lint.scan(root)],
            [
                ("Cargo.toml", 2, "M4"),
                ("calibration.toml", 2, "M2"),
                ("crates/epigraph-core/src/lib.rs", 2, "M2"),
                ("migrations/300_x.sql", 1, "M1"),
                ("ns/rr/v0/context.jsonld", 2, "M1"),
            ],
        )
        self.assertEqual(self.run_main(root), 1)

    def test_the_same_term_outside_the_core_is_green(self):
        root = self.tree({
            "docs/architecture/mira-independence.md": "never `mira:` or purl.org/mira-science\n",
            "experiments/p/x.py": "import mira_bridge\n",
            "crates/epigraph-core/src/lib.rs": "// Mira Kestrel\n",
        })
        self.assertEqual(lint.scan(root), [])
        self.assertEqual(self.run_main(root), 0)

    def test_a_git_tree_scans_its_tracked_files(self):
        # In a work tree the files are `git ls-files`: a tracked planted term
        # is red, and an untracked build artefact is not read.
        root = self.tree({"crates/a/src/lib.rs": "// dg_base\n"}, git=True)
        with open(os.path.join(root, "crates", "a", "src", "untracked.rs"), "w") as f:
            f.write("// mira:Claim\n")
        self.assertEqual([(rel, cls) for rel, _, cls, _ in lint.scan(root)], [("crates/a/src/lib.rs", "M3")])


class LiveRepository(unittest.TestCase):
    """The CI check: the shipped core of this checkout names no MIRA term."""

    def test_the_core_is_independent_of_mira(self):
        findings = lint.scan(ROOT)
        self.assertEqual(findings, [], "\n".join(f"{r}:{n}: {c} {d}" for r, n, c, d in findings))


if __name__ == "__main__":
    unittest.main()
